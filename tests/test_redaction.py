# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""PHI redaction on the exception/logging path (WP-6c, ASVS 16.2.5 / PHI.md P1-3): redact() scrubs
HL7-shaped content; safe_exc() keeps the exception type while redacting + bounding the message;
safe_name() derives a safe label for a partner-chosen file name, which redact() is measured blind to
(BACKLOG #1748)."""

from __future__ import annotations

import functools
import hashlib
import http.client
import inspect
import logging
import random
import re
import re._constants as sre_constants
import re._parser as sre_parser
import string
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any, NamedTuple, SupportsIndex

import pytest
from _phi_log_capture import IDENTIFIER_SHAPED_NAMES, SAFE_NAME_SUFFIXES

from messagefoundry import logging_setup, redaction, secretscrub
from messagefoundry.redaction import (
    clamp_untrusted,
    redact,
    redact_untrusted,
    safe_error,
    safe_exc,
    safe_name,
    safe_text,
    safe_text_bound,
)
from tests._cpu_clock import CPU_SAMPLE_FLOOR_SECONDS
from tests.test_log_redaction_secret_domain import PCT_STARTED

#: ``record_property`` warns that ``<properties>`` inside a ``<testcase>`` is outside the xunit2
#: schema, the default family. pytest writes them there all the same, which is where the cost
#: readings below are wanted. The warning fires only for a test that takes the fixture.
pytestmark = pytest.mark.filterwarnings(
    "ignore:record_property is incompatible:pytest.PytestWarning"
)

ADT = (
    "MSH|^~\\&|SENDINGAPP|FAC|RECV|RFAC|20260604||ADT^A01|MSG1|P|2.5.1\r"
    "PID|1||100^^^H^MR||DOE^JANE||19800101|M\r"
)


def test_redact_scrubs_full_hl7_keeps_segment_ids() -> None:
    out = redact(ADT)
    assert "DOE" not in out and "JANE" not in out and "100^^^H^MR" not in out
    assert "MSH" in out and "PID" in out  # segment IDs kept (not PHI, useful)
    assert "[redacted]" in out


def test_redact_field_run_without_segment_header() -> None:
    # a component/field dump (≥2 HL7 delimiters) is redacted even without a segment header
    assert "DOE" not in redact("patient name was DOE^JANE^M today")
    assert redact("mrn 100^^^H^MR here") == "mrn [redacted] here"


def test_redact_passes_through_plain_text() -> None:
    assert redact("connection refused: timeout after 5s") == "connection refused: timeout after 5s"
    assert redact("") == ""


def test_safe_exc_keeps_type_and_redacts_body() -> None:
    out = safe_exc(ValueError(f"cannot parse {ADT}"))
    assert out.startswith("ValueError:")  # exception type preserved
    assert "DOE" not in out and "JANE" not in out


def test_safe_exc_truncates_long_messages() -> None:
    out = safe_exc(RuntimeError("x" * 5000), limit=50)
    assert len(out) < 120 and "(+" in out  # bounded + a truncation marker


def test_safe_exc_bare_exception_is_just_the_type() -> None:
    assert safe_exc(KeyError()) == "KeyError"


def test_safe_text_scrubs_and_bounds_free_text() -> None:
    # safe_text is the string analog of safe_exc (no type prefix) — used for the strict-validation
    # joined errors and the store-layer chokepoint (#120).
    out = safe_text(f"strict error near {ADT}")
    assert "DOE" not in out and "JANE" not in out and "100^^^H^MR" not in out
    long = safe_text("y" * 5000, limit=40)
    assert len(long) < 120 and "(+" in long


def test_safe_text_preserves_nonphi_diagnostics() -> None:
    # The field NAME / non-delimited diagnostic survives (operator diagnosability) — only HL7-field-
    # shaped values (a run of >=2 delimiters) are cut. So an hl7apy "invalid value for PID-3" keeps the
    # field reference while the offending component dump is redacted.
    scrubbed = safe_text("invalid value for field PID-3: 100^^^H^MR")
    assert scrubbed.startswith("invalid value for field PID-3:") and "100^^^H^MR" not in scrubbed
    assert safe_text("hl7 version 2.5.1 != expected 2.3") == "hl7 version 2.5.1 != expected 2.3"


def test_safe_text_is_idempotent_on_safe_exc_output() -> None:
    # The store-layer chokepoint (#120) may re-apply safe_text to an already-safe_exc'd value; it must
    # not reintroduce PHI or garble the type prefix (redact is a fixed point once delimiter runs are gone).
    once = safe_exc(ValueError(f"bad {ADT}"))
    twice = safe_text(once)
    assert twice.startswith("ValueError:") and "DOE" not in twice and "JANE" not in twice


# --- SEC-023: free-text (delimiter-less) PHI heuristic ---------------------------------------------


def test_redact_scrubs_free_text_name_and_dob() -> None:
    # A developer who writes a delimiter-free leak (no |^~&) — a name run + a DOB — is now narrowed:
    # the multi-token name run and the date are scrubbed even with no HL7 structure around them.
    out = redact("patient DOE JANE dob 1980-05-05 not found")
    assert "DOE JANE" not in out and "1980-05-05" not in out
    assert "[redacted]" in out


def test_redact_scrubs_hl7_birthdate_run() -> None:
    # A bare 8-digit HL7 YYYYMMDD birthdate carried in free text is redacted.
    assert "19800101" not in redact("dob 19800101 mismatch")


def test_redact_preserves_operational_text() -> None:
    # Single capitalized/CamelCase operational words and version strings must survive (no false redaction
    # that would garble ordinary ops diagnostics).
    assert redact("connection refused: timeout after 5s") == "connection refused: timeout after 5s"
    assert redact("ValueError raised in Handler archive") == "ValueError raised in Handler archive"
    assert redact("hl7 version 2.5.1 != expected 2.3") == "hl7 version 2.5.1 != expected 2.3"


def test_redact_is_fixed_point() -> None:
    # redact must be a fixed point (the store-layer re-apply chokepoint depends on it): scrubbing an
    # already-scrubbed string is a no-op. Cover both the new free-text path and the existing HL7 fixture.
    name_dob = "patient DOE JANE dob 1980-05-05 not found"
    assert redact(redact(name_dob)) == redact(name_dob)
    assert redact(redact(ADT)) == redact(ADT)


def test_safe_exc_redacts_free_text_phi() -> None:
    # safe_exc flows free-text exception messages through redact: the type is kept; the name run and the
    # date are gone.
    out = safe_exc(ValueError("patient DOE JANE dob 1980-05-05 not found"))
    assert out.startswith("ValueError:")
    assert "DOE JANE" not in out and "1980-05-05" not in out


# --- BACKLOG #1437: the field-run scan must stay linear ---------------------------------------------

#: The pre-fix pattern: possessive quantifiers, no ``(?<![^\s|^~&])`` lookbehind. This is what shipped
#: before #1437, and below it is the live positive control run through the real ``redact``.
#:
#: Controlling against THIS rather than the older non-possessive form is the point. The possessive-only
#: form is the half-fix: it is ~2x faster than fully unguarded and still quadratic. A control that only
#: a fully unguarded pattern could fail would leave a band in which the half-fix cleared both arms,
#: which is exactly the state #1437 found shipped and the old arm could not see.
_PRE_GUARD_FIELD_RUN = re.compile(r"[^\s|^~&]*+[|^~&][^\s|^~&]*+(?:[|^~&][^\s|^~&]*+)+")

#: Length of the delimiter-free run the cost arms measure.
#:
#: A base64 blob is exactly this shape. The base64 alphabet holds none of ``| ^ ~ &`` and no
#: whitespace, so an ``mfb64:v1:`` payload (ADR 0028) quoted into an exception message or a rendered
#: traceback is ONE token to this scan. 16,000 characters is a 12 KiB attachment, which is a small one.
#:
#: **The real input IS capped now, at ``_REDACT_WINDOW`` (BACKLOG #1576), and this fixture sits under
#: that cap on purpose.** It used to be a floor on the worst case rather than the worst case, because
#: ``safe_text`` truncated AFTER ``redact`` had run and the logging handler filter redacted whole
#: rendered tracebacks with no bound at all. Both clamp their input first now, so the worst case a
#: pattern here can be charged is one window — and 16,000 characters is a quarter of one, which keeps
#: these arms measuring the SCAN rather than the bound that now precedes it. Raising this above the
#: window would silently convert them into tests of ``_clamp``.
_HOSTILE_RUN_CHARS = 16_000

#: The one line both cost arms are measured against, sitting between the two costs. The margins run in
#: OPPOSITE directions across it, which is why a single number does the work of two.
#:
#: **Above the line (the production arm) a stall turns a pass into a failure, so the margin is large:**
#: 93x against the worst of 15 samples measured 2026-09-03 (0.000537 s), and the estimate is best-of-5,
#: so a runner would have to stall for 50 ms five separate times inside a 0.5 ms window to fake a red.
#:
#: **Below the line (the control arm) a stall can only help, so the margin stays tighter:** 12.9x
#: against the BEST of 15 samples (0.643 s), and one sample is enough there because noise cannot
#: deflate it.
#:
#: **Deliberately one number rather than a ceiling plus a separate floor.** A floor beneath the ceiling
#: would open a band in which a half-fixed scan cleared both arms. Sharing the line makes the control
#: prove that this exact budget discriminates. If some future CPython makes the pre-guard scan fast
#: enough to slip under it, the control reds, which is the correct thing to be told: at that point the
#: instrument has stopped discriminating and the number needs re-deriving.
#:
#: **Only the arms with a wide margin still read it (BACKLOG #2958).** The credential walk and the
#: frame-cap prose case ran 5 to 10 ms against it, the margin the token walk lost on a loaded runner
#: (#2896). They moved to a CPU-time ratio, ``_CPU_GROWTH_LINE``, and their controls moved with them.
#: Two more moved to a CPU-time ratio after the hosted readings of engine PR 3334, at ``-n 12`` on
#: ubuntu: the frame-cap segment shape (tightest 1.88 times, worst 26.6 ms), on
#: ``_CPU_GROWTH_LINE`` and ``_SEGMENT_CEILING_SECONDS``, and the separator sniff on operational
#: text (tightest 2.7 times, worst 18.5 ms), on its own ``_OPS_GROWTH_LINE`` and
#: ``_OPS_CEILING_SECONDS``.
_SCAN_BUDGET_SECONDS = 0.05


def _tile(unit: str, chars: int) -> str:
    """``unit`` repeated and cut to exactly ``chars`` characters, the tiling the sized fixtures below
    share. Exact for a non-empty ``unit`` and ``chars`` of 0 or more; a negative ``chars`` gives
    the empty string, and an empty ``unit`` raises."""
    return (unit * (chars // len(unit) + 1))[:chars]


def _hostile_free_text() -> str:
    """An exception-shaped message carrying one long delimiter-free run, the input the field-run scan
    is quadratic on.

    The run is built from the base64 alphabet rather than a repeated character so the fixture matches
    the shape that really reaches ``redact``. What makes it hostile is asserted in
    :func:`test_the_hostile_fixture_is_actually_hostile`, which every arm below depends on."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return f"cannot decode mfb64:v1:{_tile(alphabet, _HOSTILE_RUN_CHARS)} at offset 0"


def _longest_token(text: str) -> int:
    """Length of the longest run of characters the field-run scan treats as one token, i.e. carrying no
    delimiter and no whitespace. This is the ONLY property of an input that makes the scan expensive,
    so it is what an arm must assert about its fixture."""
    return max(len(run) for run in re.split(r"[\s|^~&]", text))


def _best_of(work: Callable[[], object], reps: int = 3) -> float:
    """Best-of-``reps`` seconds for ``work``.

    The MINIMUM is the noise-free estimate: a scheduling hiccup can only inflate a sample, never
    deflate one, so one slow slice on a loaded runner cannot fake a red. Every cost arm in this file
    shares it, so the sampling rule is argued once and a change to it lands everywhere."""
    best = float("inf")
    for _ in range(reps):
        start = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - start)
    return best


#: The type of pytest's ``record_property`` fixture, which the BACKLOG #2958 and #3721 cost arms and
#: controls below take. At least the wall-clock ratio arms further down record nothing yet.
_RecordProperty = Callable[[str, object], None]


def _record_reading(
    record_property: _RecordProperty,
    reading: float,
    line: float,
    *,
    over: bool,
    unit: str,
    label: str = "",
    sides: tuple[float, float] | None = None,
) -> None:
    """Write one cost reading into the junit XML as test properties, before the test asserts on it
    (BACKLOG #2958 steps 1, 3 and 5, #3721 step 1).

    A passing arm prints nothing under ``pytest -q``, so no hosted log held a margin to read. Written
    before the assertion, a failing reading lands in the junit as well. ``margin`` is how many times
    the reading clears its line: the line over the reading for an arm held under it, the reading over
    the line for a control held over it. It describes the one assertion on that reading, which is
    strict, so a margin of 1 or under is a red for it. A test with a second bound, such as the
    ceiling, records that bound under its own ``label``. A reading of 0 or under on an arm held under
    its line has no margin, so it records NaN rather than a pass. ``label`` prefixes the names when
    one test reads several inputs. For a CPU-time
    ratio, ``sides`` is ``(large, small)``, each side's best CPU seconds as
    :func:`_interleaved_growth` measured them. Recording changes no reading and no assertion."""
    prefix = f"{label}." if label else ""
    above, below = (reading, line) if over else (line, reading)
    margin = above / below if below > 0 else float("nan")
    record_property(f"{prefix}reading", reading)
    record_property(f"{prefix}line", line)
    record_property(f"{prefix}side", "over" if over else "under")
    record_property(f"{prefix}margin", margin)
    record_property(f"{prefix}unit", unit)
    if sides is not None:
        record_property(f"{prefix}large_cpu_seconds", sides[0])
        record_property(f"{prefix}small_cpu_seconds", sides[1])


#: The line the CPU-time cost arms share. Each arm divides a large input's CPU time by a small one's,
#: and the sizes are chosen so the shipped code and the regression it guards land on opposite sides
#: of 24, each with room. **The number is borrowed, the clock is not:**
#: ``test_the_mrn_pass_stays_linear_and_affordable`` reads the same 24 off a WALL-clock ratio, and
#: keeps its own literal. The operational-text sniff arm reads its own line, ``_OPS_GROWTH_LINE``.
_CPU_GROWTH_LINE = 24.0

#: The absolute ceiling those arms also read, in CPU seconds for the large input. **Ten times the
#: wall-clock budget, on purpose.** The ratio is what the arm is about; this bound keeps a linear
#: path with a ruinous constant from passing. It is the same 0.5 s the MRN arm uses. The
#: operational-text sniff arm reads its own ceiling, ``_OPS_CEILING_SECONDS``, on its small input,
#: and the frame-cap segment arm reads ``_SEGMENT_CEILING_SECONDS`` on its large one.
_CPU_CEILING_SECONDS = 0.5


#: The line between "charged for another thread's hash" and "not". Measured 2026-10-27 (Central) on a
#: 32-way Windows box, twenty runs idle and twenty beside a GIL-holding spinner thread: across a
#: 256 MiB hash the process clock moved 0.094 to 0.156 s idle and 0.250 to 0.344 s beside the
#: spinner, at least 1.9 times over; the sampler's clock read 0.0000 in all forty. A runner with a
#: faster SHA-256 than this box would thin the process side, which is the control, not the arm.
_OTHER_THREAD_LINE_SECONDS = 0.05


def _thread_cpu_sample(
    work: Callable[[], object], clock: Callable[[], float] = time.thread_time
) -> float:
    """CPU seconds per call of ``work``, over one sample at least ``CPU_SAMPLE_FLOOR_SECONDS`` of
    ``clock`` long, for the reason ``tests._cpu_clock`` gives.

    **The CALLING THREAD's clock, not the process clock that helper reads (BACKLOG #3721).** The
    process clock charges every thread in the worker, so a thread an earlier test left running is
    billed to whichever side of a ratio it overlaps. Busy while the small side is sampled and gone
    before the large one, it deflates the ratio, which is the direction that reds a control. The
    readings are under :func:`test_a_credential_search_from_index_0_is_quadratic_on_the_same_line`;
    :func:`test_the_cpu_sample_charges_the_measuring_thread_only` pins the property, reading the
    default of ``clock``, which is a parameter for that reason alone.

    **What it gives up: work moved off the calling thread reads as free.** Every arm on it times a
    call that runs synchronously on the caller's thread, which is the property the event-loop
    argument rests on; a scan moved to a helper thread would need its arm re-derived.

    **Not exact either.** On Windows this clock moves in the same 15.625 ms ticks as the process
    clock, and each tick is charged to whichever thread holds the core at it. For work that runs
    straight through on the calling thread the floor caps that error. For work that blocks, or that
    hands the GIL to a busy thread, the charge is sampled, and a sample can read LOW by tens of
    percent; keeping the minimum then picks the lowest."""
    calls = 0
    start = clock()
    while True:
        work()
        calls += 1
        spent = clock() - start
        if spent >= CPU_SAMPLE_FLOOR_SECONDS:
            return spent / calls


def _interleaved_growth(
    small: Callable[[], object], large: Callable[[], object], large_reps: int = 3
) -> tuple[float, float, float]:
    """``(ratio, large, small)``: the best of at least three ``small`` samples over the best of
    ``large_reps`` ``large`` ones, then each of those two readings alone.

    **Paired rounds in a drawn order, not two blocks (BACKLOG #3721).** In blocks every small sample
    came first, so a slow spell that ended during the test landed on the small side alone and
    deflated the ratio. Each round here takes a small and a large sample, which goes first drawn from
    an unseeded generator, the rule ``_growth_between`` in ``tests/_growth.py``
    measured against a co-tenant with a fixed rhythm. Rounds past ``large_reps`` take a small sample
    alone, so the small side always has three. A spell covering every sample of one side still moves
    the ratio; nothing that keeps a minimum per side can cancel that."""
    if large_reps < 1:
        raise ValueError(
            f"large_reps must be at least 1, not {large_reps}: no sample is no reading"
        )
    order = random.Random()
    best_small = best_large = float("inf")
    for rep in range(max(3, large_reps)):
        sides = [True, False] if rep < large_reps else [True]
        order.shuffle(sides)
        for is_small in sides:
            if is_small:
                best_small = min(best_small, _thread_cpu_sample(small))
            else:
                best_large = min(best_large, _thread_cpu_sample(large))
    return best_large / best_small, best_large, best_small


def test_the_cpu_sample_charges_the_measuring_thread_only() -> None:
    """The property :func:`_thread_cpu_sample` exists for (BACKLOG #3721), with the process clock as
    its control.

    The measuring thread waits while a second thread hashes 256 MiB, which ``hashlib`` does without
    the GIL. The sampler's clock must barely move across that wait: a thread asleep in ``join`` is
    charged no tick. The process clock must move by the hash, which is what proves the other thread
    really burned CPU; without that control, a hash too cheap to see would pass this arm too. The
    wait is read once rather than sampled to a floor, because a thread that blocks is charged by
    sampling, and a ratio of such samples read 0.8 to 9.4 under review.

    Measured 2026-10-27 (Central) on a 32-way Windows box: see the figures beside the line."""
    clock = inspect.signature(_thread_cpu_sample).parameters["clock"].default
    block = bytes(64 << 20)

    def hash_four_times() -> None:
        for _ in range(4):
            hashlib.sha256(block).digest()

    helper = threading.Thread(target=hash_four_times)
    before_sampler, before_process = clock(), time.process_time()
    helper.start()
    helper.join()
    on_sampler = clock() - before_sampler
    on_process = time.process_time() - before_process

    assert on_process > _OTHER_THREAD_LINE_SECONDS, (
        f"the process clock moved {on_process:.4f}s across the hash, so this fixture no longer shows "
        f"a second thread's work at all"
    )
    assert on_sampler < _OTHER_THREAD_LINE_SECONDS, (
        f"the CPU sample's clock moved {on_sampler:.4f}s while its thread waited on another thread's "
        f"work, which is how a leftover thread deflates a growth ratio"
    )


def _redact_seconds(reps: int) -> float:
    """Best-of-``reps`` seconds for the shipping ``redact`` on the hostile message."""
    text = _hostile_free_text()
    return _best_of(lambda: redaction.redact(text), reps)


def test_the_hostile_fixture_is_actually_hostile() -> None:
    """Non-vacuity for the two cost arms, and the whole reason #1437 exists.

    **The arm this replaced timed ``"A " * 5000`` against a 1.0 s bound.** Its longest token is ONE
    character, so no quantifier in the module has anything to backtrack or restart over: the pre-guard
    pattern, the shipped pattern and a deliberately broken one all finish that input in under a
    millisecond. The arm asserted a linear-scan property using an input on which every candidate is
    trivially linear, so from ``2a6693f33`` (2026-08-13) to #1437 it passed green over a quadratic
    scan.

    A cost arm is only as good as the token length of its fixture, so assert that directly."""
    hostile = _hostile_free_text()
    assert _longest_token(hostile) >= _HOSTILE_RUN_CHARS, (
        f"the fixture's longest delimiter-free token is {_longest_token(hostile)}, under the "
        f"{_HOSTILE_RUN_CHARS} the cost arms are calibrated against. A shorter token makes both arms "
        f"cheap and the budget stops measuring anything."
    )
    assert _longest_token("A " * 5000) == 1  # the replaced arm's input, for the record


def test_a_delimiter_free_run_stays_inside_the_scan_budget(
    record_property: _RecordProperty,
) -> None:
    """A long run carrying no ``| ^ ~ &`` must not cost the field-run scan quadratic time.

    ``redact`` is installed as a **logging handler filter** (``messagefoundry.logging_setup``), so it
    runs synchronously on whatever emitted the record, which for the engine is the asyncio event loop.
    A quadratic scan here is a whole-engine stall, not a slow log line, and the run is
    attacker-influenceable because a Router or Handler can raise with a message built from the received
    body (ADR 0028 base64 carriage makes that body one token).

    The input is bounded to one window before it reaches this scan now (BACKLOG #1576), so a quadratic
    scan would cost a window rather than a frame cap. That is a smaller stall, not an acceptable one —
    a window of the shape below is 64 KiB, sixteen times this fixture — which is why the guard #1437
    put in stays and this arm stays with it.

    **This replaced a one-sample wall-clock assertion, and both halves of it were wrong.** The old arm
    took a single sample of an input whose longest token was one character and compared it to a bare
    ``< 1.0`` literal. It could not fail for the reason it named, and it did not: measured 2026-09-03,
    the shipped scan cost **1.05 s** on a 20,000-character run while that arm passed in under a
    millisecond.

    **Kept on the budget because the margin is wide (BACKLOG #2958).** Re-measured best-of-5 on
    2026-10-13, three runs on an unloaded Windows box: 0.77 to 1.19 ms, at least 42 times under the
    line. The token walk that failed #2896 had about 7 times."""
    seconds = _redact_seconds(5)
    _record_reading(record_property, seconds, _SCAN_BUDGET_SECONDS, over=False, unit="s")
    assert seconds < _SCAN_BUDGET_SECONDS, (
        f"redacting one {_HOSTILE_RUN_CHARS}-character delimiter-free run cost {seconds:.4f}s of the "
        f"event loop against a {_SCAN_BUDGET_SECONDS}s budget"
    )


def test_the_pre_guard_pattern_blows_that_same_budget(
    monkeypatch: pytest.MonkeyPatch, record_property: _RecordProperty
) -> None:
    """Live positive control: the SAME message and the SAME budget, with the ``(?<![^\\s|^~&])``
    lookbehind removed from the shipping path.

    Without it the arm above is unfalsifiable. A budget nothing on this input could ever exceed would
    pass while measuring nothing, and so would a fixture that had quietly stopped being hostile, which
    is precisely how the replaced arm passed. This one patches the module global ``redact`` reads, so
    the whole shipping path runs pre-guard rather than a regex held off to one side.

    One rep, deliberately. The assertion is that the scan is SLOW, so noise moves it the safe way."""
    monkeypatch.setattr(redaction, "_HL7_FIELD_RUN", _PRE_GUARD_FIELD_RUN)
    seconds = _redact_seconds(1)
    _record_reading(record_property, seconds, _SCAN_BUDGET_SECONDS, over=True, unit="s")
    assert seconds > _SCAN_BUDGET_SECONDS, (
        f"the pre-guard pattern redacted the hostile run in {seconds:.4f}s, inside the "
        f"{_SCAN_BUDGET_SECONDS}s budget. The budget no longer separates a linear scan from a "
        f"quadratic one, so the arm above is not measuring anything"
    )


@pytest.mark.parametrize(
    "line",
    [
        "MSH|^~\\&|SENDINGAPP|FAC|RECV|RFAC|20260604||ADT^A01|MSG1|P|2.5.1",
        "PID|1||100^^^H^MR||DOE^JANE||19800101|M",
        "OBX|1|NM|GLU^Glucose^L||99|mg/dL|70-110|N|||F",
        "patient name was DOE^JANE^M today",
        "mrn 100^^^H^MR here",
        "invalid value for field PID-3: 100^^^H^MR",
        "hl7apy: bad value (100^^^H^MR) in ADT_A01",
        "connection refused: timeout after 5s",
        "hl7 version 2.5.1 != expected 2.3",
        "abc|def",  # one delimiter: below the >=2 threshold, must stay untouched
        "a|b|c",
        "a|b|c|d e|f|g",
        "x^y trailing^ ^leading",
        "\tx|y|z\n",
        "^^^",
        "|",
        "[redacted]",
        "no-delims-at-all",
    ],
)
def test_the_linear_scan_guard_does_not_change_what_is_redacted(line: str) -> None:
    """The ``(?<![^\\s|^~&])`` guard must be a pure performance change.

    The lookbehind is the exact complement of the character class that follows it, so it can only
    forbid starts that could never have produced a different span. That is an argument, not evidence,
    and this is a PHI control, so pin the behaviour against the pattern it replaced. A ``\\b`` guard
    would have been the tempting spelling and would NOT be equivalent: ``-``, ``.`` and ``:`` are word
    boundaries but also live inside ``[^\\s|^~&]``, so ``\\b`` would drop them from the front of a
    redacted span."""
    assert redaction._HL7_FIELD_RUN.sub("[redacted]", line) == _PRE_GUARD_FIELD_RUN.sub(
        "[redacted]", line
    )


# --- BACKLOG #1572: read the delimiters MSH declares, do not assume them ----------------------------

#: A message whose FIELD separator is custom (``*``) but whose encoding characters are the defaults
#: (``^~\&``). The MSH segment still carries ``^``, ``~`` and ``&``, so the hardcoded field-run pattern
#: fires on that one line by coincidence and the header looks scrubbed. The PID segment carries no
#: default delimiter at all, so its identifiers walk straight through.
#:
#: **Calibrate to the fixture below, not to this one.** The BACKLOG row's own example had this shape
#: and therefore understated the defect.
ADT_CUSTOM_FIELD_SEP = (
    "MSH*^~\\&*SENDINGAPP*FAC*RECV*RFAC*20260604**ADT^A01*MSG1*P*2.5.1\r"
    "PID*1**MRN12345*DOE*JANE*19800101*M\r"
)

#: A message whose encoding characters are custom TOO (``$`` component, ``@`` repetition, ``#`` escape,
#: ``%`` subcomponent). Nothing here contains ``| ^ ~ &``, so before #1572 the only thing the redactor
#: removed was the 8-digit date run: the record identifier, the surname and the given name all survived
#: ``safe_exc``, the installed four-filter logging chain, and the support-bundle redactor.
ADT_FULLY_CUSTOM = (
    "MSH*$@#%*SENDINGAPP*FAC*RECV*RFAC*20260604**ADT$A01*MSG1*P*2.5.1\r"
    "PID*1**MRN12345$$$H$MR**DOE$JANE**19800101*M\r"
)

#: The synthetic identifiers both fixtures carry. No real PHI (PHI.md §9).
_CUSTOM_IDENTIFIERS = ("MRN12345", "DOE", "JANE")

#: Ordinary operational text a redactor must never touch, and the reason this fix SNIFFS rather than
#: widening :data:`~messagefoundry.redaction._HL7_FIELD_RUN`'s character class. Widening it to cover
#: ``*``/``$``/``@``/``%`` costs almost nothing in CPU and scrubs every line below, wrecking the two
#: artefacts designed to leave the box (the support bundle and the forwarded log stream).
_OPERATIONAL_LINES = (
    "2026-09-11T04:12:07Z INFO     messagefoundry.pipeline: IB_ACME_ADT started",
    "loaded config from C:/ProgramData/MessageFoundry/config/connections.toml",
    "GET https://fhir.example.org/Patient?identifier=urn:oid:1.2.3 -> 200 in 41ms",
    "connect 192.0.2.10:2575 failed: WinError 10061",
    "retry 3/5 scheduled at 04:12:37 (backoff 2.5s)",
    "ValueError raised in Handler archive",
    "hl7 version 2.5.1 != expected 2.3",
)


def _pre_sniff_redact(text: str) -> str:
    """``redact`` exactly as it shipped BEFORE #1572: the four hardcoded-delimiter passes, in order.

    This is the byte-identity control. The fix must add a pass that fires only when MSH declares a
    delimiter outside ``| ^ ~ &``; on everything else the output has to be unchanged down to the byte,
    or the fix has quietly become the character-class widening it was chosen instead of."""
    if not text:
        return text
    scrubbed = redaction._HL7_SEGMENT.sub(lambda m: f"{m.group(1)}|[redacted]", text)
    scrubbed = redaction._HL7_FIELD_RUN.sub("[redacted]", scrubbed)
    scrubbed = redaction._DATE_RUN.sub("[redacted]", scrubbed)
    return redaction._NAME_RUN.sub("[redacted]", scrubbed)


def _custom_delimiter_message(segments: int) -> str:
    """A fully-custom-delimiter message of ``segments`` OBX segments, for the cost arm. Long, one
    whitespace-free token per line -- the shape the separator-aware scan is measured against."""
    header = "MSH*$@#%*SENDINGAPP*FAC*RECV*RFAC*20260604**ORU$R01*MSG1*P*2.5.1\r"
    body = "".join(
        f"OBX*{i}*NM*GLU$Glucose$L**99*mg/dL*70-110*N***F\r" for i in range(1, segments + 1)
    )
    return header + body


@pytest.mark.parametrize("message", [ADT_CUSTOM_FIELD_SEP, ADT_FULLY_CUSTOM])
def test_redact_scrubs_a_custom_delimiter_message(message: str) -> None:
    """Both custom-delimiter shapes: the identifiers must be gone, the segment IDs must stay.

    A deploying site with a custom-delimiter feed would otherwise have these reach its logs whenever a
    Router or Handler raised carrying the body."""
    out = redact(message)
    for identifier in _CUSTOM_IDENTIFIERS:
        assert identifier not in out, f"{identifier!r} survived redaction of {message!r}"
    assert "PID" in out and "[redacted]" in out  # segment IDs kept (not PHI, useful)


@pytest.mark.parametrize("message", [ADT_CUSTOM_FIELD_SEP, ADT_FULLY_CUSTOM])
def test_safe_exc_scrubs_a_custom_delimiter_message(message: str) -> None:
    """The realistic vector, end to end: user code raises with the body interpolated in."""
    out = safe_exc(ValueError(f"cannot transform {message}"), limit=10_000)
    assert out.startswith("ValueError:")
    for identifier in _CUSTOM_IDENTIFIERS:
        assert identifier not in out


@pytest.mark.parametrize("message", [ADT_CUSTOM_FIELD_SEP, ADT_FULLY_CUSTOM])
def test_the_support_bundle_redactor_scrubs_a_custom_delimiter_message(message: str) -> None:
    """The support path (``messagefoundry.support.redact``) delegates its PHI pass to ``redact``, so it
    inherits the fix. Pinned here because a support bundle is one of the two artefacts designed to
    leave the box, and it reads a log line at a time."""
    from messagefoundry.support.redact import redact_log_line

    out = redact_log_line(f"ERROR pipeline: cannot transform {message}")
    for identifier in _CUSTOM_IDENTIFIERS:
        assert identifier not in out


@pytest.mark.parametrize("message", [ADT_CUSTOM_FIELD_SEP, ADT_FULLY_CUSTOM])
def test_redact_is_a_fixed_point_on_a_custom_delimiter_message(message: str) -> None:
    """``safe_text`` re-applies ``redact`` at the store-layer chokepoint, so the separator-aware pass
    must not keep rewriting its own output. The second pass sniffs an already-scrubbed MSH, finds no
    delimiter declaration, and does nothing."""
    assert redact(redact(message)) == redact(message)


@pytest.mark.parametrize(
    "line",
    [
        *_OPERATIONAL_LINES,
        ADT,
        "MSH|^~\\&|SENDINGAPP|FAC|RECV|RFAC|20260604||ADT^A01|MSG1|P|2.5.1",
        "PID|1||100^^^H^MR||DOE^JANE||19800101|M",
        "patient DOE JANE dob 1980-05-05 not found",
        "mrn 100^^^H^MR here",
        "abc|def",
        "a|b|c",
        "[redacted]",
        "no-delims-at-all",
        "",
        # Prose that MENTIONS a segment id. A looser sniff read a delimiter set out of these and
        # over-redacted the line -- measured against this module's own docstrings while building the
        # fix, and the reason the encoding-characters field is pinned to its conformant width.
        "#: a 3-char segment ID (``MSH``/``PID``/``OBX``) followed by the field separator",
        "the delimiters are **read from MSH** rather than assumed",
        "see MSH-1 and MSH-2, at the offsets HL7 declares them",
        "MSH||A|B",  # a degenerate empty MSH-2: nothing to recover, and all defaults anyway
    ],
)
def test_the_separator_sniff_leaves_default_delimiter_output_byte_identical(line: str) -> None:
    """The sniff must be inert on everything that does not declare a non-default delimiter.

    This is the arm that fails if someone reaches for the obvious fix and widens the hardcoded
    character class instead. Widening scrubs ISO timestamps, ``C:/`` paths, ``https://`` URLs and
    ``host:port`` out of ordinary operational text; sniffing cannot, because the extra pass never runs
    on text with no custom-delimiter MSH in it."""
    assert redact(line) == _pre_sniff_redact(line)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("MSH|^~\\&|A|B", frozenset("|^~&")),  # the defaults, read rather than assumed
        ("MSH|^~\\&#|A|B", frozenset("|^~&")),  # 2.7 truncation char is not a field boundary
        ("MSH*$@#%*A*B", frozenset("*$@%")),  # fully custom; the escape char (#) is skipped
        ("MSH*^~\\&*A*B", frozenset("*^~&")),  # custom field separator, default encoding chars
        ("BHS+$@#%+A", frozenset("+$@%")),  # a batch header declares the same delimiters
        ("no header here at all", frozenset()),  # the headerless residual
        ("the delimiters are **read from MSH** rather than assumed", frozenset()),
    ],
)
def test_the_sniff_reads_what_the_header_declares(text: str, expected: frozenset[str]) -> None:
    """Isolates the sniff from the passes that consume it, so a regression in either is visible."""
    assert redaction._sniff_delimiters(text) == expected


def test_disabling_the_sniff_restores_the_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live negative control, and the reason the arms above are not vacuous.

    With the sniff stubbed out to find nothing, the separator-aware pass never runs and the fully-custom
    fixture leaks every identifier again -- while the default-delimiter output is unchanged either way.
    That pairing is the whole claim: the new pass is what closes #1572, and it is doing nothing at all
    to the default path."""
    monkeypatch.setattr(redaction, "_sniff_delimiters", lambda text: frozenset())
    leaked = redaction.redact(ADT_FULLY_CUSTOM)
    for identifier in _CUSTOM_IDENTIFIERS:
        assert identifier in leaked, (
            f"{identifier!r} was scrubbed with the sniff disabled, so something OTHER than the "
            f"separator-aware pass is removing it and the arms above are not measuring the fix"
        )
    assert redaction.redact(ADT) == _pre_sniff_redact(ADT)


def test_the_separator_sniff_stays_inside_the_scan_budget(
    record_property: _RecordProperty,
) -> None:
    """Cost on a long fully-custom message, where the sniff runs and the extra pass fires, against
    the ``_SCAN_BUDGET_SECONDS`` line the #1437 arms use, best-of-5 for the same reason: a
    scheduling hiccup can only inflate a sample.

    **Kept on the budget because the margin is wide (BACKLOG #2958).** Measured 2026-10-13, three
    runs on an unloaded Windows box: 0.66 to 0.79 ms, at least 63 times under the line. The other
    input this arm read, operational text with no MSH, moved to
    ``test_the_separator_sniff_on_operational_text_grows_linearly``, because its hosted margin was
    the thin one. Its reading keeps the ``custom`` label it had beside that input."""
    custom = _custom_delimiter_message(300)
    best = _best_of(lambda: redact(custom), 5)
    _record_reading(
        record_property, best, _SCAN_BUDGET_SECONDS, over=False, unit="s", label="custom"
    )
    assert best < _SCAN_BUDGET_SECONDS, (
        f"redacting {len(custom)} characters of a 300-segment custom message cost {best:.4f}s of "
        f"the event loop against a {_SCAN_BUDGET_SECONDS}s budget"
    )

    assert "MRN12345" not in redact(custom) and "Glucose" not in redact(custom)


#: The line the operational-text arm reads, for its 16 times pair. **Its own number, not
#: ``_CPU_GROWTH_LINE``**: an 8 times pair against 24 left a linear ``redact`` and a quadratic sniff
#: each about 2 times from the line on an unloaded box, thinner than the wall-clock margin the arm
#: left. At 16 times, linear reads about 16 and a dominant quadratic cost up to 256; 64 is their
#: geometric middle. The readings are in the arm's and the control's docstrings.
_OPS_GROWTH_LINE = 64.0

#: The absolute bound the operational-text arm reads, in thread CPU seconds for its SMALL input, the
#: block the budget arm used to time. **The same number as ``_SCAN_BUDGET_SECONDS``**, not
#: ``_CPU_CEILING_SECONDS``, which is ten times looser than the budget on the same block. A
#: separate literal, because it is read on another clock: a re-derived wall-clock budget does not
#: move it. The readings and the margin are in the arm's docstring.
_OPS_CEILING_SECONDS = 0.05


def _ops_texts() -> tuple[str, str]:
    """``(small, large)``: 40 and 640 copies of the operational lines, checked against the SHIPPED
    sniff, so call it before any mutant is patched in.

    The small side is the block the budget arm used to time, about 15,600 characters."""
    small_text = "\n".join(_OPERATIONAL_LINES * 40)
    large_text = "\n".join(_OPERATIONAL_LINES * 640)
    assert len(small_text) > 15_000
    assert redaction._sniff_delimiters(large_text) == frozenset(), (
        "the operational text declares delimiters, so the arm no longer measures the no-header path"
    )
    return small_text, large_text


def _ops_text_growth(texts: tuple[str, str], large_reps: int = 3) -> tuple[float, float, float]:
    """``(ratio, large, small)``: CPU seconds for ``redact`` on the large text of
    :func:`_ops_texts`, over the same for the small one, then each reading alone, as
    :func:`_interleaved_growth` reads them.

    ``redact`` has no window, so a linear pass reads about 16. **A quadratic cost reads over the
    line only once it is large enough**: a sniff rescanning every 256th prefix read 99 to 111, and
    every 512th, about a quarter of ``redact``'s linear cost at the small side, read 61 to 81,
    astride the line; a smaller quadratic constant passes."""
    small_text, large_text = texts
    return _interleaved_growth(lambda: redact(small_text), lambda: redact(large_text), large_reps)


def test_the_separator_sniff_on_operational_text_grows_linearly(
    record_property: _RecordProperty,
) -> None:
    """Cost on ordinary operational text carrying no MSH, where the sniff runs and finds nothing, on
    a CPU-time ratio rather than the 0.05 s budget (BACKLOG #2958 step 2), because the hosted
    wall-clock margin was thin; the hosted readings are in the comment on ``_SCAN_BUDGET_SECONDS``.

    Measured 2026-11-26 (Central) on a 32-core Windows box, over fifteen runs: a ratio of 12 to
    19.4, at least 3.3 times under ``_OPS_GROWTH_LINE``. Over fifteen more, ten of this arm alone
    and five inside a ``pytest -n 12`` run of this file, 2.33 to 3.03 ms of CPU for the small side,
    the slowest in both conditions: at least 0.05 / 0.00303 = 16.5 times under
    ``_OPS_CEILING_SECONDS``.

    **The ceiling is read on the small side, at the budget's number**, the block and the number the
    budget arm used. What changed is the clock, thread CPU time rather than wall time, and that has
    a cost: time the thread spends blocked, on a lock, a sleep or a joined helper thread, stalls the
    event loop but is charged almost nothing, so neither bound here reads it. A loaded runner still
    inflates CPU seconds by a factor, through cache and frequency loss, and that factor has the
    16.5 times above locally. The ``-n 12`` run did not oversubscribe the 32 cores, and no hosted
    CPU reading exists yet; the hosted wall readings are a best single call, a different statistic,
    so they do not bound it. A quadratic cost is the ratio's to catch.

    **The ratio guards every pass ``redact`` makes over this text, not the sniff alone**, for a
    quadratic cost as large as ``_ops_text_growth`` says."""
    texts = _ops_texts()
    growth, large, small = _ops_text_growth(texts)
    _record_reading(
        record_property, growth, _OPS_GROWTH_LINE, over=False, unit="ratio", sides=(large, small)
    )
    _record_reading(
        record_property,
        small,
        _OPS_CEILING_SECONDS,
        over=False,
        unit="cpu_s",
        label="small_ceiling",
    )
    assert growth < _OPS_GROWTH_LINE, (
        f"redact on 16 times the operational text cost {growth:.1f} times as much, over the "
        f"{_OPS_GROWTH_LINE} line -- a pass is no longer linear in the text"
    )
    assert small < _OPS_CEILING_SECONDS, (
        f"redact on {len(texts[0])} characters of operational text cost {small:.4f} CPU seconds "
        f"against a {_OPS_CEILING_SECONDS}s ceiling"
    )


def test_control_a_sniff_that_rescans_every_128th_prefix_crosses_the_same_line(
    monkeypatch: pytest.MonkeyPatch, record_property: _RecordProperty
) -> None:
    """Non-vacuity for the arm above: the regression it guards, run on the same pair, the same clock
    and the same line.

    The mutant sniff reads the whole text with the shipped sniff, then every 128th prefix of it, so
    it returns exactly what the shipped one does at a cost quadratic in the text. Measured
    2026-11-26 (Central) on a Windows box, over twelve runs: 135 to 177, at least 2.1 times over the
    line; every 64th prefix read 105 to 188, no wider at its floor, at nearly twice the cost. One
    rep for the large side, because a slow sample there only helps this assertion."""
    texts = _ops_texts()
    shipped = redaction._sniff_delimiters

    def rescanning_sniff(text: str) -> frozenset[str]:
        found: set[str] = set(shipped(text))
        for end in range(0, len(text), 128):
            found |= shipped(text[:end])
        return frozenset(found)

    monkeypatch.setattr(redaction, "_sniff_delimiters", rescanning_sniff)
    growth, large, small = _ops_text_growth(texts, large_reps=1)
    _record_reading(
        record_property, growth, _OPS_GROWTH_LINE, over=True, unit="ratio", sides=(large, small)
    )
    assert growth > _OPS_GROWTH_LINE, (
        f"a sniff quadratic in the text cost only {growth:.1f} times as much on 16 times the "
        f"operational text, under the {_OPS_GROWTH_LINE} line the arm clears -- the pair no longer "
        f"discriminates and the line needs re-deriving"
    )


# --- BACKLOG #2958 step 4: the field-run and segment patterns stay linear, read with no clock ----------
#
# ``_delimiter_patterns`` compiles the separator-aware segment and field-run patterns at runtime, from
# the delimiter set a message declares, so the ReDoS scanner cannot read them
# (``tests/test_security_static.py``, ``_UNSCANNABLE_RE_PATTERNS``). The sniff cost arms above time
# ``redact`` on two inputs, and no input they carry puts the separator-aware field run on a long
# delimiter-free token. The arms below read the compiled patterns themselves, for real declared
# delimiter sets and for the hardcoded pair, with a character meter and no clock, plus two structural
# reads of the parsed patterns: the nesting the meters cannot see, and a stated shape of each
# pattern. Neither structural read covers every shape that would make a scan super-linear; each
# names some of the shapes it misses.

#: Headers whose declared delimiters reach outside the defaults, so ``redact`` runs the
#: separator-aware pass on them, keyed by test id. The dash and backslash headers declare a class
#: metacharacter as the field separator, which ``re.escape`` must neutralise before it is spliced
#: into a character class. The sniff refuses ``[`` and ``]`` (``_UNSAFE_DELIMITERS``).
_LINEARITY_HEADERS = {
    "custom-star": "MSH*$@#%*SENDINGAPP",
    "custom-dash": "MSH-^~\\&-SENDINGAPP",
    "custom-backslash": "MSH\\^~#&\\SENDINGAPP",
}

#: Length of the inputs the meters read. Small on purpose: the meter counts characters rather than
#: timing them, so a short input discriminates as well as a long one, and the quadratic controls stay
#: cheap to run. A multiple of 8, because the controls also read half of it and the segment meter
#: builds its line from 4-character headers.
_LINEARITY_CHARS = 2_000

#: What ends the segment meter's lines after the first: a line break, then one more segment. A
#: regression that anchors the segment to the end of the string is linear on a line that ends the
#: string, and one that requires a line break is linear on a line that has one, so the meter reads a
#: line of each kind. Both breaks are read, because one that accepts a carriage return or the end of
#: the string (``(?=\r|\Z)``) is linear on those lines and quadratic on a line-feed-ended one
#: (BACKLOG #2958 step 6 item a).
_SEGMENT_LINE_ENDS = ("\rOBX{}xyz", "\nOBX{}xyz")


class _LinearityCase(NamedTuple):
    """The patterns an arm case reads, and what the meters need to build their inputs."""

    delimiters: frozenset[str]
    separator: str
    segment: re.Pattern[str]
    field_run: re.Pattern[str]


def _linearity_case(case: str) -> _LinearityCase:
    """A header's separator-aware pair, read through the same sniff and union ``redact`` uses, or
    ``"hardcoded"`` for the default-delimiter pair every ``redact`` call runs first."""
    if case == "hardcoded":
        return _LinearityCase(
            redaction._DEFAULT_DELIMITERS, "|", redaction._HL7_SEGMENT, redaction._HL7_FIELD_RUN
        )
    header = _LINEARITY_HEADERS[case]
    declared = redaction._sniff_delimiters(header)
    assert not declared <= redaction._DEFAULT_DELIMITERS, (
        f"{header!r} declares only default delimiters, so redact never runs the separator-aware pass "
        f"on it and an arm reading it measures nothing"
    )
    delimiters = declared | redaction._DEFAULT_DELIMITERS
    sniffed = redaction._MSH_DELIMITERS.search(header)
    assert sniffed is not None
    return _LinearityCase(
        delimiters, sniffed.group("fs"), *redaction._delimiter_patterns(delimiters)
    )


def _field_run_guard(field_run: re.Pattern[str]) -> tuple[str, str]:
    """``(guard, class spelling)``: the field run's leading lookbehind and the delimiter spelling
    inside it, read from the compiled pattern rather than re-derived, so a control edits what ships."""
    opener = r"(?<![^\s"
    assert field_run.pattern.startswith(opener), (
        f"{field_run.pattern!r} no longer opens with the guard the controls edit"
    )
    guard = field_run.pattern[: field_run.pattern.index("])") + 2]
    return guard, guard[len(opener) : -2]


def _delimiter_free_run(delimiters: frozenset[str], chars: int) -> str:
    """``chars`` characters holding no delimiter and no whitespace: one token to the field run. It
    carries every printable ASCII character the set does not declare, so a guard that admits a start
    after any one of them has somewhere to admit it. A guard that admits one only after a non-ASCII
    character is not seen."""
    alphabet = "".join(c for c in string.printable if not c.isspace() and c not in delimiters)
    return _tile(alphabet, chars)


def _field_run_reads(field_run: re.Pattern[str], delimiters: frozenset[str], chars: int) -> int:
    """Characters ``field_run`` reads, on the largest of its inputs of about ``chars`` characters.

    **One delimiter-free token.** Each start the engine admits past the guard is charged the rest of
    the token, which the run's first repetition reads before the start can succeed or fail. Which
    starts are admitted is read from the compiled pattern, not modelled: the token is followed by two
    more delimited fields, so an admitted start MATCHES and a refused one does not.

    **One-character words.** The guard admits a start after each white space character, which is
    correct; what keeps it cheap is that the run class stops at the next one. Each start is charged
    what it matched, so a run class widened over whitespace, which matches from every word to the
    end, is charged that. The words are read once per ASCII white space character, each line
    separated by one of them alone, so a run class narrowed from ``\\s`` to a literal space crosses
    the tabs or line breaks of a line and is charged that too (BACKLOG #2958 step 6 item b). The
    non-ASCII white space characters share ONE line (:data:`_NON_ASCII_WHITESPACE`), so a class
    that crosses only one of them is not seen.

    The charge per start is the model. A start that re-reads its token more than once, the nested
    shape, is not seen; :func:`test_the_field_run_and_segment_patterns_nest_no_repetition_as_shipped`
    reads it."""
    delimiter = min(delimiters)
    fields = f"{delimiter}x{delimiter}y"
    run = _delimiter_free_run(delimiters, chars)
    probe = run + fields
    assert field_run.fullmatch(probe), (
        f"{field_run.pattern!r} does not take the probe from its first character, so an admitted start "
        f"would not show as a match and the meter would read zero"
    )
    token = sum(chars - start for start in range(chars) if field_run.match(probe, start))
    spaced = 0
    for spaces in (*_WHITESPACE, _NON_ASCII_WHITESPACE):
        words = "".join(f"a{spaces[i % len(spaces)]}" for i in range(chars // 2 - 1))
        words += "a" + fields
        spaced = max(
            spaced,
            sum(
                match.end() - start
                for start in range(len(words))
                if (match := field_run.match(words, start)) is not None
            ),
        )
    return max(token, spaced)


#: Every ASCII character ``\s`` matches, each separating one of the field-run meter's word lines:
#: the six usual ones and the four information separators ``\x1c`` to ``\x1f``, the first of
#: which is MLLP's end-of-block byte. Read from ``re`` rather than listed.
_WHITESPACE = "".join(c for c in map(chr, range(128)) if re.match(r"\s", c))

#: The non-ASCII characters ``\s`` matches (none is past U+3000), separating the words of ONE
#: more line in turn, such as NBSP and U+2028. A run class narrowed to ASCII white space crosses
#: them all on that line; one that leaves out a single non-ASCII character is not seen.
_NON_ASCII_WHITESPACE = "".join(c for c in map(chr, range(128, 0x3001)) if re.match(r"\s", c))


def _segment_reads(segment: re.Pattern[str], separator: str, chars: int) -> int:
    """Characters ``segment`` reads, on the largest of three inputs of ``chars`` characters: a line
    of segment headers over ``separator`` (``OBX*OBX*...``) that ends the string, and one ended by
    each of :data:`_SEGMENT_LINE_ENDS`.

    The sweep is ``finditer``'s: from each position the segment header occurs at, a match reads its
    own span and the sweep resumes after it, and a start that fails is charged the rest of its line,
    which ``[^\\r\\n]*`` reads before anything after it can fail. Which starts match is read from the
    compiled pattern. The header oracle is spelled here rather than borrowed from the pattern, so a
    pattern that stops matching a header is charged for the start instead of skipping it. That is
    also the meter's stated false red: a linear pattern that refuses ``OBX`` early would be charged
    as if it had read to the end of the line, so a change to what counts as a segment re-derives
    this meter rather than reading its red as quadratic."""
    ends = [end.format(separator) for end in _SEGMENT_LINE_ENDS]
    unfit = [len(end) for end in ends if (chars - len(end)) % 4]
    assert chars % 4 == 0 and not unfit, (
        f"{chars} characters do not split into 4-character headers, alone or before line ends "
        f"of {unfit} characters, so the meter cannot build its lines; _LINEARITY_CHARS and its "
        f"half, which a reading over the line also reads, must each split"
    )
    header = re.compile(rf"\bOBX{re.escape(separator)}")
    readings = []
    for text in (
        f"OBX{separator}" * (chars // 4),
        *(f"OBX{separator}" * ((chars - len(end)) // 4) + end for end in ends),
    ):
        assert len(text) == chars and header.search(text) is not None
        reads = 0
        pos = 0
        while (found := header.search(text, pos)) is not None:
            start = found.start()
            match = segment.match(text, start)
            if match is None:
                breaks = [i for i in (text.find("\r", start), text.find("\n", start)) if i >= 0]
                reads += min(breaks, default=len(text)) - start
                pos = start + 1
            else:
                reads += match.end() - start
                pos = max(match.end(), start + 1)
        readings.append(reads)
    return max(readings)


def _check_reads(reads: Callable[[int], int], what: str) -> None:
    """Both arms' assertion, on a reading taken at :data:`_LINEARITY_CHARS`: at most one read of each
    character. A control reads the same line through the same call.

    A reading over the line is read again at half the input, so the failure says which it is: reads
    that more than tripled when the input doubled are quadratic again, and reads that did not are
    reported as a constant factor, such as each character read twice (BACKLOG #2958 step 6 item
    e), or a quadratic term still small at this size, which two readings cannot tell apart. The line is at
    most one read of each character either way, so the shipped token reading sits on it, at no
    margin, by design: it reads each character once (item f)."""
    large = reads(_LINEARITY_CHARS)
    if large <= _LINEARITY_CHARS:
        return
    small = reads(_LINEARITY_CHARS // 2)
    assert large <= 3 * small, (
        f"{what} read {large} characters of a {_LINEARITY_CHARS}-character input, and {small} of half "
        f"of it, so a start re-read what an earlier start read and the scan is quadratic again "
        f"(BACKLOG #1437)"
    )
    raise AssertionError(
        f"{what} read {large} characters of a {_LINEARITY_CHARS}-character input, and {small} of half "
        f"of it: at most three times as many for twice the input, so more than one read of each "
        f"character by a constant factor, or a quadratic term still small at this size"
    )


def _assert_read_red_and_quadratic(reads: Callable[[int], int], what: str) -> None:
    """A control's two claims: the arms' own assertion reds on the regressed pattern, and the
    pattern's reads grow quadratically when the input doubles, so the red is not a constant factor.
    Each size is read once, cached for both claims."""
    reads = functools.cache(reads)
    with pytest.raises(AssertionError, match="quadratic again"):
        _check_reads(reads, what)
    large = reads(_LINEARITY_CHARS)
    small = reads(_LINEARITY_CHARS // 2)
    assert large > 3 * small, (
        f"doubling the input took {what} from {small} to {large} reads, which is not quadratic, so "
        f"this control is not showing the regression the arm guards"
    )


#: Every case the arms read: each header's separator-aware pair, and the hardcoded pair.
_LINEARITY_CASES = (*_LINEARITY_HEADERS, "hardcoded")


@pytest.mark.parametrize("case", _LINEARITY_CASES)
def test_the_field_run_and_segment_patterns_read_each_character_once(case: str) -> None:
    """The linear-scan property BACKLOG #1437 bought, measured on each pattern rather than argued
    (#2958 step 4). The argument is stated once, at ``_delimiter_patterns``. The meters read
    characters, not a clock, so a loaded runner cannot move either arm, and the controls below show
    each arm red on the regression it guards. They see the shapes their docstrings name, at least,
    and not every regression a pattern could take."""
    pair = _linearity_case(case)
    _check_reads(
        lambda chars: _field_run_reads(pair.field_run, pair.delimiters, chars), "the field run"
    )
    _check_reads(
        lambda chars: _segment_reads(pair.segment, pair.separator, chars), "the segment pattern"
    )


@pytest.mark.parametrize(
    ("factor", "message"),
    [(2, "by a constant factor"), (None, "quadratic again")],
    ids=["linear-twice", "quadratic"],
)
def test_a_reading_over_the_line_says_whether_it_is_quadratic(
    factor: int | None, message: str
) -> None:
    """A linear change that reads each character twice is not reported as quadratic (BACKLOG #2958
    step 6 item e), and a quadratic one still is."""

    def reads(chars: int) -> int:
        return factor * chars if factor is not None else chars * chars // 100

    with pytest.raises(AssertionError, match=message):
        _check_reads(reads, "a synthetic meter")
    _check_reads(lambda chars: chars, "a synthetic meter")


#: The field-run regressions the controls below build, named for the edit each makes to the
#: shipped pattern. :func:`test_a_field_run_whose_guard_is_not_the_exact_complement_is_read_red`
#: says what each costs.
_FIELD_RUN_REGRESSIONS = (
    "guard-removed",
    "guard-narrowed",
    "run-class-widened-over-spaces",
    "run-class-narrowed-to-a-space",
)


def _regressed_field_run(case: str, regression: str) -> str:
    """The case's shipped field run with the one edit ``regression`` names."""
    pair = _linearity_case(case)
    guard, spelling = _field_run_guard(pair.field_run)
    body = pair.field_run.pattern.removeprefix(guard)
    if regression == "guard-removed":
        if case == "hardcoded":
            assert body == _PRE_GUARD_FIELD_RUN.pattern
        return body
    if regression == "guard-narrowed":
        return rf"(?<![^\s{spelling}0-9])" + body
    run_class = {"run-class-widened-over-spaces": "\\r\\n", "run-class-narrowed-to-a-space": " "}[
        regression
    ]
    widened = body.replace(rf"[^\s{spelling}]", rf"[^{run_class}{spelling}]")
    assert widened != body
    return guard + widened


@pytest.mark.parametrize("case", _LINEARITY_CASES)
@pytest.mark.parametrize("regression", _FIELD_RUN_REGRESSIONS)
def test_a_field_run_whose_guard_is_not_the_exact_complement_is_read_red(
    case: str, regression: str
) -> None:
    """Live positive control for the field-run arm: the shipped pattern with one edit, read by the
    same assertion, must fail it, and its reads must grow quadratically rather than by a constant.

    ``guard-removed`` is the pre-#1437 shape (on the hardcoded case, ``_PRE_GUARD_FIELD_RUN``).
    ``guard-narrowed`` admits a start after a digit too, so a token holding digits is re-read from
    every one. ``run-class-widened-over-spaces`` leaves the guard alone and lets the run cross a
    space, so each start the guard admits after a space reads to the end of the line.
    ``run-class-narrowed-to-a-space`` lets the run cross every other white space character, so each
    start the guard admits after a tab reads to the end of a tab-separated line."""
    pair = _linearity_case(case)
    regressed = re.compile(_regressed_field_run(case, regression))
    _assert_read_red_and_quadratic(
        lambda chars: _field_run_reads(regressed, pair.delimiters, chars),
        f"the {regression} field run",
    )


#: What the segment controls below require after the shipped pattern's ``[^\r\n]*``, by test id.
_SEGMENT_TAILS = {
    "carriage-return-required": r"\r",
    "line-feed-required": r"\n",
    "anchored": "$",
    "carriage-return-or-end-required": r"(?=\r|\Z)",
}


@pytest.mark.parametrize("case", _LINEARITY_CASES)
@pytest.mark.parametrize("tail", _SEGMENT_TAILS.values(), ids=_SEGMENT_TAILS)
def test_a_segment_pattern_that_needs_more_after_its_run_is_read_red(case: str, tail: str) -> None:
    """Live positive control for the segment arm: the shipped pattern with something required after
    its ``[^\\r\\n]*``, a line break or the end of the string. Every header start on a line without
    it then reads to the end of the line and fails, and the next header reads it again: the
    many-starts shape, quadratic in the line."""
    pair = _linearity_case(case)
    assert pair.segment.pattern.endswith(r"[^\r\n]*"), (
        f"{pair.segment.pattern!r} no longer ends in the open repetition this control extends"
    )
    regressed = re.compile(pair.segment.pattern + tail)
    _assert_read_red_and_quadratic(
        lambda chars: _segment_reads(regressed, pair.separator, chars),
        f"the {tail!r}-terminated segment pattern",
    )


_REPEATS = (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT, sre_constants.POSSESSIVE_REPEAT)

#: Parsed opcodes that hold no sub-pattern, which :func:`_nested_repetitions` and
#: :func:`_open_repetitions` both step over, so a change here changes both. An opcode
#: on neither this list nor its own raises, so a new one is read before it is trusted.
_LEAF_OPCODES = frozenset(
    {
        sre_constants.LITERAL,
        sre_constants.NOT_LITERAL,
        sre_constants.ANY,
        sre_constants.IN,
        sre_constants.AT,
        sre_constants.CATEGORY,
        sre_constants.GROUPREF,
    }
)


def _nested_repetitions(pattern: str) -> list[str]:
    """The repetitions in ``pattern`` with no fixed count that sit inside an outer repetition that
    can repeat more than once with no fixed count, and can give characters back: anything but a
    possessive one. The inner one may be an optional (``(?:a?b?)*``). That is the shape that lets
    one start re-read its token many times, whether either repetition is greedy or lazy. Read from the parsed pattern, through groups, atomic groups, both arms of a conditional
    group, lookarounds and alternations (BACKLOG #2958 step 6 item c).

    **Stricter than ``tests/test_security_static.py``'s ``_has_nested_quantifier``, on purpose.**
    That scanner reads the whole tree and flags only an unbounded outer count, so it passes
    ``(a+){2,5}`` and the lazy ``(a+?)+?``; this guard reads two runtime-built patterns and flags
    both. Both pass ``(a+)?``, whose outer count repeats at most once. It does not see, at least,
    fixed-count outer nesting (``(?:a+){3}``), adjacent repetitions (``a*a*``) and overlapping
    alternation (item d)."""
    found: list[str] = []

    def walk(items: Any, inside: bool) -> None:
        for op, arg in items:
            if op in _REPEATS:
                low, high, body = arg
                open_count = low != high
                if open_count and inside:
                    if op == sre_constants.POSSESSIVE_REPEAT:
                        continue
                    found.append(f"{op} {{{low},{high}}}")
                # An outer count that repeats at most once (``?``) nests nothing; an optional
                # INSIDE an open repetition is still flagged above (``(?:a?b?)*``).
                walk(body, inside or (open_count and high > 1))
            elif op == sre_constants.SUBPATTERN:
                walk(arg[3], inside)
            elif op == sre_constants.ATOMIC_GROUP:
                walk(arg, inside)
            elif op == sre_constants.GROUPREF_EXISTS:
                for option in arg[1:]:
                    if option is not None:
                        walk(option, inside)
            elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
                walk(arg[1], inside)
            elif op == sre_constants.BRANCH:
                for option in arg[1]:
                    walk(option, inside)
            elif op not in _LEAF_OPCODES:
                raise AssertionError(f"{op} is not read by _nested_repetitions: {pattern!r}")

    walk(sre_parser.parse(pattern), False)
    return found


@pytest.mark.parametrize(
    ("pattern", "nested"),
    [
        (r"(?>(?:a+)*)b", True),
        (r"(a)?(?(1)(?:b+)*|c)", True),
        (r"(a)?(?(1)c|(?:b+)*)", True),
        (r"(?=(?:a+)*)", True),
        (r"(a+)?", False),
        (r"(?:a?b?)*c", True),
        (r"(?:[^|]?[^|]?)*\|", True),
        (r"(?:a*+)*", False),
        (r"(?:ab)+", False),
    ],
)
def test_the_nesting_reader_reads_every_group_kind(pattern: str, nested: bool) -> None:
    """An atomic group and a conditional group are read like any other (BACKLOG #2958 step 6 item
    c), and an outer count that repeats at most once nests nothing."""
    assert bool(_nested_repetitions(pattern)) is nested


@pytest.mark.parametrize("case", _LINEARITY_CASES)
def test_the_field_run_and_segment_patterns_nest_no_repetition_as_shipped(case: str) -> None:
    """The shipped patterns, read once per case rather than once per nesting control below."""
    pair = _linearity_case(case)
    for pattern in (pair.segment, pair.field_run):
        assert _nested_repetitions(pattern.pattern) == [], pattern.pattern


#: The nesting shapes the field run's first repetition is rewritten into by the controls below, by
#: test id; ``{}`` is the run class.
_NESTINGS = {
    "greedy-in-greedy": r"(?:{}+)*",
    "lazy-in-greedy": r"(?:{}+?)*",
    "greedy-in-lazy": r"(?:{}+)*?",
}


def _rewritten_field_run(case: str, template: str) -> str:
    """The case's shipped field run with its first run rewritten into ``template``, in which ``{}``
    is the run class."""
    pair = _linearity_case(case)
    _guard, spelling = _field_run_guard(pair.field_run)
    run = rf"[^\s{spelling}]"
    rewritten = pair.field_run.pattern.replace(run + "*+", template.format(run), 1)
    assert rewritten != pair.field_run.pattern, (
        f"the {template} control did not regress the field run"
    )
    return rewritten


@pytest.mark.parametrize("case", _LINEARITY_CASES)
@pytest.mark.parametrize("nesting", _NESTINGS.values(), ids=_NESTINGS)
def test_the_field_run_and_segment_patterns_nest_no_repetition(case: str, nesting: str) -> None:
    """The control for the regression the meters cannot see: a repetition inside a repeated group,
    which re-reads one token many times from a single start. The field run's first repetition
    rewritten into each nesting shape must be found, so
    :func:`test_the_field_run_and_segment_patterns_nest_no_repetition_as_shipped`, which reads the
    shipped patterns as compiled since the ReDoS scanner cannot reach them statically, can see it."""
    nested = _rewritten_field_run(case, nesting)
    assert _nested_repetitions(nested), (
        f"the {nesting} control was not read as nested, so "
        f"test_the_field_run_and_segment_patterns_nest_no_repetition_as_shipped measures nothing"
    )


# --- the shape the linearity argument states (BACKLOG #2958 step 8) -------------------------------
#
# The meters above read cost on inputs they build, so a regression is seen only on an input someone
# thought to build. The argument at ``_delimiter_patterns`` rests on the shape of the field run: its
# guard is the exact complement of the class after it, and its runs are possessive. That docstring
# names the segment pattern but gives no linearity argument for it; the segment shape below is this
# file's own statement. The arm below asserts both shapes on the parsed pattern, for each case, with
# no input. The field run: its guard and every open repetition over one item in it match one
# character set, so each such item is one class and not a repetition, an alternation or a group of
# them, and each of those runs is possessive. The segment pattern: no open repetition before its
# tail, and a tail of an open ``[^\r\n]*`` with nothing after it. This arm does not read every shape
# that would make a scan super-linear, so a green here is not proof the scans are linear; the arm's
# docstring names some of the shapes it is known to miss. Some of what it pins is pinned because the
# patterns state it, so a red is not always a linearity red. At least these read red here and linear
# on the meters, measured on 2026-11-25, not asserted by a test: a run that is not possessive
# (possessive runs save about half, the comment on ``_HL7_FIELD_RUN``), a run over something other
# than one class (``(?:R{2})*``, ``(?:R*+)*``, an appended ``.*``), an open segment-ID run
# (``[A-Z0-9]*``, still linear behind ``\b``, though a repeated group there, ``(?:[A-Z]\.)*``, is
# not), and a segment tail that is bounded, stops at a tab, or crosses a carriage return. It reads
# at least the regressions its controls build, and does not replace the meters or the nesting arm.

#: The characters two classes are compared over: every one up to U+3000, past which ``\s``
#: matches none (:data:`_NON_ASCII_WHITESPACE`), and a case's own delimiters. That bound holds for
#: ``\s`` only. It fails for at least literal and range members, ``\d`` and ``\w``, all of which
#: match characters past U+3000: two classes that differ only past U+3000, such as a guard that
#: also names U+FF5C, are not told apart.
_CLASS_UNIVERSE = "".join(map(chr, range(0x3001)))


@functools.cache
def _class_universe(delimiters: frozenset[str]) -> str:
    """:data:`_CLASS_UNIVERSE` with a case's own delimiters added."""
    return _CLASS_UNIVERSE + "".join(sorted(delimiters))


#: The class escapes a parsed class can hold, spelled so ``re`` reads each over the universe. The
#: same table as ``tests/test_security_static.py``'s, kept here so this suite does not import that
#: one.
_CATEGORY_CLASSES = {
    sre_constants.CATEGORY_SPACE: r"\s",
    sre_constants.CATEGORY_NOT_SPACE: r"\S",
    sre_constants.CATEGORY_DIGIT: r"\d",
    sre_constants.CATEGORY_NOT_DIGIT: r"\D",
    sre_constants.CATEGORY_WORD: r"\w",
    sre_constants.CATEGORY_NOT_WORD: r"\W",
}


def _class_set(item: Any, universe: str) -> frozenset[str]:
    """The characters of ``universe`` the parsed one-character class ``item`` matches, read as a
    pattern with no flags. A class member this does not read raises, so it is read before it is
    trusted."""
    op, members = item
    assert op == sre_constants.IN, item
    hit: set[str] = set()
    for member, arg in members:
        if member == sre_constants.NEGATE:
            continue
        if member == sre_constants.LITERAL:
            hit.add(chr(arg))
        elif member == sre_constants.RANGE:
            hit.update(map(chr, range(arg[0], arg[1] + 1)))
        elif member == sre_constants.CATEGORY and arg in _CATEGORY_CLASSES:
            hit.update(re.findall(_CATEGORY_CLASSES[arg], universe))
        else:
            raise AssertionError(f"{member} is not read by _class_set: {item!r}")
    negated = bool(members) and members[0][0] == sre_constants.NEGATE
    return frozenset(universe) - hit if negated else frozenset(universe) & hit


def _ungroup(body: Any) -> list[Any]:
    """``body`` with each group around a single item, plain or atomic, taken off. A group's scoped
    flags (``(?a:...)``) are dropped with it, unread."""
    body = list(body)
    while len(body) == 1 and body[0][0] in (sre_constants.SUBPATTERN, sre_constants.ATOMIC_GROUP):
        op, arg = body[0]
        body = list(arg[3] if op == sre_constants.SUBPATTERN else arg)
    return body


def _sole_repetition(op: Any, arg: Any) -> Any:
    """The repetition an atomic group holds alone, or None. For a greedy repetition such a group
    matches what the repetition made possessive does (``(?>[^|]*)`` is ``[^|]*+``). A lazy one is
    returned the same way, and :func:`_open_repetitions` reads it as possessive, which it is not
    (``(?>[^|]*?)``). The segment half reads the opcode it returns, so it refuses one."""
    if op != sre_constants.ATOMIC_GROUP:
        return None
    inner = _ungroup(arg)
    return inner[0] if len(inner) == 1 and inner[0][0] in _REPEATS else None


def _open_repetitions(items: Any) -> Iterator[tuple[Any, list[Any]]]:
    """``(repeat opcode, body with single-item groups taken off)`` for each repetition in
    ``items`` with no fixed count, at any depth, a repetition an atomic group holds alone read as
    possessive. Read through the same group kinds as :func:`_nested_repetitions`, and an opcode
    neither reads raises, so it is read before it is trusted."""
    for op, arg in items:
        sole = _sole_repetition(op, arg)
        if sole is not None:
            low, high, body = sole[1]
            if low != high:
                yield sre_constants.POSSESSIVE_REPEAT, _ungroup(body)
            yield from _open_repetitions(body)
        elif op in _REPEATS:
            low, high, body = arg
            if low != high:
                yield op, _ungroup(body)
            yield from _open_repetitions(body)
        elif op == sre_constants.SUBPATTERN:
            yield from _open_repetitions(arg[3])
        elif op == sre_constants.ATOMIC_GROUP:
            yield from _open_repetitions(arg)
        elif op == sre_constants.GROUPREF_EXISTS:
            for option in arg[1:]:
                if option is not None:
                    yield from _open_repetitions(option)
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            yield from _open_repetitions(arg[1])
        elif op == sre_constants.BRANCH:
            for option in arg[1]:
                yield from _open_repetitions(option)
        elif op not in _LEAF_OPCODES:
            raise AssertionError(f"{op} is not read by _open_repetitions")


def _field_run_violations(field_run: str, delimiters: frozenset[str]) -> list[str]:
    """What in ``field_run`` breaks the field-run shape the comment above names."""
    universe = _class_universe(delimiters)
    items = list(sre_parser.parse(field_run))
    first = items[0] if items else None
    if (
        first is None
        or first[0] != sre_constants.ASSERT_NOT
        or first[1][0] != -1
        or len(first[1][1]) != 1
        or first[1][1][0][0] != sre_constants.IN
    ):
        return [f"the field run does not open with a one-class negative lookbehind: {field_run!r}"]
    guard = _class_set(first[1][1][0], universe)
    violations = []
    runs = 0
    for op, body in _open_repetitions(items[1:]):
        if len(body) != 1:
            continue  # a sequence, such as a delimiter then a run; its runs are read on their own
        runs += 1
        (item,) = body
        if item[0] != sre_constants.IN:
            violations.append(f"a run over {item!r} is not over one class")
        elif _class_set(item, universe) != guard:
            violations.append(f"a run class is not the guard's class: {item!r}")
        if op != sre_constants.POSSESSIVE_REPEAT:
            violations.append(f"a run over {item!r} is {op}, not possessive")
    if not runs:
        violations.append(f"the field run has no open run: {field_run!r}")
    return violations


def _segment_violations(segment: str, delimiters: frozenset[str]) -> list[str]:
    """What in ``segment`` breaks the segment shape the comment above names."""
    universe = _class_universe(delimiters)
    items = list(sre_parser.parse(segment))
    violations = [
        f"an open repetition over {body!r} comes before the tail: {segment!r}"
        for _op, body in _open_repetitions(items[:-1])
    ]
    last = items[-1] if items else None
    if last is not None:
        last = _sole_repetition(*last) or last
    if not (
        last is not None
        and last[0] in (sre_constants.MAX_REPEAT, sre_constants.POSSESSIVE_REPEAT)
        and last[1][:2] == (0, sre_constants.MAXREPEAT)
        and len(last[1][2]) == 1
        and last[1][2][0][0] == sre_constants.IN
        and _class_set(last[1][2][0], universe) == frozenset(universe) - {"\r", "\n"}
    ):
        violations.append(
            f"the segment pattern does not end in an open [^\\r\\n]* alone: {segment!r}"
        )
    return violations


@pytest.mark.parametrize("case", _LINEARITY_CASES)
def test_the_field_run_and_segment_patterns_keep_the_shape_their_linearity_argument_states(
    case: str,
) -> None:
    """The structural half of the linearity pin: the shape the comment above names, read from the
    shipped patterns as compiled, for each case.

    In the field run it reads the class of an open repetition over ONE item only: one over more
    than one item is skipped (the segment half refuses any open repetition before its tail, so
    there it is read), and a group's scoped flags are dropped unread. In the field run it does not
    see, at least, with ``R`` the run class: a repeated sequence (``(?:RR)*``, read green while
    ``(?:R{2})*`` reads red); a repeated overlapping alternation spliced into the run
    (``(?:R(?:R|RR))*``, about 3 s on a 64-character token on one Windows box, 2026-11-25); an
    atomic lazy run (``(?>R*?)``, read as possessive); a run under scoped flags (``(?a:R)*+``, its
    class read with no flags); and a guard or run class that differs from the other only past
    U+3000 (:data:`_CLASS_UNIVERSE`), a miss the segment half shares, where a tail of
    ``[^\\r\\n`` plus U+FF5C plus ``]*`` reads green. Measured on 2026-11-25 for all four cases, the
    field-run meter reds ``(?>R*?)`` on its precondition and ``(?a:R)*+`` as quadratic, and neither
    the meter nor :func:`_nested_repetitions` reads ``(?:RR)*`` or ``(?:R(?:R|RR))*``, so none of
    the three reads those two."""
    pair = _linearity_case(case)
    violations = _field_run_violations(pair.field_run.pattern, pair.delimiters)
    violations += _segment_violations(pair.segment.pattern, pair.delimiters)
    assert not violations, "; ".join(violations)


def _unique(*tables: dict[str, Callable[[str], str]]) -> dict[str, Callable[[str], str]]:
    """``tables`` merged, refusing a name two of them share. A table built with a ``**`` spread has
    already resolved its own shared names last-wins before it reaches this, so that is not seen."""
    merged: dict[str, Callable[[str], str]] = {}
    for table in tables:
        shared = merged.keys() & table.keys()
        if shared:
            raise AssertionError(f"two structural controls share the names {sorted(shared)}")
        merged |= table
    return merged


#: Every field run the structural control builds, by test id: the meter and nesting controls'
#: regressions, and edits the field-run meter reads as linear, except ``runs-removed``, which it
#: refuses on its precondition (measured on 2026-11-25, not asserted by a test). A greedy run
#: still gives back only its own token, and an appended ``.*`` reads once to the next line feed or
#: the end of the string, crossing a carriage return, since the scan resumes after its match.
_FIELD_RUN_SHAPE_BREAKS = _unique(
    {
        name: functools.partial(_regressed_field_run, regression=name)
        for name in _FIELD_RUN_REGRESSIONS
    },
    {
        name: functools.partial(_rewritten_field_run, template=template)
        for name, template in {
            **_NESTINGS,
            "run-not-possessive": "{}*",
            "grouped-run-not-possessive": "({})*",
            "atomic-group-run-not-possessive": "(?>{})*",
            "run-spelled-as-an-alternation": "(?:{}|\u2028)*+",
            "fixed-count-group-repeated": "(?:{}{{2}})*",
            "repetition-around-a-possessive-run": "(?:{}*+)*",
            "atomic-group-around-a-nesting": "(?>(?:{}+)*)",
        }.items()
    },
    {
        "runs-removed": lambda case: _field_run_guard(_linearity_case(case).field_run)[0] + "x",
        "any-character-run-added": lambda case: _linearity_case(case).field_run.pattern + ".*",
    },
)


@pytest.mark.parametrize("case", _LINEARITY_CASES)
@pytest.mark.parametrize("build", _FIELD_RUN_SHAPE_BREAKS.values(), ids=_FIELD_RUN_SHAPE_BREAKS)
def test_a_field_run_that_breaks_its_shape_is_read_red(
    case: str, build: Callable[[str], str]
) -> None:
    """Live positive control for the structural arm's field-run half: each field run in
    :data:`_FIELD_RUN_SHAPE_BREAKS` must break the shape the arm asserts. It asserts only that some
    violation fires, not which check fired, so it does not show that each check is reached."""
    field_run = build(case)
    assert _field_run_violations(field_run, _linearity_case(case).delimiters), field_run


@pytest.mark.parametrize(
    "template",
    [r"(?>{}*)", r"(?>(?>{})*)"],
    ids=["atomic-around-the-run", "atomic-around-an-atomic-run"],
)
def test_an_atomic_group_around_a_run_reads_as_the_possessive_run_it_is(template: str) -> None:
    """A run spelled atomically matches what a possessive one does, so the structural arm reads it
    as one rather than reporting a refactor to it as a broken shape."""
    field_run = _rewritten_field_run("hardcoded", template)
    assert _field_run_violations(field_run, _linearity_case("hardcoded").delimiters) == [], (
        field_run
    )


def _segment_with_tail(case: str, tail: str) -> str:
    """The case's shipped segment pattern with ``tail`` required after it."""
    return _linearity_case(case).segment.pattern + tail


#: Every segment pattern the structural control builds from the shipped one, by test id: each
#: tail the segment meter's controls require, an open head, a tail that crosses a carriage return,
#: a bounded tail, a tail that stops at a tab, and a repeated group in the head.
_SEGMENT_SHAPE_BREAKS = _unique(
    {
        name: functools.partial(_segment_with_tail, tail=tail)
        for name, tail in _SEGMENT_TAILS.items()
    },
    {
        "head-opened": lambda case: _linearity_case(case).segment.pattern.replace("{2}", "*", 1),
        "tail-crosses-a-carriage-return": lambda case: _linearity_case(
            case
        ).segment.pattern.replace(r"[^\r\n]*", r"[^\n]*"),
        "tail-bounded": lambda case: _linearity_case(case).segment.pattern.replace(
            r"[^\r\n]*", r"[^\r\n]{0,64}"
        ),
        "tail-stops-at-a-tab": lambda case: _linearity_case(case).segment.pattern.replace(
            r"[^\r\n]*", r"[^\r\n\t]*"
        ),
        "head-repeats-a-group": lambda case: _linearity_case(case).segment.pattern.replace(
            r"\b(", r"\b((?:[A-Z]\.)*", 1
        ),
    },
)


def test_an_atomic_segment_tail_reads_as_the_possessive_tail_it_is() -> None:
    """The segment half reads an atomic greedy tail as the field-run half reads an atomic greedy
    run. The two halves differ on an atomic lazy one, which the segment half refuses and the
    field-run half reads as possessive (:func:`_sole_repetition`)."""
    pair = _linearity_case("hardcoded")
    segment = pair.segment.pattern.replace(r"[^\r\n]*", r"(?>[^\r\n]*)")
    assert segment != pair.segment.pattern
    assert _segment_violations(segment, pair.delimiters) == [], segment


@pytest.mark.parametrize("case", _LINEARITY_CASES)
@pytest.mark.parametrize("build", _SEGMENT_SHAPE_BREAKS.values(), ids=_SEGMENT_SHAPE_BREAKS)
def test_a_segment_pattern_that_breaks_its_shape_is_read_red(
    case: str, build: Callable[[str], str]
) -> None:
    """Live positive control for the structural arm's segment half: each segment pattern in
    :data:`_SEGMENT_SHAPE_BREAKS` must break the shape the arm asserts. It asserts only that some
    violation fires, not which check fired: ``tail-crosses-a-carriage-return`` fires on the
    one-class opcode check, since ``[^\\n]`` parses as a negated literal, not on the class
    comparison."""
    segment = build(case)
    assert segment != _linearity_case(case).segment.pattern
    assert _segment_violations(segment, _linearity_case(case).delimiters), segment


def test_a_headerless_custom_delimiter_fragment_is_an_accepted_residual() -> None:
    """DOCUMENTED RESIDUAL, pinned so a future change to it is deliberate.

    The sniff reads MSH-1 and MSH-2. A fragment carrying custom delimiters but no MSH header declares
    nothing, so there is no delimiter set to recover and it passes through. This fix does NOT claim
    completeness. The "never put PHI in an exception message" convention binds only the engine's own
    authors, Router and Handler authors included, in text they write themselves, and never a remote peer, a library or the runtime
    (docs/PHI.md section 7, *Who the exception-message convention binds*).

    The fixture read ``mrn MRN123$$$H$MR here`` until BACKLOG #2079, whose labelled-MRN pass now
    scrubs the value after that ``mrn`` label. That is a different pass reaching it, not the sniff, so
    the fixture lost its label to keep pinning what it was written for; the labelled form is pinned
    beside it."""
    assert redact("id MRN123$$$H$MR here") == "id MRN123$$$H$MR here"
    assert redact("mrn MRN123$$$H$MR here") == "mrn [redacted]$$$H$MR here"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("x Ann Jo Lee Smith y", "x [redacted] y"),  # control: four tokens go whole
        ("x Mary Ann Jo Lee Smith y", "x [redacted] Smith y"),  # 4j+1: the last survives
        ("x MARY ANN JO LEE SMITH y", "x [redacted] SMITH y"),
        ("x Mary Ann Jo Lee Smith Doe y", "x [redacted] [redacted] y"),  # six: four, then two
        ("x Aa Bb Cc Dd Ee Ff Gg Hh y", "x [redacted] [redacted] y"),  # eight: none survives
        ("x Aa Bb Cc Dd Ee Ff Gg Hh Ii y", "x [redacted] [redacted] Ii y"),  # nine: the last
        ("x Aaron Bobby Carl Dave Eve, Jane y", "x Aaron [redacted] y"),  # comma: the FIRST
        ("x Doe, Aaron Bobby Carl Dave Eve y", "x [redacted] Eve y"),  # comma: the last
        ("x Aa Bb Cc Dd Ee, Ff Gg Hh Ii Jj y", "x Aa [redacted] Jj y"),  # comma: one each side
    ],
)
def test_a_long_name_run_keeps_a_token_on_each_4j_plus_1_remainder(
    text: str, expected: str
) -> None:
    """DOCUMENTED RESIDUAL, OPEN (found under BACKLOG #2079), pinned so a change to it is deliberate.

    Each ``_NAME_RUN`` arm takes two to four tokens and the scan resumes after a match, so a run of
    4j+1 tokens keeps its last token and every other length loses all. ``_COMMA_NAME_RUN`` runs first
    and takes at most four a side, and what is left either side is read as a run by the same rule.
    The comment above ``_NAME_RUN`` states it."""
    assert redact(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("x Jane Doe y", "x [redacted] y"),  # control: one case throughout is caught
        ("x Jane DOE y", "x Jane DOE y"),
        ("x JANE Doe y", "x JANE Doe y"),
        ("x Mary JO Smith y", "x Mary JO Smith y"),
        ("x Mary Ann DOE y", "x [redacted] DOE y"),  # the same-case pair is still taken
        ("x DOE, Jane y", "x DOE, Jane y"),  # the comma arm has the same rule
    ],
)
def test_a_name_token_with_no_same_case_neighbour_passes(text: str, expected: str) -> None:
    """DOCUMENTED RESIDUAL, OPEN (found under BACKLOG #2079): each name arm needs one case throughout
    a run, so a token whose neighbours are all in the other case is read alone and passes."""
    assert redact(text) == expected


# --- safe_name: a partner-chosen FILE NAME (BACKLOG #1748) --------------------


@pytest.mark.parametrize("name", IDENTIFIER_SHAPED_NAMES)
def test_redact_is_blind_to_an_identifier_shaped_file_name(name: str) -> None:
    """The measurement this fix rests on, pinned so it cannot quietly change meaning.

    ``_NAME_RUN`` needs ``\\s+`` between its tokens and ``_DATE_RUN`` needs a word boundary before the
    digits; a file name supplies neither, so all three of these pass through untouched. The control
    below proves the same chain is not simply inert."""
    line = f"file {name} exceeds max_file_bytes (10); routing to error dir"
    assert redact(line) == line


def test_redact_control_a_whitespace_name_with_a_delimited_date_is_caught() -> None:
    """The positive control for the test above. Without it, ``redact(line) == line`` would be equally
    consistent with a redactor that had stopped working altogether."""
    line = "file DOE JANE 1980-05-05.hl7 exceeds max_file_bytes (10); routing to error dir"
    out = redact(line)
    assert "DOE JANE" not in out and "1980-05-05" not in out
    assert out.count("[redacted]") == 2


@pytest.mark.parametrize("name", IDENTIFIER_SHAPED_NAMES)
def test_safe_name_drops_every_identifier_shape(name: str) -> None:
    label = safe_name(name)
    assert name not in label
    for token in ("MRN123456789", "DOE", "JANE", "19800505", "100001"):
        assert token not in label
    assert re.fullmatch(r"\[name:[0-9a-f]{12}\.hl7\]", label)


def test_safe_name_is_stable_and_distinguishing() -> None:
    """Both halves are the point: stable, so an operator recognises the same stuck file across polls;
    distinguishing, so two files in one directory are not one line."""
    assert safe_name("a.hl7") == safe_name("a.hl7")
    assert safe_name("a.hl7") != safe_name("b.hl7")


def test_safe_name_keeps_a_double_extension_so_the_gzip_mode_stays_legible() -> None:
    assert safe_name("msg1.hl7.gz").endswith(".hl7.gz]")


@pytest.mark.parametrize(
    ("name", "expected_suffix"),
    [
        ("patient.MRN123456789", "]"),  # not a format marker, so nothing is carried through
        ("drop.2026_MRN00042", "]"),  # nor this
        ("plainname", "]"),  # no extension at all
        ("msg.HL7", ".hl7]"),  # recognised case-insensitively, emitted lower-cased
        ("msg.hl7", ".hl7]"),
    ],
)
def test_safe_name_only_carries_a_known_format_marker(name: str, expected_suffix: str) -> None:
    """The extension is the one part of a partner's name that passes through, so it is an allowlist."""
    assert safe_name(name).endswith(expected_suffix)


# --- the suffix allowlist: a length bound let a dotted identifier through (BACKLOG #1748) ------
#
# Measured on the pre-fix `_SAFE_SUFFIX = re.compile(r"\.[A-Za-z0-9]{1,8}\Z")`: any segment of eight
# or fewer alphanumerics qualified as an "extension", and a dotted identifier is exactly that. Nine
# characters failed the bound and eight passed it, so it separated a long identifier from a short one
# rather than an identifier from an extension. Each value below is SYNTHETIC.

#: A partner-chosen name whose trailing dotted segment is an identifier, paired with the fragment the
#: pre-fix code carried into the log line. Reverting the allowlist turns every one of these red.
LEAKED_DOTTED_IDENTIFIERS = [
    ("ACC.12345678.hl7", "12345678"),  # an 8-digit accession
    ("patient.MRN12345.hl7", "MRN12345"),  # an MRN token
    ("DOE.19800505.hl7", "19800505"),  # a birthdate `_DATE_RUN` exists to catch
    ("A.87654321.txt", "87654321"),
]

#: Names the product itself builds or ingests, whose marker MUST still reach the log line. These are
#: the control arm: they pass before and after the fix, so a red one means the fix over-reached.
KEPT_FORMAT_MARKERS = [
    ("report.hl7.gz", ".hl7.gz]"),  # the FILE destination's own gzip-mode name
    ("x.dcm", ".dcm]"),
    ("scan.xml", ".xml]"),
    ("note.txt", ".txt]"),
    ("msg1.hl7", ".hl7]"),
]


@pytest.mark.parametrize(("name", "leaked"), LEAKED_DOTTED_IDENTIFIERS)
def test_safe_name_drops_a_dotted_identifier_that_a_length_bound_admitted(
    name: str, leaked: str
) -> None:
    """A dotted segment is kept only when it IS a format marker, so an identifier that happens to be
    short contributes nothing. On a first deployment the pre-fix code would have written the fragment
    asserted absent here into the general application log."""
    label = safe_name(name)
    assert leaked not in label
    # And what IS kept is the real marker, not simply everything dropped.
    assert label.endswith(f".{name.rsplit('.', 1)[-1]}]")


@pytest.mark.parametrize(("name", "expected_suffix"), KEPT_FORMAT_MARKERS)
def test_safe_name_keeps_the_format_markers_the_product_reads_and_writes(
    name: str, expected_suffix: str
) -> None:
    """The compatibility arm of the control above. ``.hl7.gz`` is the load-bearing one: the FILE
    destination appends ``.gz`` to the rendered name in gzip mode, so collapsing it to ``.gz`` would
    lose which format the operator is looking at."""
    assert safe_name(name).endswith(expected_suffix)


def test_safe_name_suffix_is_a_literal_from_the_allowlist_never_partner_bytes() -> None:
    """The property the length bound could not state: the label's suffix is a concatenation of at most
    two literals from a fixed set, so nothing a partner chose survives the digest — not even a segment
    that looks like an extension."""
    for name, _ in [*LEAKED_DOTTED_IDENTIFIERS, ("weird.MRN1.Z9", "")]:
        suffix = safe_name(name).removeprefix("[name:")[12:].removesuffix("]")
        parts = [f".{p}" for p in suffix.split(".") if p]
        assert len(parts) <= redaction._SAFE_SUFFIX_MAX
        assert all(p in redaction._SAFE_SUFFIXES for p in parts)


def test_safe_name_allowlist_covers_every_format_the_engine_discriminates() -> None:
    """The drift gate the allowlist's own comment promises. ``redaction`` is pure stdlib by design and
    cannot import ``parsing``, so the entries are duplicated literals; this asserts the duplication
    stays a superset of the source maps rather than silently falling behind one."""
    from messagefoundry.parsing import sniff
    from messagefoundry.uploads import _ALLOWED_UPLOAD_EXTENSIONS

    for source in (
        sniff._EXTENSION_CONTENT_TYPE,
        sniff._EXTENSION_MAGIC,
        _ALLOWED_UPLOAD_EXTENSIONS,
    ):
        assert set(source) <= redaction._SAFE_SUFFIXES


def test_log_capture_helper_marker_list_matches_the_allowlist() -> None:
    """``_phi_log_capture`` keeps its own copy of the markers on purpose — it decides what is stripped
    out of a log line before that line is scanned for an identifier, so deriving it from the module it
    is grading would let a widened allowlist widen the strip. Independent, but not free to rot."""
    assert {f".{s}" for s in SAFE_NAME_SUFFIXES} == redaction._SAFE_SUFFIXES


def test_safe_name_takes_the_basename_so_a_path_never_leaks() -> None:
    """Callers pass a basename today, but a directory component can itself embed an identifier, so the
    helper is total rather than trusting its callers."""
    label = safe_name("/drops/MRN123456789/ADT_DOE_JANE.hl7")
    assert "MRN123456789" not in label and "DOE" not in label
    assert safe_name("C:\\drops\\ADT_DOE_JANE.hl7") == safe_name("ADT_DOE_JANE.hl7")


@pytest.mark.parametrize("name", [*IDENTIFIER_SHAPED_NAMES, "msg1.hl7.gz", "plainname"])
def test_safe_name_output_survives_the_redactor_unchanged(name: str) -> None:
    """The label is emitted INTO a log line the RedactionFilter then redacts. If ``redact`` ate part of
    it, the operator would lose the correlation the label exists to give."""
    label = safe_name(name)
    assert redact(label) == label


#: Synthetic names whose SHA-256 opens with twelve decimal digits starting ``19`` or ``20``, found
#: by a search over ``drop-<n>.hl7``.
_DATE_SHAPED_DIGEST_NAMES = ("drop-10376.hl7", "drop-12582.hl7", "drop-17548.hl7")


@pytest.mark.parametrize("name", _DATE_SHAPED_DIGEST_NAMES)
def test_a_date_shaped_digest_label_survives_the_redactor(name: str) -> None:
    """BACKLOG #7091: ``_DATE_RUN`` read such a digest as a date, and the label printed as
    ``[name:[redacted].hl7]``, losing the correlation it exists to give."""
    digest = hashlib.sha256(name.encode()).hexdigest()
    # The control: the first twelve characters are what the date arm reads.
    assert redact(f"[name:{digest[:12]}.hl7]") == "[name:[redacted].hl7]"
    label = safe_name(name)
    assert re.fullmatch(r"\[name:[0-9a-f]{12}\.hl7\]", label)
    assert redact(label) == label
    assert label == f"[name:{digest[1:13]}.hl7]"  # the next window, the same on every call
    assert safe_name(name) != safe_name("drop-1.hl7")
    out = safe_exc(OSError(f"[Errno 2] No such file: '/drops/{name}'"), file_name=name)
    assert label in out and name not in out


@pytest.mark.parametrize("name", IDENTIFIER_SHAPED_NAMES)
def test_safe_exc_file_name_swaps_the_name_out_of_the_exception_message(name: str) -> None:
    """An OSError renders its path INTO its message, so routing a file source's error arm through
    ``safe_exc`` alone would keep the name. This is the half of #1748 that the call-site swap to
    ``safe_name`` does not reach on its own."""
    exc = OSError(f"[WinError 32] file in use: 'C:\\\\drops\\\\{name}'")
    out = safe_exc(exc, file_name=name)
    assert name not in out
    assert out.startswith("OSError:")  # the type survives
    assert "WinError 32" in out  # and so does the OS diagnostic, which is the point of keeping it
    assert safe_name(name) in out


def test_safe_exc_without_file_name_is_unchanged() -> None:
    """The parameter is opt-in: every existing caller keeps its exact rendering."""
    exc = ValueError("patient DOE JANE dob 1980-05-05 not found")
    assert safe_exc(exc, file_name=None) == safe_exc(exc)


def test_safe_exc_file_name_covers_a_bare_basename_too() -> None:
    """A remote client quotes the name without a directory; the swap must still fire."""
    out = safe_exc(
        OSError("550 no such file: MRN123456789_ADT.hl7"), file_name="MRN123456789_ADT.hl7"
    )
    assert "MRN123456789" not in out and "550" in out


@pytest.mark.parametrize("sep", ["/", "\\", "//", "/\\"])
def test_a_path_ending_in_a_separator_names_its_last_component(sep: str) -> None:
    """BACKLOG #6130: splitting ``drops/MRN123456789/`` as given left an empty basename, so every such
    path took the digest of nothing as one shared label, and ``safe_exc`` swapped nothing."""
    first, second = f"drops{sep}MRN123456789{sep}", f"drops{sep}MRN987654321{sep}"
    assert safe_name(first) == safe_name("MRN123456789")
    assert safe_name(first) != safe_name(second)
    exc = OSError(f"[Errno 21] Is a directory: '{first}'")
    out = safe_exc(exc, file_name=first)
    assert "MRN123456789" not in out
    assert safe_name(first) in out and "Errno 21" in out


def test_a_posix_name_holding_a_backslash_and_ending_in_a_slash_is_swapped_whole() -> None:
    """BACKLOG #6130, found by the simplify pass: the part after the last ``/`` was empty for a
    path ending in one, so only the part after the backslash was swapped and ``Zq`` printed."""
    name = "drops/Zq\\Vandt/"
    out = safe_exc(OSError(f"[Errno 21] Is a directory: '{name}'"), file_name=name)
    assert "Zq" not in out and "Vandt" not in out


def test_safe_name_is_exported() -> None:
    assert "safe_name" in redaction.__all__


# --- safe_error: the optional, opt-in-gated form the CLI surfaces use (BACKLOG #1668) -------------


def test_safe_error_passes_none_through() -> None:
    """An absent error is not a value to redact -- the CLIs emit it as JSON ``null``, not ``""``."""
    assert safe_error(None) is None
    assert safe_error(None, show_phi=True) is None


def test_safe_error_redacts_by_default_and_keeps_the_prose() -> None:
    """The stage prefix and the author's own words survive; only the HL7-shaped runs collapse.

    That is the whole reason this is ``safe_text`` and not a whole-string drop: the diagnostic is what
    somebody ran ``dryrun`` to read."""
    raised = "router/handler error: unmapped patient DOE^JANE^Q mrn 900123456^^^H^MR"
    out = safe_error(raised)
    assert out is not None
    assert "DOE" not in out and "900123456" not in out
    assert out.startswith("router/handler error: unmapped patient ")


def test_safe_error_show_phi_returns_the_text_unchanged() -> None:
    """The opt-in arm is byte-identical -- a caller that may see it gets exactly what was raised."""
    raised = "router/handler error: unmapped patient DOE^JANE^Q"
    assert safe_error(raised, show_phi=True) == raised


def test_safe_error_defaults_closed() -> None:
    """A surface with no opt-in (the ``check`` gate) passes no keyword, so the default must redact."""
    raised = "parse error: PID|1||900123456^^^H^MR"
    assert safe_error(raised) == safe_error(raised, show_phi=False)
    assert "900123456" not in str(safe_error(raised))


def test_safe_error_is_exported() -> None:
    assert "safe_error" in redaction.__all__


# --- bounding the input: clamp_untrusted (BACKLOG #1576) ----------------------

#: A filler token carrying no delimiter, no digit and no name shape, so a fixture built from it
#: measures the BOUND and nothing else. Whitespace between the tokens is the point: it gives ``_clamp``
#: real boundaries to cut at, which is the case an operator actually sees. A fixture of one solid run
#: has no boundary anywhere and is dropped whole, which passes every leak arm below vacuously.
_FILLER = "ordinary-ops-filler "


def _filler(chars: int) -> str:
    return _tile(_FILLER, chars)


def _over_window(tail: str) -> str:
    """Filler plus ``tail``, sized so the window's cut falls inside ``tail``.

    **The cut is not at ``_REDACT_WINDOW``, and sizing to that number is how this helper silently
    stopped positioning anything.** ``clamp_untrusted`` reserves ``_CLAMP_MARKER_BUDGET`` for its note
    and takes it off the CUT, so the real boundary is 74 characters earlier. Sized to the window
    instead, every fixture's tail began after the cut and was dropped wholesale: the token walk never
    ran, ``_ends_with_name_token`` never returned True anywhere in this suite, and the two arms that
    name the walk asserted absence for the wrong reason. Both numbers are read from the module rather
    than restated, so moving either moves this.

    The tail ends ON the boundary, so the cut lands at its last whitespace. The trailing run is
    non-whitespace on purpose: it carries the string past the window -- without it a budget-aware
    fixture is under the window and is not clamped at all -- while offering no later place to cut."""
    cut = redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET
    assert any(char in redaction._CUT_CHARS for char in tail), (
        f"{tail!r} holds no whitespace, so the cut cannot land inside it and this fixture would "
        f"position nothing"
    )
    return _filler(cut - len(tail)) + tail + "Q" * redaction._REDACT_WINDOW


def test_the_fence_a_naive_prefix_truncation_leaks_the_name() -> None:
    """THE MEASUREMENT THE WHOLE DESIGN RESTS ON, pinned so nobody "simplifies" ``_clamp`` back into
    ``text[:window]``.

    ``redact(text[:window])`` is the obvious bound and it is the wrong one. The cut lands inside a
    field run, the surviving fragment carries ONE delimiter where ``_HL7_FIELD_RUN`` needs two, and the
    surname walks through into the log. This arm asserts the leak on the SHIPPED redactor, so it is a
    statement about the pattern rather than about a strawman."""
    window = redaction._REDACT_WINDOW
    leaky = _filler(window - 4) + " DOE^JANE^M trailing"
    assert "DOE" in redact(leaky[:window]), (
        "the naive truncation no longer strands a fragment, so the fence this design was built "
        "against has moved and _clamp's extra work needs re-justifying"
    )


def test_clamp_closes_the_fence_it_was_built_against() -> None:
    """The positive half of the arm above: the same input, through the shipped bound, keeps nothing."""
    window = redaction._REDACT_WINDOW
    leaky = _filler(window - 4) + " DOE^JANE^M trailing"
    assert "DOE" not in redact(clamp_untrusted(leaky))


def test_the_over_window_fixture_really_puts_the_cut_inside_the_tail() -> None:
    """THE POSITIVE CONTROL for every arm ``_over_window`` builds, and the one this file was missing.

    Sized to ``_REDACT_WINDOW`` rather than to the boundary the clamp actually uses, the helper put
    every tail 74 characters PAST the cut. The tail was dropped wholesale, the token walk never ran,
    and each absence arm below passed for a reason that had nothing to do with what it names. **An
    absence assertion cannot tell a working walk from a fixture that never reached it**, so the
    position is asserted here, in two lines that fail when it moves: the cut lands inside the tail,
    and the walk then actually fires."""
    tail = " DOE JANE tail"
    text = _over_window(tail)
    tail_start = len(text) - redaction._REDACT_WINDOW - len(tail)
    assert text[tail_start : tail_start + len(tail)] == tail
    assert len(text) > redaction._REDACT_WINDOW, "the fixture is not over the window at all"

    cut = redaction._last_cut(text, redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET)
    assert cut > tail_start, (
        f"the cut landed at {cut}, before the tail at {tail_start}: the fixture drops its tail "
        f"wholesale and every arm built on it is vacuous"
    )
    assert redaction._drop_trailing_name_tokens(text, cut) < cut, (
        "the cut is inside the tail but the walk dropped nothing, so _ends_with_name_token still "
        "never returns True in this suite"
    )


def test_clamp_does_not_strand_a_name_run_split_by_the_cut() -> None:
    """``_NAME_RUN`` spans whitespace, so a whitespace cut alone can still strand it: ``DOE JANE`` cut
    between its tokens leaves ``DOE`` under the two-token threshold. The token walk drops the
    neighbours whole. It is not the only such pattern in the module -- ``_CUT_CHARS`` names the other
    and the test to apply to a new one."""
    out = redact(clamp_untrusted(_over_window(" DOE JANE SMITH tail")))
    assert "DOE" not in out and "JANE" not in out and "SMITH" not in out


def test_the_walk_does_not_strand_a_name_the_unbounded_redactor_scrubs() -> None:
    """THE ARM THE WALK WAS REBUILT FOR: clamping must never keep a token that not clamping scrubs.

    The walk used to stop after a fixed three tokens, on the reasoning that ``_NAME_RUN`` joins at
    most four and the cut consumes one. **Dropping a token strands its own left partner**, which was
    over the two-token threshold only because of the token just dropped, so no fixed budget is a fixed
    point. Four name tokens behind the cut is the smallest case that shows it: the walk spent its
    three steps on ``ROE``, ``JANE`` and ``DOE``, and ``SMITH`` was left standing alone -- kept by the
    bound, scrubbed without it.

    The third assertion is the direction that must not regress: the fix is the clamped path catching
    up to the unbounded one, never the unbounded one being loosened to agree with it."""
    text = _over_window(" SMITH DOE JANE ROE ")

    assert "SMITH" not in redact(text), (
        "the unbounded redactor no longer scrubs this run, so the arm below cannot distinguish a "
        "closed leak from a fixture the redactor was never going to catch"
    )
    assert "SMITH" not in redact(clamp_untrusted(text))
    assert "SMITH" not in safe_text(text, limit=100_000)


def test_clamp_steps_over_a_whitespace_run_between_name_tokens() -> None:
    """``_NAME_RUN`` joins its tokens with ``\\s+``, so the walk has to step over a whitespace RUN. A
    walk that stopped on the empty token inside one would leave ``JANE`` standing."""
    out = redact(clamp_untrusted(_over_window(" patient JANE   SMITHTAIL")))
    assert "JANE" not in out


# --- bounding the input: a credential span the cut broke (BACKLOG #1576, #1793) ---

#: A synthetic password head for the arms below. **Lowercase-led and digit-tailed on purpose.** An
#: ALLCAPS or Capitalized head is dropped by the NAME walk, so a fixture built from one would pass
#: every arm here whether the credential walk existed or not.
_PASSWORD_HEAD = "pw0rdhead1"


def _split_credential_over_window() -> str:
    """An ``http.client`` invalid-URL message whose quoted password carries a SPACE, sized so the
    clamp's cut lands on exactly that space.

    That is the whole defect. ``_INVALID_URL_USERINFO`` needs its trailing ``@``; the cut puts that
    ``@`` past the window; the pattern that exists to scrub the password stops matching, and the head
    before the cut is written out. A password can hold a space because ``http.client`` formats the
    quoted "port" with ``'%s'`` -- whatever the userinfo decoded to goes out verbatim."""
    cut = redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET
    opening = " " + redaction._USERINFO_OPENER + _PASSWORD_HEAD + " "
    return _filler(cut - len(opening)) + opening + "z" * 100 + "@host'" + " tail" * 30


def _clamp_without_the_credential_walk(text: str, window: int) -> tuple[str, int]:
    """``_clamp`` as it stood before this walk: the whitespace cut and the name walk, and nothing for a
    span the cut broke. The positive control for the arm below and for nothing else."""
    if len(text) <= window:
        return text, 0
    cut = max(redaction._last_cut(text, window), 0)
    cut = redaction._drop_trailing_name_tokens(text, cut)
    return text[:cut], len(text) - cut


def test_the_credential_constants_still_describe_the_pattern_they_bound() -> None:
    """THE DRIFT GATE for a duplication the module takes on purpose.

    ``_INVALID_URL_USERINFO`` spells its opener and its tail bound out as literals rather than
    interpolating ``_USERINFO_OPENER`` and ``_USERINFO_TAIL_MAX``, because
    ``tests/test_security_static.py`` resolves every ``re.compile`` argument in the tree statically and
    an f-string would record this one as a blind spot -- over the only pattern here that matches a
    CREDENTIAL. The cost of that choice is two spellings, and this is what keeps them one fact.

    **The clamp reads the constants and the scrub reads the pattern**, so a drift between them is not
    a tidiness problem: ``_first_truncated_userinfo`` would search for an opener the pattern no longer
    has, find nothing, and report a cut it never checked."""
    pattern = redaction._INVALID_URL_USERINFO.pattern
    assert pattern.startswith(f"({redaction._USERINFO_OPENER})"), (
        f"_USERINFO_OPENER is not what the pattern opens with, so the clamp searches for a literal "
        f"the scrub does not have: {pattern!r}"
    )
    assert f"{{1,{redaction._USERINFO_TAIL_MAX}}}@" in pattern, (
        f"_USERINFO_TAIL_MAX is not the pattern's tail bound, so _USERINFO_SPAN understates or "
        f"overstates how far back of a cut a span can start: {pattern!r}"
    )
    # The span is what bounds the search, so state it against the pattern rather than against itself.
    longest = redaction._USERINFO_OPENER + "z" * redaction._USERINFO_TAIL_MAX + "@"
    match = redaction._INVALID_URL_USERINFO.match(longest)
    assert match is not None and match.end() == len(longest) == redaction._USERINFO_SPAN


def test_the_split_credential_fixture_really_breaks_the_span_at_the_cut() -> None:
    """THE POSITIVE CONTROL for the arms below, in the shape
    ``test_the_over_window_fixture_really_puts_the_cut_inside_the_tail`` established. Each of those
    asserts an absence, and an absence cannot tell a working walk from a fixture whose credential never
    came near the cut. Four lines say where the cut actually lands."""
    text = _split_credential_over_window()
    assert len(text) > redaction._REDACT_WINDOW, "the fixture is not over the window at all"

    cut = redaction._last_cut(text, redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET)
    opener = text.rfind(redaction._USERINFO_OPENER, 0, cut)
    assert opener >= 0, "the opener is not inside the window, so no span can straddle the cut"
    assert text[opener + len(redaction._USERINFO_OPENER) : cut] == _PASSWORD_HEAD, (
        "the cut no longer falls between the two halves of the quoted password"
    )
    assert "@" not in text[opener:cut], (
        "the terminator is inside the head, so the span is not broken"
    )


def test_the_fence_a_whitespace_cut_hands_half_a_credential_to_the_log() -> None:
    """THE DEFECT, on the shipped pattern rather than a strawman, pinned so nobody drops the second
    walk as redundant with the first.

    A whitespace cut is safe for a pattern that either cannot hold whitespace or still matches with
    its tail gone. ``_INVALID_URL_USERINFO`` is neither: its trailing ``@`` is REQUIRED, so a cut
    inside its span does not shorten the match, it kills it. The name walk cannot cover that --
    ``_ends_with_name_token`` asks a name-shaped question, and this head is deliberately not
    name-shaped."""
    text = _split_credential_over_window()
    head, dropped = _clamp_without_the_credential_walk(
        text, redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET
    )
    assert dropped, "the control clamp dropped nothing, so it is not exercising a cut at all"
    assert _PASSWORD_HEAD not in redact(text), (
        "the unbounded redactor no longer scrubs this credential, so the arms below cannot tell a "
        "closed leak from a fixture the pattern was never going to catch"
    )
    assert _PASSWORD_HEAD in redact(head), (
        "the whitespace cut alone no longer strands the credential, so the fence this walk was built "
        "against has moved and _drop_truncated_userinfo needs re-justifying"
    )


def test_the_clamp_drops_a_credential_span_its_own_cut_broke() -> None:
    """The positive half of the arm above, through every entry point that clamps.

    ``safe_text`` is listed separately because it calls ``_clamp`` directly rather than through
    ``clamp_untrusted``, so a fix wired only into the public pairing would leave the stored
    ``last_error`` leaking."""
    text = _split_credential_over_window()
    assert _PASSWORD_HEAD not in redact_untrusted(text)
    assert _PASSWORD_HEAD not in redact(clamp_untrusted(text))
    assert _PASSWORD_HEAD not in safe_text(text, limit=100_000)


def test_one_credential_span_can_cover_a_second_opener_and_both_go() -> None:
    """The tail is ``[^\\r\\n]``, so it spans whitespace and spans a second opener: one match can cover
    several credentials. A walk that dropped only the opener nearest the cut would leave the first
    one's password standing, which is why ``_first_truncated_userinfo`` returns the LEFTMOST straddling
    opener rather than the last."""
    cut = redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET
    second_head = "second0head1"
    opening = (
        " "
        + redaction._USERINFO_OPENER
        + _PASSWORD_HEAD
        + " "
        + redaction._USERINFO_OPENER
        + second_head
        + " "
    )
    text = _filler(cut - len(opening)) + opening + "z" * 60 + "@host'" + " tail" * 30

    assert _PASSWORD_HEAD not in redact(text) and second_head not in redact(text), (
        "the unbounded redactor no longer covers both openers with one match, so this fixture is not "
        "the case the leftmost rule exists for"
    )
    out = redact_untrusted(text)
    assert _PASSWORD_HEAD not in out and second_head not in out


def test_the_credential_walk_is_bounded_by_the_window_not_by_the_peer(
    record_property: _RecordProperty,
) -> None:
    """THE COST HALF, on the argument ``test_the_token_walk_is_bounded_by_the_window_not_by_the_peer``
    makes: the PEER chooses how many passes the walk takes, so each pass has to stay inside the
    region it drops. That arm reads a count now (BACKLOG #2896); this one reads CPU time.

    The walk is bounded by two properties rather than counts. A pass searches one
    ``_USERINFO_SPAN``-wide region behind the cut -- further back than that, a span ends inside the
    head, where the head's bytes are the text's bytes and the match still stands. And a pass consumes
    at least one opener, so the passes cannot outnumber the openers a window holds. The searched
    regions OVERLAP between passes, unlike the token walk's, so the cost is passes times the span and
    not one sweep of the window -- ``_drop_truncated_userinfo`` carries that correction.

    **A sweep, because the cost is not monotone in the shape and one sample of it measures nothing.**
    The fixture is the worst of a sweep of the gap between opener and terminator, in steps of 5 from
    0 to 125: openers close enough together that a span reaches past the cut, far enough apart that a
    pass steps back over only a few. A gap of 120 or more takes ONE pass and 0.05 ms, because past
    that no span can reach an ``@`` beyond the cut.

    **A CPU-time ratio now, not the 0.05 s budget (BACKLOG #2958).** The arm clamps one wall at an
    eighth of the shipped window and one at the shipped window, and divides. A walk linear in the
    window reads about 8 and a quadratic one about 64, so ``_CPU_GROWTH_LINE`` sits between them. The
    budget had to go because its margin was the one that failed #2896: measured 2026-10-13 on an
    unloaded Windows box, this clamp cost 5.3 to 9.7 ms of wall time against 50 ms, and the token walk
    went red on a loaded runner from 6 to 8 ms. Measured the same day in CPU time, over four runs: a
    ratio of 7.3 to 9.1, and 5.8 to 7.0 ms at the shipped window, under ``_CPU_CEILING_SECONDS`` by
    about 70 times. The control below reads 62 to 76 for a search that restarts at index 0.

    **Re-measured 2026-10-27 (Central) on the instrument BACKLOG #3721 moved it to**, on a 32-way
    Windows box: 6.6 to 8.0 idle over six runs, and a review's runs read up to 9.8, about 2.4 times
    under the line. The control's readings, and why
    the instrument moved, are under the control below.

    **An absolute bound is kept, but it is ten times looser than the old one.** BACKLOG #2952 limit 3
    asks that an absolute bound on one clamp's cost survive. A pure ratio would give it up, so the
    shipped window is also held under ``_CPU_CEILING_SECONDS``. That ceiling passes a walk that stays
    linear but costs up to about 70 times today's, where the old budget caught about 8 times. The
    batch 255 Manager ruling on #2952 and #2958 (2026-10-13) chose that trade for headroom on a loaded
    runner. The ratio's own margin is smaller, about 2.4 times, so load can still turn it red."""
    growth, large, small = _credential_walk_growth()
    _record_reading(
        record_property, growth, _CPU_GROWTH_LINE, over=False, unit="ratio", sides=(large, small)
    )
    _record_reading(
        record_property, large, _CPU_CEILING_SECONDS, over=False, unit="cpu_s", label="ceiling"
    )
    assert growth < _CPU_GROWTH_LINE, (
        f"an eight times wider window cost the credential walk {growth:.1f} times the CPU time, over "
        f"the {_CPU_GROWTH_LINE} line -- the walk is no longer linear in the window"
    )
    assert large < _CPU_CEILING_SECONDS, (
        f"clamping a shipped-window wall of credential spans cost {large:.4f} CPU seconds against a "
        f"{_CPU_CEILING_SECONDS}s ceiling"
    )


def test_a_credential_search_from_index_0_is_quadratic_on_the_same_line(
    monkeypatch: pytest.MonkeyPatch, record_property: _RecordProperty
) -> None:
    """Live positive control for the arm above: the SAME walls, the SAME clock and the SAME line, with
    the search behind the cut started at index 0 instead of one ``_USERINFO_SPAN`` back.

    That is the obvious spelling, and it is the one the bound exists against: every pass then reads
    every opener in the head, so the cost is passes times openers. Without this control a ratio that
    read 8 for every walk would pass the arm while measuring nothing. It patches the module global
    ``_drop_truncated_userinfo`` reads, so the whole shipping path runs the quadratic search.

    One rep for the large input, because a slow sample there only helps this assertion.

    **A slow SMALL sample is what hurts it, and that is how it went red (BACKLOG #3721).** It read 13.6
    and 15.3 on ``windows-2022`` merge-group legs, against 62 to 76 here. Measured 2026-10-27
    (Central) on a 32-way Windows box, with twelve GIL-free threads started with the control and
    left running for 0.25 s, the shape of a thread an earlier test leaves behind: the old instrument
    (the process clock, every small sample first) read 7.9 to 23.8 over eighteen runs, every one
    under the line. The one now in :func:`_thread_cpu_sample` and :func:`_interleaved_growth` read
    63.4 to 90.0 under that load, and 54.2 to 80.8 idle, at least 2.2 times over the line. Forty busy
    PROCESSES on that box moved neither clock out of its idle range, but a 4-vCPU runner, whose
    workers share cores, is not measured. What ran on the hosted runner is not known either; this is
    a mechanism that can give the reading, not its established cause."""

    def search_from_zero(text: str, cut: int) -> int:
        pos = 0
        while (start := text.find(redaction._USERINFO_OPENER, pos, cut)) >= 0:
            match = redaction._INVALID_URL_USERINFO.match(text, start)
            if match is not None and match.end() > cut:
                return start
            pos = start + 1
        return -1

    monkeypatch.setattr(redaction, "_first_truncated_userinfo", search_from_zero)
    growth, large, small = _credential_walk_growth(large_reps=1)
    _record_reading(
        record_property, growth, _CPU_GROWTH_LINE, over=True, unit="ratio", sides=(large, small)
    )
    assert growth > _CPU_GROWTH_LINE, (
        f"a search from index 0 grew only {growth:.1f} times for an eight times wider window, under "
        f"the {_CPU_GROWTH_LINE} line. The ratio no longer separates a bounded search from an "
        f"unbounded one, so the arm above is not measuring anything"
    )


def _credential_wall(window: int) -> str:
    """The worst wall of credential spans for a ``clamp_untrusted`` of ``window``: the 75-character gap
    the sweep found, run past the cut, then a peer-sized tail."""
    cut = window - redaction._CLAMP_MARKER_BUDGET
    block = redaction._USERINFO_OPENER + "x" * 75 + "@"
    return (block * (cut // len(block) + 2))[: cut + 200] + "Q" * 200_000


def _credential_walk_growth(large_reps: int = 3) -> tuple[float, float, float]:
    """``(ratio, large, small)``: CPU seconds for one clamp of a ``_credential_wall`` at the shipped
    window, over the same at an eighth of it, then each of those two readings alone.

    Both walls are checked before anything is divided, because a ratio hides a broken reading: a walk
    that stopped after a pass or two would be fast at both sizes for the wrong reason."""
    small_window, large_window = redaction._REDACT_WINDOW // 8, redaction._REDACT_WINDOW
    small_wall, large_wall = _credential_wall(small_window), _credential_wall(large_window)
    for window, hostile in ((small_window, small_wall), (large_window, large_wall)):
        head, _ = redaction._clamp(hostile, window - redaction._CLAMP_MARKER_BUDGET)
        assert len(head) < redaction._USERINFO_SPAN, (
            f"the walk stopped with {len(head)} characters still in hand at a {window}-character "
            f"window, so this fixture is not measuring a full-window walk"
        )
    return _interleaved_growth(
        lambda: clamp_untrusted(small_wall, window=small_window),
        lambda: clamp_untrusted(large_wall, window=large_window),
        large_reps,
    )


def test_the_credential_walk_costs_an_ordinary_message_nothing() -> None:
    """THE CONTROL the arms above need, and the one a careless run drops. Everything else here asserts
    that a credential is ABSENT, and dropping the string wholesale would satisfy every one of them.

    A complete span under the window is untouched by the walk and redacted by the pattern, so the
    diagnostic still says WHERE the endpoint pointed -- which is the whole reason the host after the
    ``@`` is kept."""
    message = "InvalidURL: nonnumeric port: 'pw0rdhead1 more@ops.example'"
    assert clamp_untrusted(message) == message
    assert redact_untrusted(message) == "InvalidURL: nonnumeric port: '[redacted]@ops.example'"


def test_clamp_never_cuts_inside_a_token() -> None:
    """A cut at an arbitrary offset is the leak in a second costume: it can take one delimiter off a
    two-delimiter run just as a prefix truncation does. The cut lands on whitespace or on nothing, so a
    field run with no whitespace after it is dropped whole rather than halved."""
    window = redaction._REDACT_WINDOW
    out = redact(clamp_untrusted(_filler(100) + " A^B^C" + "Q" * (window * 2)))
    assert "A^B" not in out and "B^C" not in out


def test_clamp_yields_nothing_when_the_window_holds_no_boundary() -> None:
    """The honest end of the same rule. One solid run offers no safe cut anywhere, so the answer is the
    note alone -- over-redaction, never a fragment."""
    window = redaction._REDACT_WINDOW
    clamped = clamp_untrusted("MRN123456^H^MR" + "A" * (window + 100))
    assert "MRN123456" not in clamped
    assert clamped.strip().startswith("[redaction bound:")


def test_clamp_is_idempotent_because_two_handlers_filter_one_record() -> None:
    """``_install_phi_filters`` attaches a chain per handler, so a record going to stdout AND the
    off-box forwarder is scrubbed twice. A bound that re-cut on the second pass would ship two sinks
    two different strings. Idempotence comes from the result fitting the window, not from recognising
    the note -- see the arm below for why that distinction is load-bearing."""
    once = clamp_untrusted(_over_window(" DOE^JANE^M trailing"))
    assert len(once) <= redaction._REDACT_WINDOW
    assert clamp_untrusted(once) == once


def test_a_peer_cannot_bypass_the_bound_by_writing_the_note_into_its_payload() -> None:
    """The obvious way to make the clamp idempotent is to look for its own note and return early. A
    remote peer writes the text of an MSA-3, so it can write that note -- and a bound a peer can switch
    off is not a bound. The length check cannot be spoofed."""
    note = clamp_untrusted(_over_window(" tail"))[-60:]
    hostile = _filler(redaction._REDACT_WINDOW * 2) + note
    assert len(clamp_untrusted(hostile)) <= redaction._REDACT_WINDOW


def test_clamp_reports_what_it_dropped_without_becoming_redactable() -> None:
    """The note has to survive ``redact`` unchanged, or re-applying ``safe_text`` at the store-layer
    chokepoint would rewrite it and break the fixed point. So: no delimiter pair, no capitalized token
    that could pair into a name run, and a separator in the count so an eight-digit one is not read as
    a bare ``YYYYMMDD`` by ``_DATE_RUN``."""
    note = redaction._clamp_marker(19_800_505)
    assert redact(note) == note
    assert "19_800_505" in note


def test_clamp_leaves_anything_short_enough_to_read_byte_identical() -> None:
    """The ordinary case is every case an operator sees. ``dropped == 0`` must mean untouched, or this
    change would be a rewrite of every stored ``last_error`` rather than a bound on a hostile one."""
    for text in ("connection refused: timeout after 5s", "", ADT, "y" * 5000):
        assert clamp_untrusted(text) == text


def test_the_bound_does_not_cost_a_normal_message_its_redaction() -> None:
    """THE CONTROL a careless run drops. Every arm above asserts that something is ABSENT, and dropping
    the whole input satisfies all of them at once. This says the redactor still works on the input it
    was built for."""
    out = safe_text(f"router error near {ADT}")
    for token in ("DOE", "JANE", "100^^^H^MR", "19800101"):
        assert token not in out
    assert out.startswith("router error near MSH|[redacted]")
    assert "[redaction bound:" not in out
    assert "DOE" not in safe_text("patient DOE JANE dob 1980-05-05 not found")
    assert safe_text("hl7 version 2.5.1 != expected 2.3") == "hl7 version 2.5.1 != expected 2.3"


def test_safe_text_reports_the_two_counts_apart() -> None:
    """``(+N chars)`` is redacted text held back; the note is raw characters never scanned. Adding them
    would report a total in neither unit. Both appear when both happened."""
    out = safe_text(_over_window(" tail"), limit=40)
    assert "…(+" in out and "[redaction bound:" in out


def test_safe_text_bound_splits_safe_text_into_its_head_and_its_note() -> None:
    """``redact_bounded_head(head, note)``, held back and with the note after it, is
    ``safe_text(text)`` (BACKLOG #3045, #5925). A text that fits has no note and is its own head.
    The last input ends in a value the cut leaves last, which ``safe_text(head)`` alone keeps."""
    for text in (_over_window(" tail"), "DOE JANE short", "a|b|mrn: 12345 " + "q" * 70_000):
        head, note = safe_text_bound(text)
        bounded = redaction._held_back(redaction.redact_bounded_head(head, note), 200)
        assert bounded + note == safe_text(text)
        assert (head is text) == (note == "")
    head, note = safe_text_bound("a|b|mrn: 12345 " + "q" * 70_000)
    assert "12345" in safe_text(head) and "12345" not in safe_text(head + " " + "q" * 70_000)
    assert safe_text_bound(_over_window(" tail"))[1].startswith(" [redaction bound: dropped ")


#: The three 16 MiB shapes the cost arms use, built on demand.
#:
#: **Built by a factory rather than passed as ``parametrize`` VALUES**, because pytest renders a
#: parameter into the test id: three 16 MiB strings as values produced a 168 MB report and a
#: ``ValueError`` out of ``os`` on the path built from one. The id is the label now.
_FRAME_CAP_SHAPES = {
    "segment-shaped": lambda: "PID|1||100^^^H^MR||DOE^JANE^M||19800505|F\r" * 400_000,
    "delimiter-free prose": lambda: "the quick brown fox jumped over it " * 500_000,
    "one solid run": lambda: "A" * 16_000_000,
}


#: The one frame-cap shape still read against ``_SCAN_BUDGET_SECONDS``. Prose and then the segment
#: shape left it for a CPU-time ratio (BACKLOG #2958), each because its margin was the thin one.
_FRAME_CAP_BUDGET_SHAPES = ("one solid run",)


@pytest.mark.parametrize("label", _FRAME_CAP_BUDGET_SHAPES)
def test_a_frame_cap_sized_input_no_longer_buys_the_event_loop(
    label: str, record_property: _RecordProperty
) -> None:
    """Event-loop responsiveness against an input a remote peer sizes, for the one frame-cap shape
    still on the wall-clock budget. It was the row's acceptance arm while it read all three shapes;
    the acceptance now spans it and the prose and segment arms named below.

    A negative acknowledgment's MSA-3 runs to the 16 MiB frame cap, and ``safe_text`` scanned all of it
    before truncating to 200 characters. Measured unbounded on the author's box: 0.29 s for the
    segment shape and 0.78 s for prose, which matches the 0.53-0.94 s band measured independently on
    another. Those are the first readings, of shapes this arm no longer reads. The solid run's
    current unbounded reading is in the control below; the prose and segment controls read a
    CPU-time ratio, not seconds.

    The budget is ``_SCAN_BUDGET_SECONDS`` -- the same line the #1437 cost arms use, so a regression
    that reopened the scan would fail here at the same threshold it fails there -- and best-of-3
    because a scheduling hiccup can only inflate a sample.

    **Kept on the budget because the margin is wide (BACKLOG #2958).** Measured best-of-3 on
    2026-10-13, three runs on an unloaded Windows box: 0.06 to 0.09 ms for the solid run. A runner
    would have to inflate it at least 550 times to fake a red. The token walk that failed #2896 had
    about 7 times. The other two shapes moved to the CPU clock:
    ``test_a_frame_cap_sized_prose_costs_what_a_window_of_it_costs`` and
    ``test_a_frame_cap_sized_segment_input_costs_what_a_window_of_it_costs``.

    **This shape has no whitespace, so the clamp keeps an empty head** and this arm times the clamp,
    not a scan of a window. No arm in this file now holds a non-empty frame-cap window under this
    number on the wall clock. The segment arm holds one under the same number on the thread CPU
    clock, ``_SEGMENT_CEILING_SECONDS``; the prose arm holds one only under the looser
    ``_CPU_CEILING_SECONDS``. The parametrize over one shape is kept so the test id, and the
    readings recorded under it, stay what they were."""
    text = _FRAME_CAP_SHAPES[label]()
    assert len(text) >= 16_000_000
    best = _best_of(lambda: safe_text(text))
    _record_reading(record_property, best, _SCAN_BUDGET_SECONDS, over=False, unit="s")
    assert best < _SCAN_BUDGET_SECONDS, (
        f"safe_text on {len(text)} characters of {label} cost {best:.4f}s of the event loop against "
        f"a {_SCAN_BUDGET_SECONDS}s budget"
    )


@pytest.mark.parametrize("label", _FRAME_CAP_BUDGET_SHAPES)
def test_control_the_budget_shapes_are_expensive_unbounded(
    label: str, record_property: _RecordProperty
) -> None:
    """Non-vacuity for the budget arm above, on the SAME fixture and the SAME line. Without it, a fast
    ``safe_text`` would be equally consistent with a fixture too cheap to measure anything.
    ``redact`` is called directly, which is what ``safe_text`` did before the bound. Measured
    2026-10-13, five single samples: 1.24 to 1.56 s for the solid run. One sample, because noise can
    only make it slower."""
    text = _FRAME_CAP_SHAPES[label]()
    best = _best_of(lambda: redact(text), 1)
    _record_reading(record_property, best, _SCAN_BUDGET_SECONDS, over=True, unit="s")
    assert best > _SCAN_BUDGET_SECONDS, (
        f"the unbounded scan of {label} cost only {best:.4f}s, under the {_SCAN_BUDGET_SECONDS}s "
        f"budget the bounded arm clears -- this fixture no longer discriminates"
    )


def _frame_cap_growth(
    label: str, scan: Callable[[str], object], large_reps: int = 3
) -> tuple[float, float, float]:
    """``(ratio, large, small)``: CPU seconds for ``scan`` over the 16 MiB shape ``label`` names,
    over the same for one window of it, then each of those two readings alone.

    **A window as the small size, so the two sides of the line are far apart.** The prose is about
    267 windows long, the segment shape about 256. Bounded, both inputs cost one window's scan and
    the ratio is near 1; unbounded, it is near that window count. An 8x pair, the shape the MRN arm
    uses, would read 8 unbounded and sit under the line."""
    large_text = _FRAME_CAP_SHAPES[label]()
    small_text = large_text[: redaction._REDACT_WINDOW]
    return _interleaved_growth(lambda: scan(small_text), lambda: scan(large_text), large_reps)


def test_a_frame_cap_sized_prose_costs_what_a_window_of_it_costs(
    record_property: _RecordProperty,
) -> None:
    """The frame-cap arm's prose shape, on a CPU-time ratio rather than the 0.05 s budget (BACKLOG
    #2958).

    Its margin was the thin one: measured 2026-10-13 on an unloaded Windows box, 4.2 to 6.9 ms of wall
    time against 50 ms, the class of margin the token walk lost on a loaded runner (#2896). Measured
    the same day in CPU time, over four runs: a ratio of 0.9 to 1.3, and 4.8 to 5.6 ms for the frame
    cap, under ``_CPU_CEILING_SECONDS`` by about 90 times. The control below reads 282 to 320 for the
    unbounded scan.

    **Those readings are the process clock's.** Re-measured 2026-10-27 (Central) on the instrument
    BACKLOG #3721 moved this file to, over four runs: 0.84 to 1.14, 4.95 to 7.25 ms, and 237 to 275
    for the control.

    **The ceiling is an absolute bound of the kind BACKLOG #2952 limit 3 asks to keep**, ten times looser than
    the old line: it passes a scan up to about 69 times today's, on the re-measured 7.25 ms. ``safe_text`` runs the whole clamp on
    this input, the name walk included."""
    growth, large, small = _frame_cap_growth("delimiter-free prose", safe_text)
    _record_reading(
        record_property, growth, _CPU_GROWTH_LINE, over=False, unit="ratio", sides=(large, small)
    )
    _record_reading(
        record_property, large, _CPU_CEILING_SECONDS, over=False, unit="cpu_s", label="ceiling"
    )
    assert growth < _CPU_GROWTH_LINE, (
        f"safe_text on the frame-cap prose cost {growth:.1f} times one window of it, over the "
        f"{_CPU_GROWTH_LINE} line -- the scan is no longer bounded by the window"
    )
    assert large < _CPU_CEILING_SECONDS, (
        f"safe_text on the frame-cap prose cost {large:.4f} CPU seconds against a "
        f"{_CPU_CEILING_SECONDS}s ceiling"
    )


def test_control_the_same_inputs_are_expensive_unbounded(
    record_property: _RecordProperty,
) -> None:
    """Non-vacuity for the prose arm above, in the shape ``test_the_hostile_fixture_is_actually_hostile``
    established: without it, a cheap ``safe_text`` would be equally consistent with a fixture too
    cheap to measure anything. ``redact`` is called directly, which is what ``safe_text`` did before
    the bound. **The same pair, the same clock and the same line as the arm**, so the line provably
    separates a bounded scan from an unbounded one. One rep for the large input, because a slow
    sample there only helps this assertion."""
    growth, large, small = _frame_cap_growth("delimiter-free prose", redact, large_reps=1)
    _record_reading(
        record_property, growth, _CPU_GROWTH_LINE, over=True, unit="ratio", sides=(large, small)
    )
    assert growth > _CPU_GROWTH_LINE, (
        f"the unbounded scan cost only {growth:.1f} times one window of it, under the "
        f"{_CPU_GROWTH_LINE} line the bounded arm clears -- this fixture no longer discriminates "
        f"and the line needs re-deriving"
    )


#: The absolute bound the frame-cap segment arm reads, in thread CPU seconds for the 16 MiB
#: segment-shaped input, the input the budget arm timed with ``safe_text`` before this arm left it.
#: **The same number as ``_SCAN_BUDGET_SECONDS``**, not ``_CPU_CEILING_SECONDS``, which is ten
#: times looser than the budget on the same input. Its own literal for the reason
#: ``_OPS_CEILING_SECONDS`` gives. The readings and the margin are in the arm's docstring.
_SEGMENT_CEILING_SECONDS = 0.05


def test_a_frame_cap_sized_segment_input_costs_what_a_window_of_it_costs(
    record_property: _RecordProperty,
) -> None:
    """The frame-cap arm's segment shape, on a CPU-time ratio rather than the 0.05 s budget (BACKLOG
    #2958 step 2), in the shape the prose arm above moved to, because the hosted wall-clock margin
    was thin; the hosted readings are in the comment on ``_SCAN_BUDGET_SECONDS``.

    Measured 2026-11-26 (Central) on a Windows box, over twelve runs: a ratio of 0.85 to 1.6, at
    least 15 times under the line. Over twelve more on a 32-core Windows box, against the redactor
    of engine PR 3329, seven of this arm alone and five inside a ``pytest -n 12`` run of this file:
    a ratio of 0.93 to 1.40, and 2.94 to 4.23 ms of CPU for the frame cap, the slowest under
    ``-n 12``, at least 0.05 / 0.00423 = 11.8 times under ``_SEGMENT_CEILING_SECONDS``.

    **The ceiling is read on the large side, at the budget's number**, the input and the number the
    budget arm used, on thread CPU time rather than wall time. Thread CPU time does not charge time
    the thread spends blocked, so neither bound here reads a stall of that kind;
    ``test_the_separator_sniff_on_operational_text_grows_linearly`` states that cost and the
    loaded-runner factor once. The ``-n 12`` run did not oversubscribe the 32 cores, and no hosted
    CPU reading exists yet. The hosted wall readings are a different statistic, a best single call,
    so they do not bound this one.

    **A wider window is the ceiling's to read, not the ratio's:** a change that widens the clamp's
    window moves both sides of the ratio, since the small side is cut at ``_REDACT_WINDOW``, and the
    ceiling passes a widening of up to the margin above, about 11.8 times;
    ``test_the_redact_window_is_pinned_for_the_frame_cap_ratios`` reads that, with no clock."""
    growth, large, small = _frame_cap_growth("segment-shaped", safe_text)
    _record_reading(
        record_property, growth, _CPU_GROWTH_LINE, over=False, unit="ratio", sides=(large, small)
    )
    _record_reading(
        record_property, large, _SEGMENT_CEILING_SECONDS, over=False, unit="cpu_s", label="ceiling"
    )
    assert growth < _CPU_GROWTH_LINE, (
        f"safe_text on the frame-cap segment shape cost {growth:.1f} times one window of it, over "
        f"the {_CPU_GROWTH_LINE} line -- the scan is no longer bounded by the window"
    )
    assert large < _SEGMENT_CEILING_SECONDS, (
        f"safe_text on the frame-cap segment shape cost {large:.4f} CPU seconds against a "
        f"{_SEGMENT_CEILING_SECONDS}s ceiling"
    )


def test_control_the_segment_input_is_expensive_unbounded(
    record_property: _RecordProperty,
) -> None:
    """Non-vacuity for the segment arm above: ``redact`` called directly, which is what
    ``safe_text`` did before the bound, on the same pair, the same clock and the same line. Measured
    2026-11-26 (Central) on a Windows box, over seventeen runs: 178 to 329. One rep for the large
    input, because a slow sample there only helps both assertions.

    **The ceiling is read over too**, on the same large input, so ``_SEGMENT_CEILING_SECONDS``
    provably separates the bounded scan from the unbounded one on this clock, as the budget's
    control did on the wall clock."""
    growth, large, small = _frame_cap_growth("segment-shaped", redact, large_reps=1)
    _record_reading(
        record_property, growth, _CPU_GROWTH_LINE, over=True, unit="ratio", sides=(large, small)
    )
    _record_reading(
        record_property, large, _SEGMENT_CEILING_SECONDS, over=True, unit="cpu_s", label="ceiling"
    )
    assert growth > _CPU_GROWTH_LINE, (
        f"the unbounded scan of the segment shape cost only {growth:.1f} times one window of it, "
        f"under the {_CPU_GROWTH_LINE} line the bounded arm clears -- this fixture no longer "
        f"discriminates and the line needs re-deriving"
    )
    assert large > _SEGMENT_CEILING_SECONDS, (
        f"the unbounded scan of the segment shape cost only {large:.4f} CPU seconds, under the "
        f"{_SEGMENT_CEILING_SECONDS}s ceiling the bounded arm clears -- this fixture no longer "
        f"discriminates"
    )


#: The widest window the window-relative ratio arms were derived for, in characters.
_REDACT_WINDOW_PINNED = 64 * 1024


@pytest.mark.parametrize("label", ("delimiter-free prose", "segment-shaped"))
def test_the_redact_window_is_pinned_for_the_frame_cap_ratios(label: str) -> None:
    """A clock-free guard on the clamp's window, which the window-relative ratio arms cannot read.

    At least the prose, segment and credential-walk arms size both sides of their ratio from
    ``_REDACT_WINDOW``, so a wider window moves both sides together, and their ceilings pass a
    widening; the segment arm's docstring gives its figure. **This bound is what reads a
    widening.** It reads the constant, and the head ``safe_text_bound`` returns, which is what
    ``safe_text`` scans today, so a widening made in that call is read too. A widening made in a
    caller that bypasses ``safe_text_bound``, or in ``clamp_untrusted``'s default, is not. A
    narrower window only makes the clamp cheaper, so it is an upper bound."""
    advice = (
        "the window-relative ratio arms were derived for. Their sides are sized from the window, "
        "so no ratio sees a wider one: re-measure at least the prose, segment and credential-walk "
        "arms and their ceilings on the new window, then raise _REDACT_WINDOW_PINNED"
    )
    assert redaction._REDACT_WINDOW <= _REDACT_WINDOW_PINNED, (
        f"_REDACT_WINDOW is {redaction._REDACT_WINDOW} characters, over the "
        f"{_REDACT_WINDOW_PINNED} {advice}"
    )
    head, note = redaction.safe_text_bound(_FRAME_CAP_SHAPES[label]())
    assert note, f"the {label} frame-cap shape was not cut at all"
    assert len(head) <= _REDACT_WINDOW_PINNED, (
        f"safe_text scans a {len(head)}-character head of the {label} frame-cap shape, over the "
        f"{_REDACT_WINDOW_PINNED} {advice}"
    )


#: The corpus the property arm below draws from. **Whole tokens, not characters.** The leak needs a
#: RUN of adjacent name-shaped tokens behind the cut, and a uniform character alphabet essentially
#: never builds one: the first cut of that arm drew characters, and its own control found zero leaks
#: on the KNOWN-LEAKY walk -- which made its zero on the fixed walk worth nothing.
#:
#: **The credential message is a token here rather than a separate corpus**, so the arm below reaches
#: both leak classes the cut has produced: the name run the walk was built for, and the span whose
#: required ``@`` a cut destroys. It carries a space inside the quoted password on purpose -- that is
#: the only shape a whitespace cut can break -- and the head is lowercase-led so the NAME walk is not
#: what removes it.
_FUZZ_TOKENS = (
    "SMITH", "DOE", "JANE", "ROE", "AA", "BB", "MR", "ADT",
    "Smith", "Doe", "Jane", "Ab",
    "ok", "rejected", "patient", "x", "12", "1980-05-05",
    "a^b", "P|Q", "100^^^H^MR", "-", "(DOE", "DOE)",
    "nonnumeric port: 'pw0rd head1@host'",
)  # fmt: skip


def _fuzz_text(rand: random.Random) -> str:
    parts: list[str] = []
    for _ in range(rand.randint(0, 25)):
        parts.append(rand.choice(_FUZZ_TOKENS))
        parts.append(rand.choice((" ", " ", " ", "  ", "\t", "\n")))
    return "".join(parts)


def _last_cut_walk(text: str, cut: int, steps: int) -> int:
    """The name walk spelled the way PR 1319 shipped it, for at most ``steps`` tokens.

    Two controls are cut from this one spelling, so they cannot drift apart. Capped at three steps it
    is the LEAK ``_three_step_clamp`` reproduces. Left to run until it stops it is the COST
    ``test_the_last_cut_spelling_of_the_walk_is_quadratic_on_the_same_meter`` reproduces: each step
    copies ``text[:cut]`` from index 0 and ``_last_cut`` scans back to index 0."""
    for _ in range(steps):
        if not cut:
            break
        end = len(text[:cut].rstrip(redaction._CUT_CHARS))
        start = redaction._last_cut(text, end) + 1
        if not redaction._ends_with_name_token(text[start:end]):
            break
        cut = start
    return cut


def _three_step_clamp(text: str, window: int) -> tuple[str, int]:
    """``_clamp`` with the walk PR 1319 shipped: at most three tokens, then stop.

    Kept as the positive control for the arm below and for nothing else. An absence arm over a random
    corpus is worthless until something shows the corpus can produce the thing being asserted absent,
    and the honest something is the defect itself."""
    if len(text) <= window:
        return text, 0
    cut = _last_cut_walk(text, max(redaction._last_cut(text, window), 0), steps=3)
    return text[:cut], len(text) - cut


def _clamp_leaks(clamp: Callable[[str, int], tuple[str, int]], trials: int) -> int:
    """How many trials keep a token through ``clamp`` that the UNBOUNDED redactor scrubs."""
    rand = random.Random(1576)  # seeded: a flaky PHI arm gets muted, so this one cannot flake
    leaks = 0
    for _ in range(trials):
        text = _fuzz_text(rand)
        head, dropped = clamp(text, rand.randint(1, max(len(text), 1)))
        if not dropped:
            continue
        if set(redact(head).split()) - set(redact(text).split()):
            leaks += 1
    return leaks


def test_no_token_survives_the_clamp_that_the_unbounded_scan_scrubs() -> None:
    """THE LEAK PROPERTY, over a corpus rather than the one reproduction that exposed it.

    The rule the arms above are instances of: clamping may drop anything, and may over-redact
    freely, but it may never KEEP a token the unbounded redactor would have scrubbed. That is what
    BACKLOG #1576 must not trade away for its bound.

    **Two controls, because the clamp now has two walks and one control cannot arm both.** Each is a
    pre-fix spelling on the same seed and the same corpus, since an absence over random input proves
    nothing until something proves the input can produce the thing. Measured at 1,500 trials: 0 here,
    against 113 on the three-step name walk and 98 with the credential walk removed.

    **The three-step number was 31 before the corpus grew an ``_INVALID_URL_USERINFO`` token.** The
    rise is the corpus reaching a second leak class, not the name walk getting worse.

    **WHAT THIS CORPUS REACHES, which is still less than the rule it checks.** ``_fuzz_text`` joins
    whole tokens with whitespace, so it exercises leaks that turn on where the cut falls BETWEEN
    tokens. It cannot reach a leak that turns on text the window never sees: a clamp that drops the
    ``MSH`` declaring custom delimiters leaves ``_sniff_delimiters`` nothing to read, and no token
    list produces that, because the dependency is on the whole text rather than on a span. That one
    is an accepted residual (BACKLOG #1848), pinned by the strict xfail
    ``test_a_custom_delimiter_fragment_whose_msh_the_clamp_drops_is_scrubbed``. Both controls share
    the blind spot, so a zero here is evidence about the two walks and about nothing else."""
    shipped = _clamp_leaks(redaction._clamp, 1_500)
    name_control = _clamp_leaks(_three_step_clamp, 1_500)
    credential_control = _clamp_leaks(_clamp_without_the_credential_walk, 1_500)
    assert name_control, (
        "the pre-fix name walk leaked nothing on this corpus, so the corpus cannot produce that "
        "defect and the assertion below is vacuous -- re-check _FUZZ_TOKENS before trusting a zero"
    )
    assert credential_control, (
        "dropping the credential walk leaked nothing on this corpus, so the corpus no longer "
        "produces a cut inside a quoted password -- re-check _FUZZ_TOKENS before trusting a zero"
    )
    assert not shipped, f"{shipped} of 1,500 trials kept a token the unbounded scan scrubs"


class _MeteredText(str):
    """A ``str`` that counts the characters each read of it touches: the clamp's cost with the clock
    taken out.

    An index is one character, a slice is the characters it copies, and a search is the characters
    between where it starts and where it stops. An index hands back a plain one-character ``str``.

    **A slice hands back a ``_MeteredText`` that charges the SAME counter (BACKLOG #2952 limit 1).**
    The first version handed back a plain ``str``, so a walk run on one ``text[:cut]`` copy was
    charged the copy and nothing else. A quadratic walk spelled that way read a growth of 2.0005,
    under the line, measured 2026-10-13. Charging the copy's own reads to the parent closes it, and
    the shipped walk's ``text[start:end]`` token reads are now charged as well. That is why the
    meter charges ``endswith`` and ``rstrip``, the two methods ``_ends_with_name_token`` calls on a
    token.

    **Why characters and not calls.** The two spellings of the name walk take the same number of
    steps. What separates them is how far each step reaches, so a step count reads them as equal.

    **What it refuses.** Every public ``str`` method it does not charge (``_UNMETERED_READS``), and
    four operators that would hand the text to unmetered code: ``str()``, ``in``, iteration and
    ``+`` (BACKLOG #2952 limit 2). ``str(text)`` was the second way past the meter, a plain copy any
    search could then read for free.

    **WHAT IT STILL CANNOT SEE, which is more than the floor in ``_walk_cost`` covers.** At least
    these: a read made by the regex engine; an unbound call such as ``str.rfind(text, ...)`` or
    ``str.__str__(text)``; an operator this class does not override, or one with a plain ``str`` on
    its left, such as ``"" + text``, ``text * 2`` or ``text == other``; and a method of ANOTHER
    string that reads this one, such as ``"".join([text])``. Each reaches the C code without passing
    through this class. The floor
    refuses a walk charged less than one touch per character it dropped. It passes a walk that
    charges that much and then does unbounded work through one of those routes. So the walk arms show
    that the shipped spelling is linear and that the spellings they name are caught. They do not show
    that every quadratic spelling is."""

    _meter: list[int]

    def __new__(cls, value: str, meter: list[int] | None = None) -> _MeteredText:
        made = super().__new__(cls, value)
        made._meter = [0] if meter is None else meter
        return made

    @property
    def touched(self) -> int:
        """Characters charged so far, to this text and to every slice taken from it."""
        return self._meter[0]

    def _charge(self, chars: int) -> None:
        self._meter[0] += chars

    def __getattribute__(self, name: str) -> Any:
        if name in _UNMETERED_READS:
            raise AssertionError(
                f"str.{name} read a _MeteredText, and the meter does not charge for it. Override it "
                f"in _MeteredText with its cost before trusting a count taken through it"
            )
        return super().__getattribute__(name)

    def _refuse(self, operator: str) -> AssertionError:
        return AssertionError(
            f"{operator} handed a _MeteredText to code the meter does not charge. Charge it in "
            f"_MeteredText before trusting a count taken through it"
        )

    def __str__(self) -> str:
        raise self._refuse("str()")

    def __contains__(self, key: object, /) -> bool:
        raise self._refuse("`in`")

    def __iter__(self) -> Iterator[str]:
        raise self._refuse("iteration")

    def __add__(self, value: str, /) -> str:
        raise self._refuse("`+`")

    def __getitem__(self, key: SupportsIndex | slice, /) -> str:
        got = super().__getitem__(key)
        self._charge(len(got))
        return _MeteredText(got, self._meter) if isinstance(key, slice) else got

    def endswith(
        self,
        suffix: str | tuple[str, ...],
        start: SupportsIndex | None = None,
        end: SupportsIndex | None = None,
        /,
    ) -> bool:
        longest = max(map(len, (suffix,) if isinstance(suffix, str) else suffix), default=0)
        self._charge(min(longest, len(self)))
        return super().endswith(suffix, start, end)

    def rstrip(self, chars: str | None = None, /) -> str:
        kept = super().rstrip(chars)
        # Every character stripped, plus the one that stopped the scan.
        self._charge(len(self) - len(kept) + (1 if kept else 0))
        return _MeteredText(kept, self._meter)

    def find(
        self, sub: str, start: SupportsIndex | None = None, end: SupportsIndex | None = None, /
    ) -> int:
        at = super().find(sub, start, end)
        low, high, _ = slice(start, end).indices(len(self))
        self._charge(max((at + len(sub) if at >= 0 else high) - low, 0))
        return at

    def rfind(
        self, sub: str, start: SupportsIndex | None = None, end: SupportsIndex | None = None, /
    ) -> int:
        at = super().rfind(sub, start, end)
        low, high, _ = slice(start, end).indices(len(self))
        self._charge(max(high - (at if at >= 0 else low), 0))
        return at


#: Every public ``str`` method ``_MeteredText`` does not charge for. Reading the text through one of
#: them is REFUSED rather than passed through, because an uncharged read is how a quadratic walk would
#: come back with a linear count. **Derived from the class, so charging a method is one edit:**
#: override it there and it leaves this set.
_UNMETERED_READS = frozenset(
    name for name in dir(str) if not name.startswith("_") and name not in vars(_MeteredText)
)

#: N for the two walk arms; 2N is twice it. **An eighth of the shipped window, on purpose.** The meter
#: counts characters rather than seconds, so the growth it reads does not depend on the size, and the
#: quadratic control is still run for real: about 0.1 s here, over a second at the shipped window.
_WALK_WINDOW = 8_192

#: The one line both walk arms are read against, in the shape ``_SCAN_BUDGET_SECONDS`` argues for: a
#: shared line, so the control proves this exact number discriminates. A linear walk doubles when the
#: window doubles and a quadratic one quadruples, so the line sits halfway. **No margin is spent on
#: noise, because there is none:** the count is the same on every run and every machine.
_WALK_GROWTH_LINE = 3.0


def _name_token_wall(window: int, tail: int | None = None) -> str:
    """The most steps a ``window`` can buy the name walk: the shortest legal ALLCAPS token plus one
    space, 21,820 of them at the shipped window, with a non-whitespace run behind so the cut lands at
    the end of the run and the walk has to travel the whole way back.

    **The run behind grows with the window by default.** It is the part of the text the PEER sizes,
    so a step that searched it would cost more as it grew, and a tail of one fixed length would hide
    that from a growth reading. Behind this one, one unbounded ``rfind`` per step reads a growth of
    4.00. **That catches a search per STEP, not one per clamp:** a single scan of the whole text
    still doubles with the window. ``tail`` sets the run behind on its own, for
    ``test_the_walk_charges_nothing_for_the_text_behind_the_window``, which reads that case."""
    return _tile("AA ", window) + "Q" * (3 * window if tail is None else tail)


def _walk_cost(window: int, tail: int | None = None) -> int:
    """Characters the name walk touches inside ``redaction._clamp``, on a ``_name_token_wall``.

    **The walk's own share, not the clamp's total.** ``_clamp`` opens with one ``_last_cut`` over the
    window, and on this wall that single call is two thirds of everything charged. Left in, it hides
    a walk the meter cannot see: such a walk reads as free, and the total still doubles with the
    window. So the opening call is read on its own and taken off.

    **The subtraction is checked, not assumed (BACKLOG #2952 limit 4).** The clamp is run once more
    with both walks patched out. What it charges then must be the opening ``_last_cut`` plus the final
    slice, or ``_clamp`` no longer opens the way this subtracts. That failure names the opening, so a
    reader does not mistake it for the blind-meter failure below it.

    Every check runs before anything is divided, because a ratio hides a broken reading: two walks
    that each stopped early, or two counts that each missed the walk, divide to a clean 2."""
    wall = _name_token_wall(window, tail)
    text = _MeteredText(wall)
    head, _ = redaction._clamp(text, window)
    assert not head, (
        f"the walk stopped {len(head)} characters short of the start of a {window}-character run, "
        f"so this reading is not of a full-window walk"
    )
    opening = _MeteredText(wall)
    cut = redaction._last_cut(opening, window)
    bare = _MeteredText(wall)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(redaction, "_drop_trailing_name_tokens", lambda _text, at: at)
        patch.setattr(redaction, "_drop_truncated_userinfo", lambda _text, at: at)
        redaction._clamp(bare, window)
    assert bare.touched == opening.touched + cut, (
        f"with both walks patched out, _clamp charged {bare.touched} characters, not the "
        f"{opening.touched} of one opening _last_cut plus the {cut} of the final slice. _clamp no "
        f"longer opens the way _walk_cost subtracts, so re-derive the opening read before trusting "
        f"the walk's share"
    )
    walked = text.touched - opening.touched
    assert walked >= cut, (
        f"the meter charged the walk {walked} characters for dropping {cut}. A walk has to read "
        f"every character it drops to judge its token, so this one reads the text through something "
        f"_MeteredText cannot see and the growth would measure nothing"
    )
    return walked


def _walk_growth() -> float:
    """``_walk_cost`` at 2N over ``_walk_cost`` at N. Near 2 is a walk linear in the window; near 4 is
    a quadratic one."""
    return _walk_cost(2 * _WALK_WINDOW) / _walk_cost(_WALK_WINDOW)


def test_the_token_walk_is_bounded_by_the_window_not_by_the_peer() -> None:
    """THE OTHER HALF OF THE LEAK FIX, and the one an absence arm cannot see.

    The walk drops name-shaped tokens until it meets one that is not, rather than a fixed three, so
    the PEER chooses how many steps it takes. That is only safe while each step's work stays inside
    the region being dropped. Spelled the obvious way -- ``text[:cut].rstrip(...)`` paired with
    ``_last_cut`` -- each step copies from index 0 and rescans from index 0, and the walk is quadratic
    in the window: the exact cost class BACKLOG #1576 exists to bound, rebuilt inside the fix for it.

    **This asserts LINEARITY, and it replaced a wall-clock budget that measured the runner (BACKLOG
    #2896).** The arm used to time one clamp of the shipped window against ``_SCAN_BUDGET_SECONDS``:
    6.2 ms on the author's box, against 630 ms for the ``_last_cut`` spelling. BACKLOG #2896 records it
    going red on loaded hosted runners with the walk unchanged. A fixed number of seconds is a claim
    about the machine as much as about the walk, and the property was never "under 50 ms". It is that
    doubling the window doubles the work, so that is what is read now: the characters the walk
    touches at 2N over the characters it touches at N (``_walk_growth``). No clock is involved, so
    load cannot move the answer.

    Measured on the shipped walk, 2026-10-13, with slices metered: 30,028 characters at 8,192 and
    60,069 at 16,384, a growth of 2.00. Before slices were metered it read 19,108 and 38,225; the
    difference is the token reads ``_ends_with_name_token`` makes on each slice. The control below
    reads 4.00 for the ``_last_cut`` spelling on the same meter and the same line.

    **What this gave up, so nobody reads it as more than it is.** The budget bounded the seconds one
    shipped-window clamp may cost, whatever the spelling. This arm bounds neither: a linear walk with
    a large constant passes, and so does a quadratic one the meter cannot see (``_MeteredText`` names
    the cases). A count was chosen over a timed ratio because a count cannot go red on a busy
    runner, and going red there is the defect being fixed.

    **No absolute bound is added here, and that is BACKLOG #2952 limit 3 answered by a reason rather
    than by code.** Any absolute bound is a number of seconds, and seconds on this walk are what
    #2896 removed. Absolute bounds on one clamp live in at least these arms instead: two of the
    CPU-time arms under ``_CPU_CEILING_SECONDS``
    (``test_the_credential_walk_is_bounded_by_the_window_not_by_the_peer`` and
    ``test_a_frame_cap_sized_prose_costs_what_a_window_of_it_costs``), the segment arm under
    ``_SEGMENT_CEILING_SECONDS``
    (``test_a_frame_cap_sized_segment_input_costs_what_a_window_of_it_costs``), and the one
    frame-cap shape still under ``_SCAN_BUDGET_SECONDS``, the solid run. None of their walls is
    name-shaped where the cut lands, so none drives the name walk past a token or two. So a name
    walk that stays linear but carries a large constant still passes everything here. That gap is
    accepted, and it is recorded rather than closed."""
    growth = _walk_growth()
    assert growth < _WALK_GROWTH_LINE, (
        f"doubling the window multiplied the characters the walk touches by {growth:.2f}, over the "
        f"{_WALK_GROWTH_LINE} line -- the walk is no longer linear in the window"
    )
    # The same walk at the SHIPPED window, through the public entry. The growth is read at an eighth
    # of it, and ``_walk_cost`` checks those two walks ran to index 0. This checks the one a peer
    # reaches does too: every token is name-shaped back to index 0, so nothing is kept but the note.
    hostile = _name_token_wall(redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET)
    assert clamp_untrusted(hostile).strip().startswith("[redaction bound:"), (
        "the walk stopped before the start of the run at the shipped window, so the growth above is "
        "of a walk the public entry does not finish"
    )


def test_the_last_cut_spelling_of_the_walk_is_quadratic_on_the_same_meter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live positive control: the SAME fixture, the SAME meter and the SAME line, with the walk swapped
    for the ``text[:cut].rstrip(...)`` plus ``_last_cut`` spelling inside the shipping ``_clamp``.

    Without it the arm above is unfalsifiable. A meter that saw none of the work, or saw the same work
    whatever the walk did, would read one growth for both spellings, and one number cannot sit on both
    sides of a line. This patches the module global ``_clamp`` reads, so the whole shipping path runs
    with the quadratic walk rather than a copy of the clamp held off to one side.

    The step cap is ``cut``, which is no cap at all: a step drops at least one character."""
    monkeypatch.setattr(
        redaction,
        "_drop_trailing_name_tokens",
        lambda text, cut: _last_cut_walk(text, cut, steps=cut),
    )
    growth = _walk_growth()
    assert growth > _WALK_GROWTH_LINE, (
        f"doubling the window multiplied the characters the ``_last_cut`` spelling touches by only "
        f"{growth:.2f}, under the {_WALK_GROWTH_LINE} line. The meter no longer separates a linear "
        f"walk from a quadratic one, so the arm above is not measuring anything"
    )


def test_a_quadratic_walk_on_one_copy_of_the_text_is_charged_to_the_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #2952 limit 1. The ``_last_cut`` spelling, run on ONE ``text[:cut]`` copy, so every
    read after the first lands on the copy.

    Measured 2026-10-13: this read a growth of 2.0005 while a slice handed back a plain ``str``, under
    the line and green. A slice now charges the parent's counter, and it reads 4.00."""
    monkeypatch.setattr(
        redaction,
        "_drop_trailing_name_tokens",
        lambda text, cut: _last_cut_walk(text[:cut], cut, steps=cut),
    )
    growth = _walk_growth()
    assert growth > _WALK_GROWTH_LINE, (
        f"a quadratic walk on a copy of the text grew only {growth:.2f}, under the "
        f"{_WALK_GROWTH_LINE} line, so a slice is no longer charged to the text it came from"
    )


def test_a_plain_copy_of_the_text_is_refused_not_read_as_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #2952 limit 2, the spelling the row measured: the shipped walk plus one
    ``str.rfind(str(text), ...)`` per clamp, a search the meter never saw.

    Measured 2026-10-13: a growth of 2.0005 before ``str()`` was refused, the same as the shipped walk,
    because the search ran on a plain copy. Now the copy is refused."""
    shipped = redaction._drop_trailing_name_tokens

    def walk_and_search_a_copy(text: str, cut: int) -> int:
        str.rfind(str(text), "ZZZ")
        return shipped(text, cut)

    monkeypatch.setattr(redaction, "_drop_trailing_name_tokens", walk_and_search_a_copy)
    with pytest.raises(AssertionError, match=r"str\(\) handed a _MeteredText"):
        _walk_growth()


#: The run behind the window, in two lengths, for the arm below. The first is what
#: ``_name_token_wall`` uses at ``_WALK_WINDOW``; the second doubles it with the window held still.
_WALK_TAILS = (3 * _WALK_WINDOW, 6 * _WALK_WINDOW)


def test_the_walk_charges_nothing_for_the_text_behind_the_window() -> None:
    """BACKLOG #2952 limit 2, the half a growth reading cannot see: ONE scan of the whole text per
    clamp, rather than one per step.

    The growth arm doubles the window and the tail together, so a single peer-sized scan doubles too
    and reads as linear. This holds the window still and doubles only the tail. Nothing the walk does
    should reach past the window, so the charge must not move at all. A count has no noise, so the
    test asks for equality. Measured 2026-10-13: 30,028 characters at both tails."""
    short, long = (_walk_cost(_WALK_WINDOW, tail) for tail in _WALK_TAILS)
    assert short == long, (
        f"doubling only the text behind the window moved the walk's charge from {short} to {long} "
        f"characters, so the walk reads text the window does not hold"
    )


def test_a_scan_of_the_whole_text_per_clamp_is_charged_to_the_tail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live positive control for the arm above: the shipped walk plus one metered ``text.rfind``
    over the whole text per clamp. The growth arm reads it at 2.0002, under its line, measured
    2026-10-13. Here the charge moves with the tail."""
    shipped = redaction._drop_trailing_name_tokens

    def walk_and_scan(text: str, cut: int) -> int:
        text.rfind("ZZZ")
        return shipped(text, cut)

    monkeypatch.setattr(redaction, "_drop_trailing_name_tokens", walk_and_scan)
    assert _walk_growth() < _WALK_GROWTH_LINE  # the case the growth arm misses
    short, long = (_walk_cost(_WALK_WINDOW, tail) for tail in _WALK_TAILS)
    assert long > short, (
        f"a scan of the whole text charged {short} and {long} characters at two tails, so the arm "
        f"above cannot see a read past the window"
    )


def test_the_meter_charges_each_read_for_the_characters_it_touches() -> None:
    """The instrument's own control. Both walk arms divide two readings of ``_MeteredText``, and a
    ratio hides a meter that charges every read the same wrong amount.

    One reading per kind of read ``_clamp`` makes, on a text small enough to count by hand: an index,
    a slice from 0, a backward search that hits, one that runs out, and a forward search. The forward
    search is the credential walk's; neither name-walk arm reaches it. Then the reads a SLICE makes,
    which charge the same counter: a slice of a slice, an ``rstrip`` and an ``endswith``."""
    text = _MeteredText("ab cd ef")
    charged = []
    for read in (
        lambda: text[4],  # one character
        lambda: text[:5],  # the five characters copied
        lambda: text.rfind(" ", 0, 8),  # hits at 5, having read 7, 6 and 5
        lambda: text.rfind("\t", 0, 8),  # no hit, so all eight
        lambda: text.find(" ", 3),  # hits at 5, having read 3, 4 and 5
        lambda: text[:5][1:3],  # five copied, then two of those
        lambda: text[:5].rstrip("d "),  # five copied, then "d" stripped and "c" read
        lambda: text.endswith("ef"),  # the two characters compared
    ):
        before = text.touched
        read()
        charged.append(text.touched - before)
    assert charged == [1, 5, 3, 8, 3, 7, 7, 2]
    with pytest.raises(AssertionError, match="rsplit"):
        text.rsplit(None, 1)
    for escape in (lambda: str(text), lambda: "a" in text, lambda: list(text), lambda: text + "a"):
        with pytest.raises(AssertionError, match="the meter does not charge"):
            escape()


@pytest.mark.parametrize("charged", [0, 1], ids=["nothing", "one character"])
def test_a_walk_the_meter_cannot_see_is_refused_not_read_as_free(
    monkeypatch: pytest.MonkeyPatch, charged: int
) -> None:
    """The floor's own control. ``_walk_cost`` refuses a walk charged under one touch per character
    it dropped, and nothing else here shows that refusal can fire.

    The walk is the QUADRATIC spelling run on a plain copy made by ``str.__str__(text)``, an unbound
    call the meter cannot see. Without the floor that reads as a walk costing nothing at both
    windows. **Twice, because a floor of "more than zero" would pass the second (BACKLOG #2952 limit
    5):** once charged nothing, and once charged one indexed character first."""

    def unseen_walk(text: str, cut: int) -> int:
        if charged:
            text[cut - 1]  # noqa: B018 -- the one metered read
        return _last_cut_walk(str.__str__(text), cut, steps=cut)

    monkeypatch.setattr(redaction, "_drop_trailing_name_tokens", unseen_walk)
    with pytest.raises(AssertionError, match=rf"charged the walk {charged} characters.*cannot see"):
        _walk_cost(_WALK_WINDOW)


def test_a_clamp_that_no_longer_opens_with_one_last_cut_is_named_as_that(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The opening check's own control (BACKLOG #2952 limit 4). ``_walk_cost`` takes one opening
    ``_last_cut`` off the clamp's charge. A clamp that opened with an extra read would make that
    subtraction wrong, and the failure has to say so, not blame the meter."""
    shipped = redaction._clamp

    def clamp_with_an_extra_read(text: str, window: int) -> tuple[str, int]:
        text[:window]  # noqa: B018 -- a read the subtraction does not know about
        return shipped(text, window)

    monkeypatch.setattr(redaction, "_clamp", clamp_with_an_extra_read)
    with pytest.raises(AssertionError, match="no longer opens the way _walk_cost subtracts"):
        _walk_cost(_WALK_WINDOW)


def test_clamp_untrusted_is_exported() -> None:
    assert "clamp_untrusted" in redaction.__all__


# --- bounding the input: a structured span the cut broke (BACKLOG #1576, #1711) ---
#
# The register on ``_CUT_CHARS`` asks each new pattern one question: if a cut at a space falls inside
# your span, does what is left still MATCH you? For the structured passes the answer is yes, because
# an unterminated region runs to the end of the text, and these arms pin it. Each fragment is
# lower-case on purpose: a name-shaped fragment is dropped by the token walk whatever the structured
# passes do, and the arm would pass for the wrong reason.

_STRUCTURED_CUTS = {
    "json-string": (' {"family": "zqxa vornb', "_redact_json_fields"),
    "json-array": (' {"given": ["qlee", "zqxa vornb', "_redact_json_fields"),
    "xml-attribute": (' <family value="zqxa vornb', "_redact_xml_elements"),
    "xml-text": (" <family>zqxa vornb", "_redact_xml_elements"),
    # Any script's letter is markup evidence, not only ASCII.
    "xml-text-non-ascii": (" <family>Øzqxa vornb", "_redact_xml_elements"),
    "dicom-tag": (" (0010,0010) PN [zqxa vornb", "_redact_dicom_tags"),
    "dicom-label": (" PatientName=zqxa vornb", "_redact_dicom_labels"),
}


@pytest.mark.parametrize(
    ("tail", "pass_name"), list(_STRUCTURED_CUTS.values()), ids=list(_STRUCTURED_CUTS)
)
def test_a_cut_inside_a_structured_span_strands_nothing(
    tail: str, pass_name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _over_window(tail)
    head = clamp_untrusted(text)
    assert "zqxa" in head and "vornb" not in head, "the cut did not land inside the span"

    for out in (redact_untrusted(text), safe_text(text, limit=100_000)):
        assert "zqxa" not in out, out[-200:]
    # The region runs to the end of the head, and the bound note after it must survive.
    assert redact_untrusted(text).endswith(head.rpartition("\n")[2])

    # The positive control: the fragment is this pass's to catch, not a neighbour's.
    monkeypatch.setattr(redaction, pass_name, lambda t, *_, **__: t)
    assert "zqxa" in redact_untrusted(text)


@pytest.mark.parametrize("tail", [" <family> zqxa vornb", " <family>(zqxa vornb"])
def test_a_cut_after_whitespace_or_punctuation_led_xml_text_is_a_stated_residual(tail: str) -> None:
    """The "no" answers in the register, stated on ``_redact_xml_elements`` as "at least these": an
    unclosed element whose text opens with whitespace or punctuation reads as a prose placeholder
    (``--username <name> --email``), so the fragment before the cut survives. Pinned so a fix is
    noticed and this arm is turned round."""
    assert "zqxa" in redact_untrusted(_over_window(tail))


# --- json_loads_or_refusal (BACKLOG #2048) ------------------------------------


def test_json_loads_or_refusal_returns_the_value_and_no_hint() -> None:
    assert "json_loads_or_refusal" in redaction.__all__
    assert redaction.json_loads_or_refusal('{"a": [1, 2]}') == ({"a": [1, 2]}, None)
    assert redaction.json_loads_or_refusal(b"[]") == ([], None)


@pytest.mark.parametrize(
    ("build", "hint"),
    [
        # A decode error: position only, never the document.
        pytest.param(lambda m: '{"k": ' + m, "JSONDecodeError at line 1, column 7", id="bad-json"),
        # Bytes that are not UTF-8: the class name only, never the bytes.
        pytest.param(lambda m: (m + "\xff").encode("latin-1"), "UnicodeDecodeError", id="bad-utf8"),
    ],
)
def test_json_loads_or_refusal_hint_is_content_free(
    build: Callable[[str], str | bytes], hint: str
) -> None:
    """The hint carries the position or the class name and nothing of the input. The marker is built
    at run time so the check cannot pass on a literal that sits in this file's source."""
    marker = "SYNTH" + str(random.getrandbits(64))
    value, refusal = redaction.json_loads_or_refusal(build(marker))
    assert value is None
    assert refusal == hint
    assert marker not in refusal


@pytest.mark.parametrize(
    ("build", "hint"),
    [
        pytest.param(lambda m: '{"k": 1, "k": "' + m + '"}', "RepeatedKeyError", id="top-level"),
        pytest.param(
            lambda m: '[{"o": {"k": 1, "k": "' + m + '"}}]', "RepeatedKeyError", id="deep"
        ),
        # Control: the same key in two different objects is not a repeat.
        pytest.param(lambda m: '[{"k": 1}, {"k": "' + m + '"}]', None, id="sibling-objects"),
    ],
)
def test_refuse_repeated_keys_hint_is_the_class_name_only(
    build: Callable[[str], str], hint: str | None
) -> None:
    """vault BACKLOG #2812: the hook refuses a repeated key at any depth, and the hint names neither
    the key nor a value."""
    assert {"RepeatedKeyError", "refuse_repeated_keys"} <= set(redaction.__all__)
    marker = "SYNTH" + str(random.getrandbits(64))
    value, refusal = redaction.json_loads_or_refusal(
        build(marker), object_pairs_hook=redaction.refuse_repeated_keys
    )
    assert refusal == hint
    if hint is None:
        assert value == [{"k": 1}, {"k": marker}]
    else:
        assert value is None and refusal == redaction.RepeatedKeyError.__name__


# --- a labelled MRN in prose (BACKLOG #2079) ----------------------------------
#
# A bare ``MRN 12345678`` carried no delimiter, no date and no second capitalized token, so every
# pass walked it through. BACKLOG #1711 measured the leak and left it outside its closing criteria.

#: ``(text, value)``: the value must be gone, and every one of them leaks with the pass disabled.
_LABELLED_MRNS = (
    ("patient with MRN 12345678 not found", "12345678"),
    ("mrn: A1234 rejected", "A1234"),
    ("MRN#000-123 on file", "000-123"),
    ("Mrn = 4455667 twice", "4455667"),
    ("lookup MRN\t7654321 failed", "7654321"),
    ('{"mrn": "12345", "status": "active"}', "12345"),
    ("query {'mrn': 7654321}", "7654321"),
    # A letter prefix joined by a separator, snake_case keys, an array value, a dotted value and a
    # doubled separator: all measured leaking on the first revision.
    ("mrn MR-00123 on file", "00123"),
    ("MRN: E_12345 rejected", "12345"),
    ('{"patient_mrn": "12345"}', "12345"),
    ('{"mrn": ["12345"]}', "12345"),
    ("MRN 123.456 on file", "456"),
    ("MRN: #12345 rejected", "12345"),
)

#: A pattern that never matches, standing in for the pass when a control switches it off.
_NEVER = re.compile(r"(?!)()")


@pytest.mark.parametrize(("text", "value"), _LABELLED_MRNS)
def test_a_labelled_mrn_in_prose_is_scrubbed(text: str, value: str) -> None:
    out = redact(text)
    assert value not in out, out
    assert redact(out) == out
    assert value not in safe_text(text)


@pytest.mark.parametrize(("text", "value"), _LABELLED_MRNS)
def test_a_labelled_mrn_leaks_with_its_pass_disabled(
    text: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROL: the green above is this pass's work, not a neighbour's."""
    monkeypatch.setattr(redaction, "_MRN_LABELLED", _NEVER)
    assert value in redact(text)


def test_the_mrn_label_is_kept_so_a_reader_sees_what_was_withheld() -> None:
    assert redact("patient with MRN 12345678 not found") == "patient with MRN [redacted] not found"
    assert redact('{"mrn": "12345"}') == '{"mrn": "[redacted]"}'


@pytest.mark.parametrize(
    "line",
    [
        # Ordinary numbers carry no label.
        "retry 3/5 scheduled at 04:12:37 (backoff 2.5s)",
        "connect 192.0.2.10:2575 failed: WinError 10061",
        "delivered 12345 rows in 41ms",
        # The label with no number after it is prose.
        "MRN field missing in 12345 rows",
        "the MRN was not found after 3 attempts",
        "set mrn_field = PID-3 in config",
    ],
)
def test_ordinary_numbers_and_a_bare_mrn_label_survive(line: str) -> None:
    assert redact(line) == line


def test_a_fused_mrn_token_is_a_stated_residual() -> None:
    """``MRN4455667`` is ONE token, the single-token residual the module docstring names. Pinned so a
    change to it is deliberate: widening the label to swallow it would also scrub every structured
    fixture's MRN in ``tests/test_redaction_structured_shapes.py`` and blind their positive controls."""
    assert redact("rejected MRN4455667 today") == "rejected MRN4455667 today"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Partner negative-acknowledgment text: the name run takes the word before the label and keeps
        # the label, so the second stage still reads the number after it.
        ("INVALID MRN 12345678 rejected", "[redacted] MRN [redacted] rejected"),
        ("PATIENT MRN 12345 not found", "[redacted] MRN [redacted] not found"),
        ("DUPLICATE MRN: 12345678", "[redacted] MRN: [redacted]"),
        ("Unknown Mrn 4455667 here", "[redacted] Mrn [redacted] here"),
    ],
)
def test_an_mrn_label_ending_a_name_run_is_kept_and_its_number_scrubbed(
    text: str, expected: str
) -> None:
    assert redact(text) == expected
    assert redact(redact(text)) == expected


def test_an_all_caps_word_after_the_label_is_a_stated_residual() -> None:
    """``MRN AB`` is a name run that ENDS in ``AB``, so the label goes with it and the number stands
    alone, exactly as it did before BACKLOG #2079. Pinned so a change is deliberate."""
    assert redact("MRN AB-12345 not found") == "[redacted]-12345 not found"


def test_the_label_is_the_only_name_run_token_kept() -> None:
    """A name BESIDE the label still goes: only the trailing ``MRN`` survives a run."""
    assert redact("ZQXDOE JANEX MRN 12345") == "[redacted] MRN [redacted]"
    assert redact("MRN ZQXDOE JANEX 12345") == "[redacted] 12345"


@pytest.mark.parametrize(
    ("tail", "head_holds_value"),
    [
        # The cut falls between the label and the value: the value goes with the dropped tail.
        (" mrn 12345678", False),
        # The cut falls after the value: the whole span stays in the head and is scrubbed there.
        (" mrn 12345678 ", True),
    ],
)
def test_a_cut_cannot_split_a_labelled_mrn(tail: str, head_holds_value: bool) -> None:
    """The register on ``_CUT_CHARS`` asks each pattern whether a cut at a space can leave a fragment
    it no longer matches. The value holds no whitespace, so the only cut inside the span falls between
    label and value, and that drops the value whole. The label is lower case so the name walk leaves
    it alone and this arm measures the MRN pass, not the walk."""
    text = _over_window(tail)
    assert ("12345678" in clamp_untrusted(text)) is head_holds_value, (
        "the cut did not land as named"
    )
    for out in (redact_untrusted(text), safe_text(text, limit=100_000)):
        assert "12345678" not in out, out[-200:]


#: Inputs shaped to make the MRN pass work hardest: a match every few characters, one very long
#: value, and a label repeated with no value after it.
_MRN_HOSTILE = {
    "many-matches": "MRN 1 ",
    "long-value": "MRN " + "1" * 200 + " ",
    "labels-without-values": "MRN MRN mrn: ",
    # Labels joined by a character the value lookahead also reads, with no digit anywhere: unbounded,
    # the lookahead from each start ran to the end of the run, 620 ms a window.
    "labels-joined-by-hyphens": "MRN-",
    "labels-joined-by-dots": "mrn.",
}


@pytest.mark.parametrize("unit", list(_MRN_HOSTILE.values()), ids=list(_MRN_HOSTILE))
def test_the_mrn_pass_stays_linear_and_affordable(unit: str) -> None:
    """8x the input must cost well under 64x the time, and a whole window stays well under a second
    on the event loop. The ratio ceiling is the one the structured passes use."""

    small, large = _tile(unit, 8 * 1024), _tile(unit, 64 * 1024)
    t_small = max(_best_of(lambda: redact(small)), 1e-4)
    t_large = _best_of(lambda: redact(large))
    assert t_large / t_small < 24, f"{t_large / t_small:.1f}x for 8x the input on {unit!r}"
    window = _tile(unit, redaction._REDACT_WINDOW)
    assert _best_of(lambda: redact(window)) < 0.5


# --- BACKLOG #2171: a percent-encoded separator counts like the literal one -------------------------

#: The FHIR search shape the row names: one literal separator and two encoded ones. Synthetic values.
_FHIR_SEARCH = "GET /fhir/Patient?identifier=MRN%7C4455667&name=ZQXDOE%5EVANJA"
#: What must not survive it, through any entry point.
_FHIR_PLANTED = ("4455667", "ZQXDOE", "VANJA")


def _every_entry_point(text: str) -> dict[str, str]:
    """``text`` through each way the engine reaches the redactor, named for the failure message."""
    once = redact(text)
    return {
        "redact": once,
        "redact twice": redact(once),
        "safe_text(safe_exc())": safe_text(safe_exc(ValueError(text))),
        "redact_untrusted": redact_untrusted(text),
    }


@pytest.mark.parametrize("encoded", ["%7C", "%7c", "%5E", "%5e", "%7E", "%7e", "%26"])
def test_an_encoded_separator_counts_like_the_literal_one(encoded: str) -> None:
    """Each of the four default separators, in either case, makes a field run on its own."""
    for name, out in _every_entry_point(f"id MRN{encoded}4455667{encoded}H here").items():
        assert "4455667" not in out, f"{name}: {out!r}"
        assert out.endswith("here"), f"{name} took the text after the run: {out!r}"


def test_literal_and_encoded_separators_count_together() -> None:
    """One of each is two, which is the threshold the literal pattern uses. The literal pattern alone
    sees one separator here and passes it."""
    assert redaction._HL7_FIELD_RUN.search("x ZQXDOE|VANJA%5E4455667 y") is None
    for name, out in _every_entry_point("x ZQXDOE|VANJA%5E4455667 y").items():
        for planted in ("ZQXDOE", "VANJA", "4455667"):
            assert planted not in out, f"{name}: {out!r}"


def test_the_fhir_search_shape_is_scrubbed_through_every_entry_point() -> None:
    """The shape the row names. Before this, the literal pattern counted only the ``&`` and the whole
    query walked through."""
    assert redaction._HL7_FIELD_RUN.search(_FHIR_SEARCH) is None, "the control no longer holds"
    for name, out in _every_entry_point(_FHIR_SEARCH).items():
        for planted in _FHIR_PLANTED:
            assert planted not in out, f"{name}: {out!r}"
        assert "GET" in out, f"{name} took the verb with the query: {out!r}"


@pytest.mark.parametrize(
    "text",
    [
        # A search URL glued to the XML element after it: whole-token, the run took `<name><family`.
        '<Patient><meta><source value="Patient?identifier=urn%7C1%5EMR"/></meta>'
        '<name><family value="ZQXDOE"/></name></Patient>',
        # The same in compact JSON: whole-token, the run took the `"name":` key.
        '{"id":"a%7Cb%7Cc","name": "Zqxdoe"}',
        # Before the name run, the encoded run took JANE and left ZQXDOE under the two-token threshold.
        "patient ZQXDOE JANE%7Cx%7Cy",
        # A DICOM keyword glued to the run by punctuation, with its value in the next token.
        "lookup failed: url=/q?a=x%7Cy%7Cz;PatientID= ZQXDOE",
        # The same for a labelled MRN, which only the widened stage reads.
        "lookup failed: x%7Cy%7Cz;mrn: 4455667",
    ],
    ids=["xml-label", "json-key", "name-run", "dicom-keyword", "mrn-label"],
)
def test_the_encoded_run_takes_no_label_or_name_another_pass_needed(text: str) -> None:
    """THE NO-REGRESSION ARM. Each value here was scrubbed before this pattern existed, by a pass that
    needed a label or a second token the encoded run could swallow. It must still go, which is why
    the run comes after both stages of ``redact``."""
    for name, out in _every_entry_point(text).items():
        for planted in ("ZQXDOE", "Zqxdoe", "4455667"):
            assert planted not in out, f"{name}: {out!r}"


def test_a_fhir_or_list_is_one_run() -> None:
    """FHIR joins alternatives with a comma, which must not split the run into one-separator parts."""
    text = "GET /fhir/Patient?identifier=urn%7C4455667,urn%7C7788990"
    for name, out in _every_entry_point(text).items():
        assert "4455667" not in out and "7788990" not in out, f"{name}: {out!r}"


def test_the_screen_spells_the_separators_the_pattern_counts() -> None:
    """THE DRIFT GATE for the screen. ``redact`` skips the encoded run when ``_ENCODED_SEPARATOR``
    finds nothing, so a separator the pattern counts and the screen does not would pass unscrubbed.
    Every ``%`` in the pattern must be inside a copy of the screen's own spelling."""
    pattern = redaction._HL7_ENCODED_FIELD_RUN.pattern
    screen = redaction._ENCODED_SEPARATOR.pattern
    assert screen in pattern
    assert "%" not in pattern.replace(screen, "")


@pytest.mark.parametrize(
    "text",
    [
        "GET /files/a%20b%20c%20d.txt",  # a run of %20 is ordinary text, however long
        # One encoded separator is under the threshold, as one literal one is. A stated residual on
        # the pattern, not an endorsement: FHIR's `identifier=system%7Cvalue` keeps its value.
        "path a%7Cb kept",
        "rate 50%25 of %7 cap",  # an escape that is not a separator, and a truncated one
        "id x%2Fy%2Fz",  # an encoded slash is not an HL7 separator
    ],
)
def test_an_ordinary_escape_is_not_a_field_run(text: str) -> None:
    """THE CONTROL. Every arm above asserts an absence, and scrubbing every ``%`` would satisfy them
    all."""
    assert redact(text) == text


def test_the_placeholder_never_matches_the_encoded_run() -> None:
    """The fixed point ``safe_text`` relies on. ``[redacted]`` holds no separator of either kind."""
    assert redaction._HL7_ENCODED_FIELD_RUN.search(redaction._REDACTED) is None
    once = redact(_FHIR_SEARCH)
    assert redact(once) == once


@pytest.mark.parametrize(
    ("tail", "head_holds_run"),
    [
        # The cut falls before the run: the run goes with the dropped tail.
        (" id=mrn%7c4455667%5e9", False),
        # The cut falls after the run: the whole run stays in the head and is scrubbed there.
        (" id=mrn%7c4455667%5e9 ", True),
    ],
)
def test_a_cut_cannot_split_an_encoded_run(tail: str, head_holds_run: bool) -> None:
    """The register on ``_CUT_CHARS`` asks each pattern whether a cut at a space can leave a fragment
    it no longer matches. The encoded run holds no whitespace, so a cut never falls inside it, and the
    run is kept or dropped whole. Both placements are checked. The run is lower case and ends on a
    digit so the name walk leaves it alone and this arm measures the encoded pass, not the walk."""
    text = _over_window(tail)
    assert ("4455667" in clamp_untrusted(text)) is head_holds_run, "the cut did not land as named"
    for out in (redact_untrusted(text), safe_text(text, limit=100_000)):
        assert "4455667" not in out, out[-200:]


# --- PR 2011 review finding 1: a credential filter runs after this module -----------------------------
#
# The log handler chain runs ``RedactionFilter`` first and the credential filters after it. A run that
# takes a whole token, or the second run of the stages after it, can take a mark those filters read.
# So ``redact`` leaves the encoded run off a text that holds any credential shape. Every arm here goes
# through the real chain in its installed order, ONCE and TWICE: the engine's usual error log calls
# ``safe_exc`` or ``safe_text`` first, and the handler's filter redacts the result again.

#: A synthetic credential: lowercase-led with digits, so no name or date pass is what removes it.
_CREDENTIAL_VALUE = "zq9hunter2z"
#: A token the encoded run takes: two encoded separators and no literal one.
_ENCODED_TOKEN = "x%7Cy%7Cz"
#: Characters that glue a credential label to the run with no whitespace between. At least these;
#: each one kept the value at 6563110bab, which is the reading the fix was measured against.
_LABEL_GLUE = "\"',})(;{[]/.-_|:?#>!*=@+$\\"
#: A pattern that matches nothing. With it in place of the encoded run, ``redact`` is the two stages
#: alone, which is what it was before BACKLOG #2171.
_NO_ENCODED_RUN = re.compile(r"(?!)")


def _through_the_log_filter_chain(text: str) -> str:
    """``text`` as a log message through the filters ``_install_phi_filters`` puts on every handler,
    in their installed order."""
    handler = logging.Handler()
    logging_setup._install_phi_filters(handler)
    record = logging.LogRecord("test", logging.ERROR, __file__, 1, "%s", (text,), None)
    assert handler.filter(record)
    return record.getMessage()


def _every_log_path(text: str) -> dict[str, str]:
    """``text`` by routes the engine uses, at least these: straight to the handler, redacted
    first by ``safe_text`` or ``safe_exc`` as an error log call does, the store's two calls, and
    two handlers on one record."""
    return {
        "once": _through_the_log_filter_chain(text),
        "safe_text": _through_the_log_filter_chain(safe_text(text, limit=100_000)),
        "safe_exc": _through_the_log_filter_chain(safe_exc(ValueError(text), limit=100_000)),
        # The store's own two calls, with no handler after them.
        "store": safe_text(safe_exc(ValueError(text), limit=100_000), limit=100_000),
        # One record through two handlers. Each runs the whole chain, control-character
        # filter included, so the second sees what the first wrote.
        "two handlers": _through_the_log_filter_chain(_through_the_log_filter_chain(text)),
    }


def _kept_that_the_stages_alone_scrub(
    monkeypatch: pytest.MonkeyPatch, text: str, values: tuple[str, ...]
) -> list[str]:
    """Each ``path: value`` this head keeps and the redactor without the encoded run scrubs.

    The baseline is this module with the run switched off, on the same three log paths. It stands in
    for the redactor before BACKLOG #2171 inside the suite. It is not that redactor exactly: the
    BACKLOG #2312 change to the backstop is in both arms. The differential against the earlier
    file itself is on the pull request."""
    head = _every_log_path(text)
    with monkeypatch.context() as patched:
        patched.setattr(redaction, "_HL7_ENCODED_FIELD_RUN", _NO_ENCODED_RUN)
        base = _every_log_path(text)
    return [
        f"{path}: {value}"
        for path in head
        for value in values
        if value in text and value in head[path] and value not in base[path]
    ]


def _assert_the_chain_drops_the_credential(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    """The value is gone from the chain's output, and no log path keeps it where the stages alone
    would scrub it. THE CONTROL comes first: the credential stage alone must scrub this shape, or the
    arm would pass on a shape nothing reads."""
    assert _CREDENTIAL_VALUE in text
    assert _CREDENTIAL_VALUE not in secretscrub.scrub_credentials(text), "the control does not hold"
    out = _through_the_log_filter_chain(text)
    assert _CREDENTIAL_VALUE not in out, out
    assert not _kept_that_the_stages_alone_scrub(monkeypatch, text, (_CREDENTIAL_VALUE,))


@pytest.mark.parametrize("glue", list(_LABEL_GLUE))
def test_a_credential_label_glued_to_an_encoded_run_still_loses_its_value(
    glue: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The label sits in the run's token and its value in the next one."""
    _assert_the_chain_drops_the_credential(
        monkeypatch, f"{_ENCODED_TOKEN}{glue}password: {_CREDENTIAL_VALUE}"
    )


@pytest.mark.parametrize(
    "label",
    [
        *secretscrub._CREDENTIAL_WORDS,
        *secretscrub._TOKEN_WORDS,
        *secretscrub._KEY_MATERIAL_WORDS,
        f"{secretscrub._ENV_PREFIX}VALUE_PW",
        "db_password",
        "a_b_c_d_e_f_password",
        "PWD",
    ],
)
def test_every_credential_label_word_is_still_read_after_an_encoded_run(
    label: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read from ``secretscrub``'s own tuples, so a word added there and not to
    ``redaction._CREDENTIAL_AHEAD`` goes red here by behaviour as well as in the gate below. The
    six-segment label holds the prefix bound to the credential stage's."""
    _assert_the_chain_drops_the_credential(
        monkeypatch, f"{_ENCODED_TOKEN},{label}: {_CREDENTIAL_VALUE}"
    )


@pytest.mark.parametrize(
    "text",
    [
        '{"q":"' + _ENCODED_TOKEN + '","password": "' + _CREDENTIAL_VALUE + '"}',
        f"({_ENCODED_TOKEN})secret: {_CREDENTIAL_VALUE}",
        f"{_ENCODED_TOKEN},password = {_CREDENTIAL_VALUE}",
        f'{_ENCODED_TOKEN},"password" : "{_CREDENTIAL_VALUE}"',
        f"{_ENCODED_TOKEN},Authorization: Basic {_CREDENTIAL_VALUE}",
        f"{_ENCODED_TOKEN},Authorization:Digest {_CREDENTIAL_VALUE}",
        f"{_ENCODED_TOKEN},Bearer {_CREDENTIAL_VALUE}",
        f"{_ENCODED_TOKEN},password:\n  {_CREDENTIAL_VALUE}",
        f"{_ENCODED_TOKEN}%7Cdb_password: {_CREDENTIAL_VALUE}",
        # The label is outside the run's token, and the run takes one end of a quoted value.
        f'password: "{_ENCODED_TOKEN} {_CREDENTIAL_VALUE} tail"',
        f'password: "aa {_CREDENTIAL_VALUE} {_ENCODED_TOKEN}"',
        f'password: "aa {_CREDENTIAL_VALUE} {_ENCODED_TOKEN}"tail',
        f'password :"{_ENCODED_TOKEN} {_CREDENTIAL_VALUE} tail"',
        f'password:\n "aa {_CREDENTIAL_VALUE} {_ENCODED_TOKEN}"',
        # The value opens inside the run's token and closes outside it.
        f'{_ENCODED_TOKEN},password="aa {_CREDENTIAL_VALUE} tail"',
        f"{_ENCODED_TOKEN};PWD={{aa {_CREDENTIAL_VALUE}}}",
        f"PWD={{{_ENCODED_TOKEN} {_CREDENTIAL_VALUE}}}",
        f"PWD={{aa\n{_CREDENTIAL_VALUE} {_ENCODED_TOKEN}}}",
        f"PWD={{aa\nsecret: b\n{_CREDENTIAL_VALUE} {_ENCODED_TOKEN}}}",
        f"PWD={{aa token: q}} bb\n{_CREDENTIAL_VALUE} {_ENCODED_TOKEN}}}",
    ],
    ids=[
        "compact-json",
        "parenthesis",
        "spaced-equals",
        "quoted-key-spaced-colon",
        "basic-scheme",
        "glued-digest-scheme",
        "bare-bearer",
        "value-on-next-line",
        "prefixed-label-after-separator",
        "quoted-value-run-first",
        "quoted-value-run-last",
        "quoted-value-closed-inside-token",
        "separator-leads-the-token",
        "quoted-value-on-next-line",
        "quoted-value-opens-in-token",
        "braced-value-opens-in-token",
        "braced-value-run-first",
        "brace-closes-in-the-run-token",
        "brace-with-a-label-inside",
        "brace-with-an-early-closer-inside",
    ],
)
def test_a_credential_span_that_crosses_an_encoded_run_is_still_scrubbed(
    text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ways a credential match can reach across the run's token, at least these: the label, the
    separator, an auth scheme, or one end of a quoted or braced value inside it, and the rest
    outside."""
    _assert_the_chain_drops_the_credential(monkeypatch, text)


@pytest.mark.parametrize(
    "text",
    [
        # Found against the cuts of this fix that kept a label inside the replaced token.
        f"secret: abc;x%7Cy%7C_password: {_CREDENTIAL_VALUE}",
        f"db_password: &url%26x%7Cy%7Cdb_password: {_CREDENTIAL_VALUE}",
        f"x%7Cy|_password: secret: {_CREDENTIAL_VALUE}",
        f"mode=a%7Cb%7Coauth_bearer password: {_CREDENTIAL_VALUE}",
        f"lookup x%7Cy%7Cz;vault_token=Basic {_CREDENTIAL_VALUE}",
        f"x%7Cy%7Cuser_Session Token: {_CREDENTIAL_VALUE}",
        f"x%7Cy%7CDB_PWD SECRET={_CREDENTIAL_VALUE}",
        f"x%7Cy%7CDB_PWD| password:\n {_CREDENTIAL_VALUE}",
        '{"name": "x%7Cy%7C.password": "' + _CREDENTIAL_VALUE + '"}',
        f"nonnumeric port: 'x a%7Cb%7C{'c' * 300} secret: abc@{_CREDENTIAL_VALUE}",
        # Found against the cut that skipped only the tokens a credential match could reach: the
        # run's token ended a label-anchored PHI value, and the stages, run again, read on past the
        # placeholder and took the credential label.
        "PatientID=123 url=http://h/fhir?identifier=a%7Cb%7Cc "
        f"Authorization: Basic {_CREDENTIAL_VALUE}==",
        f"PatientName=x key=a%7Cb%7Cc password:\n{_CREDENTIAL_VALUE}",
        f"(0010,0010) PN Doe (0008,0018)x%7Cy%7Cz secret:\n{_CREDENTIAL_VALUE}",
        f"a&Doe Jane&password: {_CREDENTIAL_VALUE}\nGET /q?id=x%7Cy%7Cz",
        f'password: "aa {_CREDENTIAL_VALUE} token: Basic\nabc x%7Cy%7Cz"',
        f'password: "aa {_CREDENTIAL_VALUE} Authorization: Digest\nabc x%7Cy%7Cz"',
        # A credential with no label: the stages, run again, cut it at the `;`.
        f"PatientID=123 q=a%7Cb%7Cc connect postgres://admin:zq9;{_CREDENTIAL_VALUE}@db/x",
        f"PatientID=123 q=a%7Cb%7Cc GET /cb?code=zq9;{_CREDENTIAL_VALUE}",
        f"connect failed postgres://admin:{_CREDENTIAL_VALUE}@db.internal/x?a=1%7C2%7C3",
    ],
    ids=[
        "value-ends-at-semicolon",
        "ampersand-leads-the-token",
        "not-a-label-to-the-stage",
        "underscore-prefixed-bearer",
        "underscore-prefixed-token",
        "title-case-label-words",
        "upper-case-label-words",
        "label-word-before-a-pipe",
        "json-name-string",
        "backstop-on-a-shortened-line",
        "run-ended-a-dicom-value",
        "run-ended-a-dicom-value-next-line",
        "run-ended-a-dicom-tag-value",
        "second-run-finishes-a-literal-run",
        "basic-scheme-then-line-break",
        "digest-scheme-then-line-break",
        "url-password-cut-at-a-semicolon",
        "query-code-cut-at-a-semicolon",
        "url-password-in-the-run-token",
    ],
)
def test_the_shapes_three_code_reviews_found_keep_no_credential(
    text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each kept its value at some head of this pull request, on one call or on the second:
    e68fbc2896, 6c018c5e16, 229e63cf82 or a7cbd25488."""
    assert _CREDENTIAL_VALUE in text
    assert not _kept_that_the_stages_alone_scrub(monkeypatch, text, (_CREDENTIAL_VALUE,))
    assert _CREDENTIAL_VALUE not in _through_the_log_filter_chain(text)


@pytest.mark.parametrize(
    ("password", "word"),
    [
        ("password", "password"),
        ("secret", "secret"),
        ("Token", "Token"),
        ("my.secret", "secret"),
        ("prod-pass", "pass"),
        ("db.basic-9", "basic"),
        ("MEFOR_PROD_2024", "MEFOR_PROD_2024"),
    ],
)
def test_a_url_password_spelled_like_a_label_word_is_scrubbed(
    password: str, word: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A password with NO label, in a URL's userinfo, beside an encoded run in the query (PR 2011
    review finding N1). At 6c018c5e16 the run kept bare label words, so the word came out between
    two placeholders, whole or as the dot- or dash-bounded part of a longer password. THE CONTROL:
    the credential stage alone scrubs it."""
    text = f"GET https://svc:{password}@db.internal/fhir/Patient?identifier=x%7Cy%7Cz failed"
    assert f":{password}@" not in secretscrub.scrub_credentials(text), "the control does not hold"
    for path, out in _every_log_path(text).items():
        if path != "store":  # no credential filter runs on the store's own path, then or now
            assert word not in out, f"{path}: {out!r}"
    # The URL password is what switches the run off here. Without that, the run takes the
    # token whole and the arm above still passes, so it would not hold the rule.
    assert redact(text) == redaction._redact_stages(text)


#: The grammar the second reviewer named as the instrument for this change: a label-anchored PHI
#: value, then an encoded run, then a credential form or none. Synthetic values throughout.
_GRAMMAR_PHI = ("Zqxdoe", "ZQXDOE", "VANJA", "12345", "4455667", "1980-05-05")
_GRAMMAR_HEADS = (
    "PatientID=12345",
    "PatientName=Zqxdoe",
    "(0010,0010) PN Zqxdoe",
    "(0010,0020) LO 4455667",
    "PatientBirthDate=1980-05-05",
    "OtherPatientIDs=4455667",
    '"family": "Zqxdoe",',
    "mrn: 4455667",
    '<family value="Zqxdoe"/>',
    "patient ZQXDOE VANJA",
    "MRN 4455667",
    "dob 1980-05-05",
)
_GRAMMAR_RUNS = (
    "url=https://h/fhir?identifier=a%7Cb%7Cc",
    "key=a%7Cb%7Cc",
    "(0008,0018)x%7Cy%7Cz",
    "q=a%7Cb&c",
    "'x%5Ey%5Ez'",
    "id=u%7Cv%7Cw,",
)
_GRAMMAR_CREDENTIALS = (
    f"Authorization: Basic {_CREDENTIAL_VALUE}==",
    f"Authorization: Bearer {_CREDENTIAL_VALUE}",
    f"password: {_CREDENTIAL_VALUE}",
    f"password:\n{_CREDENTIAL_VALUE}",
    f"password={_CREDENTIAL_VALUE}",
    f'secret: "aa {_CREDENTIAL_VALUE} bb"',
    f"PWD={{aa {_CREDENTIAL_VALUE}}}",
    f"Bearer {_CREDENTIAL_VALUE}",
    f"token={_CREDENTIAL_VALUE}",
    f"api_key: {_CREDENTIAL_VALUE}=",
    f"MEFOR_X={_CREDENTIAL_VALUE}",
    f"private_key={_CREDENTIAL_VALUE}=",
    f'password = "{_CREDENTIAL_VALUE}"',
    f"postgres://admin:{_CREDENTIAL_VALUE}@db/x",
    f"postgres://admin:zq9;{_CREDENTIAL_VALUE}@db/x",
    f"GET /cb?code={_CREDENTIAL_VALUE}",
    f"GET /cb?code=zq9;{_CREDENTIAL_VALUE}",
    f"session: {_CREDENTIAL_VALUE}",
    f"db_password:\n {_CREDENTIAL_VALUE}",
    f"Authorization: Digest\n{_CREDENTIAL_VALUE}",
    f"secret:\t{_CREDENTIAL_VALUE}==",
    # No credential: the texts the encoded run applies to.
    "",
    "status 404 not found",
)


def _grammar_texts() -> list[str]:
    return [
        f"{head} {run}{glue}{credential}"
        for head in _GRAMMAR_HEADS
        for run in _GRAMMAR_RUNS
        for glue in (" ", "\n", ",")
        for credential in _GRAMMAR_CREDENTIALS
    ]


def test_no_log_path_keeps_what_the_stages_alone_scrub_over_the_grammar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NEVER WORSE THAN BEFORE THE ENCODED RUN, once through and twice through. Every text of the
    grammar goes to the log three ways, and nothing planted may survive where the redactor without
    the run scrubs it: not the credential, not a PHI value.

    Measured with this test at earlier heads of the pull request, texts of 4,968 with at least one
    such value on some path: 6563110bab 744, 229e63cf82 186, a7cbd25488 186. THE CONTROLS: the baseline does scrub the credential on most texts, and the run does
    apply on the texts that hold none."""
    values = (_CREDENTIAL_VALUE, *_GRAMMAR_PHI)
    worse = 0
    first = ""
    scrubbed_by_the_chain = 0
    for text in _grammar_texts():
        kept = _kept_that_the_stages_alone_scrub(monkeypatch, text, values)
        if kept:
            worse += 1
            first = first or f"{text!r}: {kept}"
        if _CREDENTIAL_VALUE in text:
            scrubbed_by_the_chain += _CREDENTIAL_VALUE not in _through_the_log_filter_chain(text)
    assert not worse, f"{worse} texts keep a value the stages alone scrub, first {first}"
    assert scrubbed_by_the_chain > 3_500, "the grammar no longer holds credentials the chain reads"
    plain = [text for text in _grammar_texts() if text.endswith("status 404 not found")]
    assert sum("%" not in redact(text) for text in plain) > len(plain) // 2, (
        "the encoded run no longer applies to the texts that hold no credential"
    )


def test_redact_is_a_fixed_point_over_the_grammar() -> None:
    """A second ``redact`` changes nothing, with a credential in the text or without one. At
    a7cbd25488 it did on 748 of the 4,968 texts of this grammar."""
    texts = _grammar_texts()
    assert len(texts) >= 4_000
    moved = [text for text in texts if redact(redact(text)) != redact(text)]
    assert not moved, f"{len(moved)} texts, first {moved[0]!r}"


def test_what_the_credential_filters_write_still_switches_the_run_off() -> None:
    """The rule must answer the same on a second call over the first call's output, when a second
    handler filters a record the first has already scrubbed. The filters keep the label, the scheme
    word, the URL user and the query key, and each of those still matches."""
    for credential in _GRAMMAR_CREDENTIALS[:-2]:
        text = f"id {_ENCODED_TOKEN} {credential}"
        once = _through_the_log_filter_chain(text)
        assert _CREDENTIAL_VALUE not in once, once
        assert "x%7Cy" in once, f"the run was not left alone on the first pass: {once!r}"
        assert redaction._CREDENTIAL_AHEAD.search(once) is not None, once
        assert _through_the_log_filter_chain(once) == once


def test_the_credential_pattern_is_held_to_its_sources() -> None:
    """THE DRIFT GATE, by spelling. ``redaction`` is stdlib-only and cannot import ``secretscrub``
    or ``logging_setup``, so each arm of ``_CREDENTIAL_AHEAD`` is a copy. The arm below it checks
    the same thing by behaviour."""
    pattern = redaction._CREDENTIAL_AHEAD.pattern
    assert secretscrub._LABEL_PREFIX in pattern
    assert secretscrub._ENV_PREFIX in pattern
    # The one stated exception (BACKLOG #2999): the label arm starts at ``\b`` alone, and does not
    # take the escape start ``secretscrub`` has. ``_CREDENTIAL_AHEAD``'s comment says why.
    assert secretscrub._LABEL_START not in pattern
    assert pattern.startswith(r"\b(?:MEFOR_") and r"(?i:\bbearer)" in pattern
    words = pattern.split(secretscrub._LABEL_PREFIX + "(?:")[1].split(")")[0].split("|")
    assert set(words) == {
        *secretscrub._CREDENTIAL_WORDS,
        *secretscrub._TOKEN_WORDS,
        *secretscrub._KEY_MATERIAL_WORDS,
    }
    assert "|".join(logging_setup._CREDENTIAL_QUERY_KEYS) in pattern
    url_arm = r"://[^\s:/@]+:[^\s/@]+@"
    assert url_arm in pattern
    assert secretscrub._DSN_PASSWORD.pattern.replace(")", "").endswith(url_arm)
    # The widened reading (BACKLOG #5386) has no arm. With a user holding no "@", and a password
    # that does not start with one, its first segment takes one character or more, each of them in
    # the arm's class, and past it the pattern adds only a run that cannot hold whitespace or "/",
    # then the "@", and after a placeholder optional tail groups that cannot hold either, each
    # ending in an "@": so every such text it rewrites, the arm reads. A user holding one "@" or
    # more, or a password starting with one (wave 3; after user@host too, batch 20010), the arm
    # read neither before the rewrite nor after it, which keeps the "@" signs; the behaviour arm
    # below each assert holds that.
    wide = secretscrub._WIDE_DSN_PASSWORD.pattern
    assert r"://[^\s:/@]*+(?:(@)[a-z0-9.\-]++(?:(?P<more_at>@)[a-z0-9.\-]++)*+)?):" in wide
    for before in (
        "x postgres://us@er:Kv9x@db",
        "x postgres://svc:@Kv9x@db",
        "x postgres://a@b@srv:Kv9x@db",
        "x postgres://ops@srv:@Kv9x@db",
    ):
        after = secretscrub.scrub_credentials(before)
        assert "Kv9x" not in after, after
        assert redaction._CREDENTIAL_AHEAD.search(before) is None, before
        assert redaction._CREDENTIAL_AHEAD.search(after) is None, after
    first = secretscrub._DSN_USER_FIRST_SEGMENT
    assert first == (
        r"(?>(?P<dsn_placeholder>\[[a-z]+\]|<[a-z]+>)|(?:"
        + secretscrub._DSN_RUN_STOP
        + r"[^\s/@<>\[\]])++)"
    )
    run_head = "(?:" + secretscrub._DSN_RUN_STOP + r"[^\s/"
    run = secretscrub._DSN_RUN
    assert run.startswith(run_head) and run.endswith("])*"), run
    group_char = secretscrub._DSN_GROUP_CHAR
    assert group_char.startswith(run_head) and group_char.endswith("])"), group_char
    tail_char = secretscrub._DSN_TAIL_CHAR
    tail_head = "(?:;|" + secretscrub._DSN_RUN_STOP + r"[^\s/"
    assert tail_char.startswith(tail_head) and tail_char.endswith("])"), tail_char
    tail = wide.split(r"|" + first + ")))", 1)[1]
    expected_tail = (
        r"(?(dsn_placeholder)(?:@" + group_char + "*+(?=@)|@" + tail_char + "++(?=@))*+)"
    )
    shipped_tail = secretscrub._DSN_TAIL
    assert shipped_tail == expected_tail, shipped_tail
    # The two readings batch 20010 added take a run whose stop also reads a qualified key; every
    # other branch takes the run above.
    qualified = secretscrub._DSN_QUALIFIED_RUN
    assert qualified.startswith("(?:" + secretscrub._DSN_QUALIFIED_RUN_STOP + r"[^\s/"), qualified
    assert qualified.endswith("])*"), qualified
    assert tail == (
        "(?(more_at)"
        + qualified
        + "|(?(host_lead)"
        + qualified
        + "|"
        + run
        + "))"
        + secretscrub._DSN_TAIL
        + "@"
    ), tail


def test_an_empty_user_dsn_does_not_switch_the_encoded_run_off() -> None:
    """The URL arm keeps a non-empty user (review of BACKLOG #5386). With an empty user allowed, a
    password-only DSN switched the encoded run off and the PID run beside it printed. Positive
    control: the same run alone is hidden, and a DSN with a user still switches it off."""
    run = "id=PID%7C1%7C%7CMRN4455667%5E%5E%5EH"
    assert "MRN4455667" not in redaction.redact(f"x {run}")
    assert "MRN4455667" not in redaction.redact(f"smtp://:pw@corp.invalid:587 {run}")
    assert "MRN4455667" not in redaction.redact(f"smtp://ops@corp.invalid:587,x {run}")
    assert redaction._CREDENTIAL_AHEAD.search("smtp://ops:pw@corp.invalid:587") is not None
    assert redaction._CREDENTIAL_AHEAD.search("smtp://:pw@corp.invalid:587") is None
    assert redaction._CREDENTIAL_AHEAD.search("smtp://ops@corp.invalid:587,admin@corp") is None


def _start_labels_at_a_word_boundary_alone(patched: pytest.MonkeyPatch) -> None:
    """Give ``secretscrub``'s label patterns back the ``\\b`` start ``_CREDENTIAL_AHEAD`` keeps.

    Three of them open with ``_LABEL_OR_CAMEL_START`` since BACKLOG #5545, which holds
    ``_LABEL_START``; the whole start is swapped there, or the camelCase half would stay. Its empty
    ``camel`` group stays, never taking part, since the narrowed value class reads it."""
    for name in PCT_STARTED:
        pattern: re.Pattern[str] = getattr(secretscrub, name)
        assert pattern.pattern.count(secretscrub._LABEL_START) == 1, name
        if secretscrub._LABEL_OR_CAMEL_START in pattern.pattern:
            start, word_start = secretscrub._LABEL_OR_CAMEL_START, r"(?:\b|(?P<camel>)(?!))"
        else:
            start, word_start = secretscrub._LABEL_START, r"\b"
        old = pattern.pattern.replace(start, word_start)
        patched.setattr(secretscrub, name, re.compile(old, pattern.flags))


def test_the_credential_pattern_matches_every_text_a_credential_filter_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE DRIFT GATE, by behaviour. If either credential filter would change a text, the pattern
    must match that text, or the encoded run could apply beside a credential. Seeded, over fragments
    that build each filter's shapes and near misses. THE CONTROL: the filters do change a large
    share of the corpus, and the pattern does not simply match everything.

    The filters are read with the ``\\b`` start this pattern keeps, which is one of its stated
    exceptions (BACKLOG #2999). The texts that exception covers are counted apart: this pattern with
    the escape start added must match each one, so the exception cannot hide any other shape, and
    there must be some, or the corpus no longer reaches it.

    The connection-string member pass (BACKLOG #5030) is a source with no arm, read without it and
    counted apart the same way: each text only it changes must hold its match, and there must be
    some. This pattern leaves it out on purpose; ``_CREDENTIAL_AHEAD``'s comment says why.

    The widened DSN reading (BACKLOG #5386), a source with no arm, is not counted apart, and this
    corpus is not known to reach it, so this test does not gate it."""
    fragments = (
        *secretscrub._CREDENTIAL_WORDS,
        *secretscrub._TOKEN_WORDS,
        *secretscrub._KEY_MATERIAL_WORDS,
        *logging_setup._CREDENTIAL_QUERY_KEYS,
        "MEFOR_X", "Basic", "Digest", "db_", "a.b-", "://", "postgres", "user", "host", "abc123",
        ":", "=", " ", " ", "\n", "\t", '"', "'", "{", "}", "@", "/", "?", "&", ";", ",", "x", "9",
        "_", ".", "-", "%7C", "%2C", ";sslpwd=",
    )  # fmt: skip
    widened = _widened_mirror()
    rand = random.Random(2011)
    texts = [
        "".join(rand.choice(fragments) for _ in range(rand.randint(2, 9))) for _ in range(20_000)
    ]
    shipped = [secretscrub.scrub_credentials(text) != text for text in texts]
    # After a ";" and optional spaces, or as a first member with no ";" (BACKLOG #5030 added item
    # 4), a key holding a word and at most one qualifier after it.
    member_shape = re.compile(
        r"(?i)(?:;[ \t]*|(?<![A-Za-z0-9_.\-;]))[A-Za-z0-9_]*"
        r"(?:password|passwd|passphrase|pass|pwd|secret|credential|token)(?:_?(?:value|primary"
        r"|secondary|old|new|next|current|previous|prev|plaintext|plain|raw|text|string|[0-9]+))?="
    )
    # Which texts the shipped filters change with the escape start kept and only the member pass
    # off, so a text the escape start alone changes cannot be counted as the member's.
    with monkeypatch.context() as patched:
        patched.setattr(secretscrub, "_CONNECTION_STRING_MEMBER", re.compile(r"(?!)"))
        patched.setattr(secretscrub, "_CONNECTION_STRING_FIRST_MEMBER", re.compile(r"(?!)"))
        patched.setattr(secretscrub, "_NARROW_MEMBER", re.compile(r"(?!)"))
        without_member = [secretscrub.scrub_credentials(text) != text for text in texts]
    changed = unmatched = escape_only = member_only = 0
    with monkeypatch.context() as patched:
        _start_labels_at_a_word_boundary_alone(patched)
        patched.setattr(secretscrub, "_CONNECTION_STRING_MEMBER", re.compile(r"(?!)"))
        patched.setattr(secretscrub, "_CONNECTION_STRING_FIRST_MEMBER", re.compile(r"(?!)"))
        patched.setattr(secretscrub, "_NARROW_MEMBER", re.compile(r"(?!)"))
        for text, shipped_changed, escape_changed in zip(
            texts, shipped, without_member, strict=True
        ):
            if (
                secretscrub.scrub_credentials(text) != text
                or logging_setup._scrub_credential_query(text) != text
            ):
                changed += 1
                assert redaction._CREDENTIAL_AHEAD.search(text) is not None, repr(text)
            elif escape_changed:
                escape_only += 1
                assert widened.search(text) is not None, repr(text)
            elif shipped_changed:
                member_only += 1
                # The exception is the member shape and nothing wider: spelled here, not read from
                # the module, so a member pattern that grew past it would go red.
                assert member_shape.search(text) is not None, repr(text)
            elif redaction._CREDENTIAL_AHEAD.search(text) is None:
                unmatched += 1
    assert changed > 500 and unmatched > 2_000 and escape_only > 5 and member_only > 5, (
        changed,
        unmatched,
        escape_only,
        member_only,
    )


#: A PHI-bearing encoded run, synthetic, with a credential label glued to it by an escape.
_PHI_RUN = "MRN4455667%7CZqxdoe%5EVanja"


def _widened_mirror() -> re.Pattern[str]:
    """``_CREDENTIAL_AHEAD`` as it would be with ``secretscrub``'s escape start: the arm left out."""
    pattern = redaction._CREDENTIAL_AHEAD.pattern
    start = secretscrub._LABEL_START
    widened = start + pattern.removeprefix(r"\b")
    widened = widened.replace(r"(?i:\bbearer)", "(?i:" + start + "bearer)")
    assert widened != pattern and widened.count(start) == 2
    return re.compile(widened)


@pytest.mark.parametrize(
    "credential",
    [f"password={_CREDENTIAL_VALUE}", f"token={_CREDENTIAL_VALUE}", f"MEFOR_X={_CREDENTIAL_VALUE}"],
)
def test_a_label_after_an_escape_does_not_switch_the_run_off(
    credential: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Why ``_CREDENTIAL_AHEAD`` keeps ``\\b`` alone (BACKLOG #2999). A label glued to a PHI run by
    an escape leaves the run on, so the run takes the token whole, credential and all. THE CONTROL:
    with the escape start in the mirror, the run is off and the PHI prints, which is what the
    before-and-after differential under #2999 measured."""
    text = f"GET /fhir/Patient?identifier={_PHI_RUN}%2C{credential} HTTP/1.1"
    assert redaction._CREDENTIAL_AHEAD.search(text) is None
    for path, out in _every_log_path(text).items():
        for value in ("Zqxdoe", "Vanja", "4455667", _CREDENTIAL_VALUE):
            assert value not in out, f"{path}: {out!r}"
    with monkeypatch.context() as patched:
        patched.setattr(redaction, "_CREDENTIAL_AHEAD", _widened_mirror())
        assert "Zqxdoe" in _through_the_log_filter_chain(text), "the control does not hold"


@pytest.mark.xfail(
    strict=True,
    reason="RESIDUAL of BACKLOG #2999: the encoded run takes the token holding an escape-glued "
    "label, so a value in the next token prints on the log chain, as it did before #2999",
)
@pytest.mark.parametrize(
    "credential", [f"password: {_CREDENTIAL_VALUE}", f"bearer {_CREDENTIAL_VALUE}"]
)
def test_a_label_after_an_escape_in_the_runs_token_loses_a_spaced_value(credential: str) -> None:
    """THE STATED PRICE of that choice, pinned so it cannot change unseen: strict, so a fix shows as
    an unexpected pass. The credential stage alone does read it now, and the PHI stays hidden."""
    text = f"{_PHI_RUN}%2C{credential}"
    assert _CREDENTIAL_VALUE not in secretscrub.scrub_credentials(text)
    out = _through_the_log_filter_chain(text)
    assert "Zqxdoe" not in out, out
    assert _CREDENTIAL_VALUE not in out, out


@pytest.mark.parametrize(
    "text",
    [
        f"{_ENCODED_TOKEN},password: {_CREDENTIAL_VALUE}",
        f'password: "aa {_ENCODED_TOKEN}" tail',
        f"note Bearer {_ENCODED_TOKEN}",
        f"{_ENCODED_TOKEN} password: {_CREDENTIAL_VALUE}",
        f"password: {_CREDENTIAL_VALUE}\nid {_ENCODED_TOKEN} here",
        f"connect postgres://admin:{_CREDENTIAL_VALUE}@db/x id {_ENCODED_TOKEN}",
        f"GET /cb?code={_CREDENTIAL_VALUE} id {_ENCODED_TOKEN}",
        f"state=RUNNING id {_ENCODED_TOKEN}",
    ],
    ids=[
        "label-in-token",
        "token-in-quoted-value",
        "token-after-bearer",
        "run-before-label",
        "run-on-the-next-line",
        "url-password",
        "query-code",
        "ordinary-state-key",
    ],
)
def test_a_text_with_a_credential_shape_is_left_as_the_stages_left_it(text: str) -> None:
    """THE STATED PRICE, pinned so it cannot change unseen. A text that holds a credential shape
    anywhere gets exactly the two stages, as it did before the encoded run existed, and the run in
    it keeps its text. The last arm is the cost at its plainest: an ordinary ``state=`` is a query
    key the credential filter reads, so it switches the run off too."""
    assert redact(text) == redaction._redact_stages(text)
    assert "x%7Cy" in redact(text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("id zqxdoe%7C4455667%7Cvanja here", "id [redacted] here"),
        # A word that only CONTAINS a label word, or runs on past one, is not a label.
        ("name=zqxdoe%5E4455667%5Ecompass: 404 here", "[redacted] 404 here"),
        ("bypass=zqxdoe%5E4455667%5Eq here", "[redacted] here"),
        ("passwords: 3 id zqxdoe%7C4455667%7Cvanja here", "passwords: 3 id [redacted] here"),
        # A label word with no separator after it, and a URL with no password in it.
        ("the session ended id zqxdoe%7C4455667%7Cvanja", "the session ended id [redacted]"),
        ("GET https://h/q?id=zqxdoe%7C4455667%7Cvanja failed", "GET [redacted] failed"),
    ],
    ids=[
        "no-label",
        "word-inside-a-word",
        "label-word-runs-on",
        "plural-label-word",
        "label-word-without-separator",
        "url-without-userinfo",
    ],
)
def test_a_text_with_no_credential_shape_still_loses_its_encoded_run(
    text: str, expected: str
) -> None:
    """THE CONTROL for the arm above, and the PHI arm: switching the run off everywhere would
    satisfy it."""
    assert redaction._CREDENTIAL_AHEAD.search(text) is None
    assert redact(text) == expected


@pytest.mark.parametrize(
    ("text", "planted"),
    [
        # A URL password split by a line break: one line once the first handler has escaped it.
        (
            f"connect postgres://user:pa%7Cx%7C\n{_CREDENTIAL_VALUE}@host failed",
            _CREDENTIAL_VALUE,
        ),
        # An escaped control character becomes text that completes a readable label.
        (f"x%7Cy%7C\x01_password: {_CREDENTIAL_VALUE}", _CREDENTIAL_VALUE),
        # A key glued to the run, its value after the break.
        ('Doe Janepw:%7E"mrn":PWD|44556674455667\n#Zqxdoe%7e', "Zqxdoe"),
    ],
    ids=["url-password-over-a-line-break", "escaped-control-character", "key-before-a-line-break"],
)
def test_a_text_with_an_unprintable_character_keeps_its_run_for_the_second_handler(
    text: str, planted: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One record through two handlers. The first handler's control-character filter writes a line
    break as visible text, so the second reads one line where the first read two, and scrubs a
    value that needed both halves. A run replaced on the first pass cannot be put back, so the run
    stays off such a text. THE CONTROL: with the run off, the second handler does scrub the value;
    with the unprintable-character rule removed from ``redact``, each arm goes red."""
    with monkeypatch.context() as patched:
        patched.setattr(redaction, "_HL7_ENCODED_FIELD_RUN", _NO_ENCODED_RUN)
        assert planted not in _every_log_path(text)["two handlers"], "the control does not hold"
    assert not _kept_that_the_stages_alone_scrub(monkeypatch, text, (planted,))
    assert redact(text) == redaction._redact_stages(text)


@pytest.mark.parametrize(
    ("text", "planted"),
    [
        ('&%7e - &ok%7E"name": 7788990 ', "7788990"),
        ('Qorvel Digest Zqxdoe%7E%5E"name":  <ok.Qorvel& ', "Qorvel"),
    ],
    ids=["bare-value-ends-the-text", "value-ends-the-text-after-a-strip"],
)
def test_a_key_the_widened_stage_reads_is_not_taken_by_the_run(
    text: str, planted: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second call can scrub a value the first kept, but only while its key is still there. Both
    shapes came from a fuzz, where the run took a ``"name":`` key glued to its token and the value
    then survived ``safe_text`` followed by the chain. THE CONTROL: without the encoded run, that
    path does scrub the value."""
    with monkeypatch.context() as patched:
        patched.setattr(redaction, "_HL7_ENCODED_FIELD_RUN", _NO_ENCODED_RUN)
        assert planted not in _every_log_path(text)["safe_text"], "the control does not hold"
    assert not _kept_that_the_stages_alone_scrub(monkeypatch, text, (planted,))
    assert redact(text) == redaction._redact_stages(text)


def test_the_stages_run_again_over_what_the_encoded_run_changed() -> None:
    """Pins the second ``_redact_stages`` call in ``redact`` (PR 2011 review finding 5): returning
    the run's output directly left every other test green. The shape came from a search over fuzzed
    inputs. THE CONTROL is the middle assertion: the name survives the stages and the run, so the
    second pass of the stages is what removes it."""
    text = "PatientName=patient   key=%7c,%7C%7e%26 zq9hunter2zQorvel:  Zqxdoe"
    staged = redaction._redact_stages(text)
    assert text.isprintable() and redact(text) != staged, "the run must apply to this text"
    assert redaction._CREDENTIAL_AHEAD.search(staged) is None, "the run must apply to this text"
    after_run = redaction._HL7_ENCODED_FIELD_RUN.sub(redaction._REDACTED, staged)
    assert "Zqxdoe" in after_run, "the control no longer holds"
    assert "Zqxdoe" not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        # The run would take the token that holds the opener's quote.
        f"nonnumeric port: 'a%7Cb%7Cc d|e|{'f' * 300} {_CREDENTIAL_VALUE}@host",
        # The run would take the token that holds the closing `@`.
        f"nonnumeric port: '{_CREDENTIAL_VALUE} d|e|{'f' * 300} x%7Cy%7Cz@host",
        # The run would shorten the line and bring the `@` within the backstop's bound.
        f"nonnumeric port: 'x a%7Cb%7C{'c' * 300} {_CREDENTIAL_VALUE}@host",
    ],
    ids=["run-holds-the-opener-quote", "run-holds-the-closing-at", "run-shortens-the-line"],
)
def test_the_backstop_opener_switches_the_encoded_run_off(
    text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The credential backstop reads an opener, a tail and an ``@`` on one line, and a second call
    can reach an ``@`` the first could not, once the literal run has shortened the line. The encoded
    run must not take either end of that span first. THE CONTROL: on the first two, the store's two
    calls do scrub the value when the run is off."""
    assert redact(text) == redaction._redact_stages(text)
    assert not _kept_that_the_stages_alone_scrub(monkeypatch, text, (_CREDENTIAL_VALUE,))
    if "d|e|" in text:
        assert _CREDENTIAL_VALUE not in _every_log_path(text)["store"]


# --- BACKLOG #2312: the credential backstop leaves its own output alone ------------------------------

#: The backstop as it shipped before #2312, for the positive control below and for nothing else.
_PRE_2312_BACKSTOP = re.compile(r"(nonnumeric port: ')[^\r\n]{1,256}@")

#: Synthetic passwords, lowercase-led and digit-bearing so no name or date pass is what removes them.
_PW_ONE = "ab0c" * 25
_PW_TWO = "zy9x" * 25
_PW_REAL = "realpw7q"


def _two_credential_spans() -> str:
    """Two ``http.client`` credential messages on one line, placed so the second ``@`` is past the
    bound from the first opener on the first pass and inside it once both passwords are scrubbed.

    That geometry is the whole defect: each scrub shortens the line, so a span the first pass could not
    reach comes within reach of the next. The ``keep`` words between are the operator text a second
    pass used to swallow."""
    return (
        f"first nonnumeric port: '{_PW_ONE}@h1.example'"
        + " keep" * 20
        + f" nonnumeric port: '{_PW_TWO}@h2.example' end"
    )


def _pre_2312_scrub(text: str) -> str:
    return _PRE_2312_BACKSTOP.sub(lambda m: f"{m.group(1)}[redacted]@", text)


def test_the_two_span_fixture_really_reaches_across_on_the_old_backstop() -> None:
    """THE POSITIVE CONTROL. An idempotence arm passes vacuously on a line no second pass could
    change, so show the pre-fix backstop really does swallow this gap on its second run."""
    once = _pre_2312_scrub(_two_credential_spans())
    assert "keep" in once, "the first pass already spans the gap, so the fixture is mis-sized"
    assert "keep" not in _pre_2312_scrub(once), (
        "the old backstop no longer swallows this gap on a second pass"
    )


def test_the_credential_backstop_is_a_fixed_point_on_two_spans_it_scrubbed() -> None:
    """BACKLOG #2312: a second pass over two scrubbed spans changes nothing, through ``redact`` and
    through the stored-error pairing ``safe_exc`` then ``safe_text``."""
    text = _two_credential_spans()
    once = redact(text)
    assert once == (
        "first nonnumeric port: '[redacted]@h1.example'"
        + " keep" * 20
        + " nonnumeric port: '[redacted]@h2.example' end"
    )
    assert redact(once) == once

    stored = safe_exc(ValueError(text), limit=100_000)
    restored = safe_text(stored, limit=100_000)
    assert restored == stored
    for out in (once, stored, restored, redact_untrusted(text)):
        assert _PW_ONE not in out and _PW_TWO not in out
        assert "keep" in out and "h1.example" in out and "h2.example" in out


def test_a_placeholder_inside_a_password_does_not_shield_what_follows_it() -> None:
    """Text can carry ``[redacted]@`` itself, and the tail stays greedy to the LAST ``@``. So a bare
    placeholder in the tail stops nothing, and the real password after it still goes. Only the
    opener and placeholder together mark a span as already scrubbed."""
    text = f"nonnumeric port: 'u:[redacted]@x:{_PW_REAL}@host.example'"
    out = redact(text)
    assert out == "nonnumeric port: '[redacted]@host.example'"
    assert redact(out) == out
    assert _PW_REAL not in redact_untrusted(text)
    assert _PW_REAL not in safe_text(safe_exc(ValueError(text)))


def test_the_real_producer_never_quotes_a_placeholder() -> None:
    """Why the stated residual on ``_INVALID_URL_USERINFO`` cannot reach the shape the backstop exists
    for. ``http.client`` quotes what follows the LAST ``:``, and only when no ``]`` comes after it, so
    the "port" it writes holds neither. Handed the hostile netloc above, it quotes only the real
    password and the host."""
    with pytest.raises(http.client.InvalidURL) as caught:
        http.client.HTTPConnection(f"u:[redacted]@x:{_PW_REAL}@host.example")
    message = str(caught.value)
    assert message == f"nonnumeric port: '{_PW_REAL}@host.example'"
    assert _PW_REAL not in redact(message)


def test_a_match_may_start_on_the_scrubbed_form_and_still_take_what_follows() -> None:
    """The start is not guarded, so text that opens with the scrubbed form is no shield. Only the
    tail's crossing of a LATER scrubbed span is refused."""
    text = f"nonnumeric port: '[redacted]@x {_PW_REAL}@host.example'"
    assert redact(text) == "nonnumeric port: '[redacted]@host.example'"


def test_a_later_pass_finishes_a_password_whose_last_at_was_past_the_bound() -> None:
    """Why the start is not guarded. A password with an inner ``@`` and its last ``@`` past the bound
    is scrubbed only to the inner one. A later pass sees a shorter line and reaches the last one. The
    stored error runs ``safe_exc`` then ``safe_text``, so that is the path that must finish it. A
    start guard kept the hundred characters after the inner ``@``."""
    text = "nonnumeric port: '" + "a" * 200 + "@" + "q7" * 50 + "@host.example'"
    once = redact(text)
    assert "q7" * 50 in once, "one pass already reaches the last @, so the fixture is mis-sized"
    assert "q7" not in redact(once)
    assert "q7" not in safe_text(safe_exc(ValueError(text)), limit=100_000)


def _opener_then_scrubbed_span() -> str:
    """An opener with no ``@`` of its own, then a credential message. The first pass cannot reach the
    second ``@`` from the first opener (it is past the bound) and scrubs only the second span. That
    shortens the line enough for the next pass to reach it. Only the tail guard stops that pass."""
    return "nonnumeric port: 'abc'" + " keep" * 44 + f" nonnumeric port: '{_PW_TWO}@h2.example' end"


def test_the_tail_guard_fixture_reaches_across_without_it() -> None:
    """THE POSITIVE CONTROL for the arm below. Its first opener is NOT scrubbed on the first pass, so
    only the tail guard, never a start guard, can be what holds the fixed point."""
    once = _pre_2312_scrub(_opener_then_scrubbed_span())
    assert "nonnumeric port: 'abc'" in once, "the first pass reached the second @ after all"
    assert "keep" not in _pre_2312_scrub(once), "the old backstop no longer swallows this gap"


def test_the_tail_never_crosses_a_later_scrubbed_span() -> None:
    """BACKLOG #2312, the arm that fails if the tail guard is removed."""
    once = redact(_opener_then_scrubbed_span())
    assert _PW_TWO not in once
    assert redact(once) == once
    assert "keep" in redact(once)


def test_the_tail_guard_spells_the_form_the_scrub_writes() -> None:
    """THE DRIFT GATE for the copy inside the tail guard. The pattern spells the opener and the
    placeholder again there, as literals for the static regex gate. If either drifts from the form
    the scrub writes, the guard stops recognising it and the fixed point breaks silently."""
    form = redaction._USERINFO_OPENER + re.escape(redaction._REDACTED) + "@"
    assert f"n(?!{form[1:]})" in redaction._INVALID_URL_USERINFO.pattern
    written = redaction._INVALID_URL_USERINFO.sub(
        lambda m: f"{m.group(1)}{redaction._REDACTED}@", f"x {redaction._USERINFO_OPENER}pw0@h"
    )
    assert written == f"x {redaction._USERINFO_OPENER}{redaction._REDACTED}@h"


#: Inputs shaped to make the backstop work hardest: openers with no ``@``, scrubbed forms with the
#: ``@`` missing so each lookahead reads nearly the whole form, and scrubbed spans packed tight.
_BACKSTOP_HOSTILE = {
    "openers-without-at": "nonnumeric port: '",
    "near-scrubbed-forms": "nonnumeric port: '[redacted]",
    "scrubbed-spans": "nonnumeric port: '[redacted]@h ",
    "opener-then-at": "nonnumeric port: 'x@",
}


#: Inputs shaped to make the encoded-run pass work hardest: a match every few characters, escapes
#: that are not separators, a separator prefix that never completes, and one-separator tokens. Every
#: unit but the first holds one encoded separator per token, so the screen lets it through and the
#: pattern's body lookahead runs at every ``%`` without a match to end the attempt early.
_ENCODED_HOSTILE = {
    "many-matches": "a%7Cb%5Ec ",
    "non-separator-escapes": "a%20%20%20%20%7Cb ",
    "unfinished-escapes": "%7%7%7%7%7Cb ",
    "bare-percents": "%%%%%7Cb ",
    # A literal separator per token, so the literal pass leaves it and the pattern restarts after it.
    "restart-after-literal": "a|b c%7Cd ",
    # One long token with one separator: a single attempt walks all of it.
    "one-long-token": "%20" * 1000 + "%7C ",
    # The credential scan runs once a qualifying run is found. With no credential shape in the
    # text it reads all of it, and a dotted and hyphenated run offers a label start at every
    # segment. The second unit holds label words with no separator after them.
    "label-prefix-run": "a-b.c-" * 40 + " x%7Cx%7Cy ",
    "label-words-no-separator": "pass-token.secret-" * 12 + "%7Cx%7Cy ",
}


@pytest.mark.parametrize(
    "unit",
    [*_BACKSTOP_HOSTILE.values(), *_ENCODED_HOSTILE.values()],
    ids=[
        *(f"backstop-{k}" for k in _BACKSTOP_HOSTILE),
        *(f"encoded-{k}" for k in _ENCODED_HOSTILE),
    ],
)
def test_the_backstop_and_the_encoded_run_stay_linear_and_affordable(unit: str) -> None:
    """8x the input must cost well under 64x the time, and a whole window stays well under a second
    on the event loop. The same ceilings as the MRN pass above."""

    small, large = _tile(unit, 8 * 1024), _tile(unit, 64 * 1024)
    t_small = max(_best_of(lambda: redact(small)), 1e-4)
    t_large = _best_of(lambda: redact(large))
    assert t_large / t_small < 24, f"{t_large / t_small:.1f}x for 8x the input on {unit!r}"
    window = _tile(unit, redaction._REDACT_WINDOW)
    assert _best_of(lambda: redact(window)) < 0.5


# --- BACKLOG #1797: the length bound never keeps half a token ---------------------------------------

#: A synthetic identifier in the shape a database driver quotes one: bare digits in prose, which no
#: pass recognises. No real PHI (PHI.md section 9).
_BARE_IDENTIFIER = "900123456"


def _identifier_straddling(limit: int) -> str:
    """Prose whose bracketed identifier starts four characters before ``limit``, so ``text[:limit]``
    would keep ``(900`` and drop the rest. Everything before it survives ``redact`` unchanged, which
    the control arm below checks rather than assumes."""
    lead = " duplicate key value violates unique constraint, the duplicate key value is "
    pad = _filler(limit - 4 - len(lead))
    return f"{pad}{lead}{_STRADDLING_TAIL}"


#: What follows ``value is`` in the fixture above: every character the bound drops there.
_STRADDLING_TAIL = f"({_BARE_IDENTIFIER}) already exists"


def test_the_bound_does_not_keep_the_head_of_an_identifier_it_splits() -> None:
    """The measured case: a 200-character bound sliced a driver message to ``... is (4242``, a partial
    identifier that also looked redacted. A token the bound would split now goes whole."""
    out = safe_exc(ValueError(_identifier_straddling(redaction._DEFAULT_LIMIT)))
    assert out.startswith("ValueError: ")
    assert "900" not in out, out
    # The space before the identifier goes too, so the count is the tail plus one.
    assert out.endswith(f"value is…(+{len(_STRADDLING_TAIL) + 1} chars)"), out


def test_control_the_straddling_identifier_survives_redact_and_a_wider_bound() -> None:
    """Non-vacuity for the arm above. ``redact`` leaves the identifier alone, and a bound past it keeps
    it whole, so only the token cut removes it there.

    **The second assertion pins a RESIDUAL, not a property to defend.** A bare identifier inside the
    bound is kept. That half of BACKLOG #1797 waits on the posture decision the owner ruled on
    2026-10-04 to take with #2644 under one ADR. Change it there, not by adding a pattern here."""
    text = _identifier_straddling(redaction._DEFAULT_LIMIT)
    assert redact(text) == text
    assert f"({_BARE_IDENTIFIER})" in safe_text(text, limit=len(text))


@pytest.mark.parametrize("separator", [" ", "\t", "\n"], ids=["space", "tab", "newline"])
@pytest.mark.parametrize("limit", range(150, 230))
def test_the_count_covers_every_character_the_bound_drops(limit: int, separator: str) -> None:
    """``(+N chars)`` plus what is kept accounts for the whole redacted text, wherever the bound falls:
    inside a token, on whitespace, or on a whitespace run. And no kept token is a fragment. Run over
    each kind of boundary, since the cut searches for every whitespace character separately."""
    text = (_identifier_straddling(200) + "  trailing words here").replace(" ", separator)
    full = redact(text).strip()
    out = safe_text(text, limit=limit)
    head, marker, rest = out.partition("…(+")
    assert marker, out
    count = int(rest.removesuffix(" chars)"))
    assert len(head) + count == len(full)
    assert len(head) <= limit
    assert full.startswith(head) and head == head.rstrip()
    assert full[len(head)] in redaction._CUT_CHARS  # the head ends where a token does


def test_a_single_token_longer_than_the_bound_is_dropped_whole() -> None:
    """No whitespace to cut back to means nothing is kept, the same choice ``_clamp`` makes for a
    window with no boundary in it. The count is the whole token."""
    assert safe_text("A1" * 300, limit=40) == "…(+600 chars)"
    assert safe_exc(RuntimeError("x" * 5000), limit=50) == "RuntimeError: …(+5000 chars)"


def _plain_words(length: int) -> str:
    """``length`` characters, for a ``length`` of 1 or more, of lowercase ten-letter tokens that
    ``redact`` leaves alone, ending on a whole token."""
    return _tile("abcdefghi ", length - 1) + "j"


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        (_plain_words(190) + "…(+150 chars)", 190),
        (_plain_words(170) + " " + redaction._clamp_marker(5_000), 170),
        # The cut falls in the bound note, and moving back before it would end on a whole count.
        (_plain_words(150) + "…(+65000 chars) " + redaction._clamp_marker(1_234_567), 150),
    ],
    ids=["count-note", "bound-note", "count-then-bound-note"],
)
def test_a_further_call_does_not_split_a_note_an_earlier_call_wrote(text: str, kept: int) -> None:
    """The store calls ``safe_text`` again on a value an emit site already bounded. The cut must not
    keep half of the earlier note and glue its own after it, as in ``…(+150…(+7 chars)``, nor end on
    a whole earlier count and add a second. THE CONTROL: the plain whole-token cut does fall inside
    a note on every text."""
    assert redact(text) == text
    plain = redaction._whole_token_prefix(text, 200)
    fragment = text[kept:plain].strip()
    assert plain < len(text) and fragment.startswith(("…(+", "[redaction")), "no control"
    assert safe_text(text, limit=200) == f"{text[:kept]}…(+{len(text) - kept} chars)"


def test_the_store_pass_over_a_bounded_exception_keeps_the_most_it_can() -> None:
    """The path the store takes: ``safe_exc`` at the emit site, then ``safe_text`` at the store, over
    token widths and message lengths near the bound. The stored head is the plain whole-token cut,
    or ends just before the first call's note when that cut would fall inside it, and the count is
    every character held back. THE CONTROL: the cut does fall inside the note on some of these."""
    split = 0
    for width in range(5, 60):
        for length in range(189, 260):
            words = ("a" * (width - 1) + " ") * (length // width + 1)
            first = safe_exc(ValueError(words[: length - 1] + "j"))
            assert redact(first) == first
            stored = safe_text(first, limit=200)
            if len(first) <= 200:
                assert stored == first
                continue
            plain = redaction._whole_token_prefix(first, 200)
            note = first.find("…(+")
            kept = plain if note == -1 or plain < note else note
            split += kept != plain
            assert stored == f"{first[:kept]}…(+{len(first) - kept} chars)", (width, length)
    assert split > 0, "the control does not hold"


# --- vault BACKLOG #3034: the token on the bound, and what a second cut does to an earlier note ----


def _count_note(count: int) -> str:
    """The count note in the one spelling ``safe_text`` writes it."""
    return f"{redaction._COUNT_OPENER}{count}{redaction._COUNT_CLOSER}"


def test_a_token_that_ends_exactly_on_the_bound_is_kept() -> None:
    """A bound that falls ON whitespace splits nothing, so the token ending just before it stays.

    ``_whole_token_prefix`` searches back through index ``limit`` itself for that reason. Searching
    from ``limit - 1`` instead drops a whole token the bound never touched, and every other test in
    this file passed on that change: they check the head is short enough and ends on a token, never
    that it is the longest such head. Measured on that change, this text keeps 189 characters."""
    limit = redaction._DEFAULT_LIMIT
    text = f"{_plain_words(limit)} {_plain_words(60)}"
    assert text[limit - 1] != " " and text[limit] == " ", "no token ends on the bound"
    assert redact(text) == text
    assert safe_text(text, limit=limit) == text[:limit] + _count_note(len(text) - limit)


def test_a_note_that_closes_before_the_cut_is_kept_so_a_value_can_hold_two_counts() -> None:
    """PINS WHAT THE CODE DOES, which ``docs/PHI.md`` once stated the other way round.

    An emit site bounds an exception short, the caller wraps it in more prose, and the store cuts
    the result again. The first note closed before the new cut and has text after it, so nothing
    moves the cut back and the stored value holds both counts. THE CONTROL: the stored head is the
    plain whole-token cut, so ``_clear_of_own_notes`` changed nothing here."""
    first = safe_exc(ValueError(_plain_words(300)), limit=60)
    assert first.endswith(redaction._COUNT_CLOSER) and len(first) < 150, "no room after the note"
    text = f"delivery failed: {first} while closing {_plain_words(300)}"
    assert redact(text) == text
    plain = redaction._whole_token_prefix(text, 200)
    assert plain > text.index(first) + len(first), "the cut does not fall after the first note"
    stored = safe_text(text, limit=200)
    assert stored == text[:plain] + _count_note(len(text) - plain)
    assert stored.count(redaction._COUNT_OPENER) == 2


def test_a_second_cut_counts_the_text_it_was_handed_and_can_drop_the_unscanned_marker() -> None:
    """PINS A LIMIT OF THE NOTE, not a property to defend. The store's count is of the value the store
    was handed, the emit site's notes included as plain characters. It is not how much of the
    original text the stored value lacks, and the first call's unscanned marker goes with the cut.
    Carrying either number forward would parse a number out of text a peer can write.

    The first result is a ``redact`` fixed point under the scan window, so kept plus count is its
    whole length here. That sum is not a general rule: a scrub changes lengths, and text past the
    window is in the marker's figure instead.

    THE CONTROL: the first result does carry both notes, with the figures ``safe_text`` quotes."""
    first = safe_exc(ValueError("ab " * (redaction._REDACT_WINDOW // 3 + 2_000)))
    assert first.endswith(f"{_count_note(65_334)} {redaction._clamp_marker(6_001)}"), "no control"
    assert redact(first) == first and len(first) > 200
    stored = safe_text(first, limit=200)
    assert stored.endswith(_count_note(81)) and len(stored) - len(_count_note(81)) + 81 == len(
        first
    )
    assert redaction._BOUND_OPENER not in stored


@pytest.mark.parametrize(
    "opener", [redaction._COUNT_OPENER, redaction._BOUND_OPENER], ids=["count", "bound"]
)
def test_an_unclosed_opener_a_peer_wrote_ends_the_kept_text_at_itself(opener: str) -> None:
    """PINS AN ACCEPTED RESIDUAL. A peer writes the text of a diagnostic, so it can write the opening
    of one of this module's notes. With no closer before the cut, that reads as a split note and the
    kept text ends there. It drops more and never keeps more, and the count still covers all of it.

    THE CONTROLS: the plain whole-token cut keeps far more of this text, and the same opener in a
    value under the bound changes nothing."""
    lead = "upstream said:"
    text = f"{lead} {opener} {_plain_words(400)}"
    assert redact(text) == text
    assert redaction._whole_token_prefix(text, 200) > len(lead) + len(opener) + 1, "no control"
    assert safe_text(text, limit=200) == lead + _count_note(len(text) - len(lead))
    short = f"{lead} {opener} {_plain_words(100)}"  # ends on a token: safe_text strips whitespace
    assert safe_text(short, limit=200) == short


# --- BACKLOG #1848: a whole-text dependency the clamp cannot hold ------------------------------------

#: A headerless fragment in the fully-custom delimiters, then filler past the window, then the MSH
#: that declares those delimiters. Unclamped, the sniff reads the tail's MSH and the fragment in the
#: head is scrubbed. Clamped, the MSH is gone and the fragment survives.
_FRAGMENT_IDENTIFIER = "MRN123"


def _fragment_then_msh_past_the_window() -> str:
    return (
        f"id {_FRAGMENT_IDENTIFIER}$$$H$MR here "
        + _filler(redaction._REDACT_WINDOW)
        + " "
        + ADT_FULLY_CUSTOM
    )


def test_control_unclamped_redact_scrubs_the_fragment_by_the_tail_msh() -> None:
    """Non-vacuity for the xfail below. The unbounded scan scrubs the fragment, and only because of
    the MSH past the window: the same fragment alone is the headerless residual and survives."""
    text = _fragment_then_msh_past_the_window()
    assert len(text) > redaction._REDACT_WINDOW
    assert _FRAGMENT_IDENTIFIER not in redact(text).split("MSH", 1)[0]
    assert _FRAGMENT_IDENTIFIER in redact(f"id {_FRAGMENT_IDENTIFIER}$$$H$MR here")
    assert "MSH" not in clamp_untrusted(text), "the clamp kept the header, so nothing is measured"


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "BACKLOG #1848, accepted residual: the clamp drops the MSH that declares the delimiters, so "
        "the sniff has nothing to read. A whole-text sniff would close it and undo the #1576 bound."
    ),
)
@pytest.mark.parametrize(
    "bounded",
    [redact_untrusted, lambda text: safe_text(text, limit=100_000)],
    ids=["redact_untrusted", "safe_text"],
)
def test_a_custom_delimiter_fragment_whose_msh_the_clamp_drops_is_scrubbed(
    bounded: Callable[[str], str],
) -> None:
    """ASSERTS THE BEHAVIOUR WE DO NOT HAVE, so it fails today and is marked a strict xfail.

    One case per bounded path, so closing the gap on either one alone passes that case, and strict
    mode turns the pass into a failure. Whoever closed it removes the mark and updates the residual in
    the module docstring. ``raises`` keeps an unrelated error from passing as the expected failure.
    The day a change makes the shape worse, nothing here moves -- that is the cost of accepting it."""
    assert _FRAGMENT_IDENTIFIER not in bounded(_fragment_then_msh_past_the_window())


def test_a_server_schema_refusal_keeps_its_first_difference_through_the_shortest_cut() -> None:
    """BACKLOG #1720. ``safe_exc`` keeps 200 characters of a message and ``provision-schema`` 500, so
    the remedy, which is the same every time, goes last, and so does the place, whose length is the
    operator's. A long difference the compare writes for one of this build's indexes fits the
    shortest cut. It lives here, not in the server-gated #1720 suite, so that suite imports no
    module the ``serverdb`` path gate does not admit."""
    from messagefoundry.store.server_schema_verify import ServerSchemaMismatchError

    first = (
        "index 'ix_queue_fifo_in_seq' was never built: the name is taken by a partitioned table"
        " (expected on queue(stage, channel_id, status, seq))"
    )
    exc = ServerSchemaMismatchError(
        "sqlserver", "mf_test", [first, "table 'x' is missing column 'y'"]
    )
    assert first in safe_exc(exc, limit=200)
    assert first in str(exc)[:200]
    # Control: the earlier layout, remedy first, loses the difference at the same cut.
    remedy_first = "x" * 446 + " Differences: " + first
    assert first not in safe_exc(RuntimeError(remedy_first), limit=200)
