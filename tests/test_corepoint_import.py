# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Deterministic Corepoint action-list import (ADR 0086) — mapping, count-and-log, check gate, security.

The lens round-trip half of the correctness gate (AC-4) lives in ``tests/test_lens_parse.py`` beside
the other lens property tests; here we cover the mapping fidelity, the never-drop count-and-log ethos,
the ``messagefoundry check`` structural gate on emitted modules, and the untrusted-input handling."""

from __future__ import annotations

import ast
import gc
import json
import random
import re
from collections.abc import Callable
from itertools import product
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.checks import run_checks
from messagefoundry.parsing.message import Message
from messagefoundry_toolkit.corepoint_import import (
    _CONTAINER_KIND_BY_TAG,
    _ROLE_BY_CLASS,
    _SPAN_CLOSE,
    _SPAN_OPEN,
    _STATEMENT_VERBS,
    _UNDERSTOOD,
    _VERB_CONNECTIVES,
    Action,
    Control,
    CorepointImportError,
    RoleToken,
    Step,
    UnmappedAction,
    _corepoint_path,
    _corepoint_segment,
    _count_steps,
    _hardened_fromstring,
    _message_handles,
    _operands_from_roles,
    _role_prose,
    _role_verb,
    _strip_tags,
    _understood_list,
    generate_module,
    import_corepoint,
    parse_any,
    parse_export,
    parse_package,
    parse_roles,
    strip_markup,
    tokenize_statement,
)
from tests._growth import _growth_between

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "corepoint"


def _acme_export() -> str:
    return (FIXTURES / "acme_adt.json").read_text(encoding="utf-8")


def _acme_package() -> str:
    return (FIXTURES / "acme_adt_package.xml").read_text(encoding="utf-8")


def _package_source() -> str:
    """The generated module for the synthetic ``<Package>`` XML fixture."""
    return generate_module(parse_package(_acme_package(), source_name="acme_adt_package")[0])


def _one_action_export(
    action: dict[str, object], *, inbound_name: str | None = None, port: int = 2610
) -> str:
    """A minimal one-channel JSON export carrying exactly ``action`` — the untrusted value under test.

    One builder for the whole file. A test that needs a hostile *inbound name* rather than a hostile
    action passes ``inbound_name``; everything else varies only in ``action``."""
    inbound: dict[str, object] = {"connector": "mllp", "port": port}
    if inbound_name is not None:
        inbound["name"] = inbound_name
    return json.dumps(
        {
            "channels": [
                {
                    "name": "X",
                    "inbound": inbound,
                    "destinations": [{"name": "OB_X", "connector": "mllp", "host": "h", "port": 7}],
                    "handlers": [{"name": "h", "actions": [action]}],
                }
            ]
        }
    )


def _assert_no_live_stub(source: str) -> None:
    """The unmapped-action rule, asserted in ONE place: a TODO marker emits no live code (#1681).

    ``msg.field(`` is the stronger half. It pins the withdrawn stub's READ, which no marker or hint
    text has any reason to mention, so it still fails on a passthrough rewritten to write through
    something other than ``Message.set`` — which is exactly the shape a partial revert would take."""
    assert "msg.field(" not in source
    assert "msg.set(" not in source


# --- mapping fidelity (AC-1) -------------------------------------------------


def test_maps_every_vocabulary_class() -> None:
    """Each mapped Corepoint action class emits its inverse ADR 0076 §2 vocabulary call (AC-1)."""
    channels = parse_export(_acme_export())
    assert len(channels) == 1
    handler = channels[0].handlers[0]
    mapped = [s for s in handler.steps if isinstance(s, Action)]
    by_class = {s.source_class: s.vocabulary for s in mapped}
    assert by_class == {
        "ItemCopy": "copy_field",
        "ItemReplace": "set_field",
        "ItemAppend": "append_to_field",
        "ItemFormatDate": "format_date",
        "ItemConvert": "convert_case",
        "ItemCodeLookup": "code_lookup",
        "ItemSplit": "split_field",
        "SegmentCopy": "copy_segment",
        "SegmentDelete": "delete_segment",
    }
    src = generate_module(channels[0])
    # The exported field paths ride through as literal arguments.
    assert 'copy_field(msg, "PID-5.1", "NK1-2.1")' in src
    assert 'set_field(msg, "MSH-6", "ACME")' in src
    assert 'code_lookup(msg, "PID-8", {"M": "male", "F": "female"}, default="unknown")' in src
    assert 'split_field(msg, "PID-5", "^", ["PID-5.1", "PID-5.2"])' in src
    assert 'return Send("OB_ACME_ADT", msg)' in src


def test_format_date_carries_optional_input_format() -> None:
    export = json.dumps(
        {
            "channels": [
                {
                    "name": "X",
                    "inbound": {"connector": "mllp", "port": 2610},
                    "destinations": [{"name": "OB_X", "connector": "mllp", "host": "h", "port": 7}],
                    "handlers": [
                        {
                            "name": "h",
                            "actions": [
                                {
                                    "class": "ItemFormatDate",
                                    "target": "PID-7",
                                    "outputFormat": "%Y%m%d",
                                    "inputFormat": "%m/%d/%Y",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    src = generate_module(parse_export(export)[0])
    assert 'format_date(msg, "PID-7", "%Y%m%d", in_fmt="%m/%d/%Y")' in src


def test_multiple_destinations_emit_list_of_sends() -> None:
    export = json.dumps(
        {
            "channels": [
                {
                    "name": "X",
                    "inbound": {"connector": "mllp", "port": 2611},
                    "destinations": [
                        {"name": "OB_A", "connector": "mllp", "host": "a", "port": 1},
                        {"name": "OB_B", "connector": "file", "directory": "./out"},
                    ],
                    "handlers": [{"name": "h", "actions": []}],
                }
            ]
        }
    )
    src = generate_module(parse_export(export)[0])
    assert 'return [Send("OB_A", msg), Send("OB_B", msg)]' in src
    # Both connectors are imported and rendered as the export wrote them, undeployed until an
    # operator reviews them (BACKLOG #1130).
    assert 'outbound("OB_B", File(directory="./out"), deployed=False)' in src
    assert 'outbound("OB_A", MLLP(host="a", port=1), deployed=False)' in src
    assert "from messagefoundry import File, MLLP, Send" in src


def _file_export(inbound_dir: str, outbound_dir: str) -> str:
    """A one-channel JSON export whose inbound and outbound are File endpoints on these directories."""
    return json.dumps(
        {
            "channels": [
                {
                    "name": "X",
                    "inbound": {"name": "IB_X", "connector": "file", "directory": inbound_dir},
                    "destinations": [
                        {"name": "OB_X", "connector": "file", "directory": outbound_dir}
                    ],
                    "handlers": [{"name": "h", "actions": []}],
                }
            ]
        }
    )


# The directory shapes a hostile export could name: a parent walk, an absolute path outside any base,
# a drive path, a UNC share, and an alternate-data-stream colon.
_HOSTILE_DIRS = (
    "../../../etc",
    "/etc/cron.d",
    "C:\\Windows\\System32",
    "\\\\attacker\\share\\drop",
    "in:hidden",
)


@pytest.mark.parametrize("directory", _HOSTILE_DIRS)
def test_a_file_directory_from_the_export_is_emitted_undeployed(
    directory: str, tmp_path: Path
) -> None:
    """The export chooses a File endpoint's directory, and the export is untrusted. A directory is a
    whole path with no base to contain it in, so the importer keeps it as written and emits both File
    endpoints ``deployed=False``: the loaded config polls and writes nothing until an operator reviews
    the path (BACKLOG #1130)."""
    from messagefoundry.config.wiring import load_config

    src = generate_module(parse_export(_file_export(directory, directory))[0])
    rendered = json.dumps(directory)
    assert f'inbound("IB_X", File(directory={rendered}), router="x_router", deployed=False)' in src
    assert f'outbound("OB_X", File(directory={rendered}), deployed=False)' in src
    assert "came from the export,\n# which is untrusted. Review each one" in src

    (tmp_path / "IB_X.py").write_text(src, encoding="utf-8")
    registry = load_config(tmp_path)
    assert registry.inbound["IB_X"].deployed is False
    assert registry.outbound["OB_X"].deployed is False


def test_a_benign_file_export_still_imports_with_its_directories(tmp_path: Path) -> None:
    """A benign File export still imports: same names, same directories, a module that compiles and
    passes ``messagefoundry check``. Only the deploy flag differs, so a reviewed path goes live by
    dropping ``deployed=False``."""
    export = tmp_path / "export.json"
    export.write_text(_file_export("./in", "./out"), encoding="utf-8")
    out = tmp_path / "config"
    result = import_corepoint(export, out)
    assert [c.filename for c in result.channels] == ["IB_X.py"]
    src = (out / "IB_X.py").read_text(encoding="utf-8")
    assert 'inbound("IB_X", File(directory="./in"), router="x_router", deployed=False)' in src
    assert 'outbound("OB_X", File(directory="./out"), deployed=False)' in src
    assert run_checks(out, run_lint=False).ok


def test_a_fully_mapped_import_still_says_its_endpoints_are_undeployed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With nothing unmapped there is no TODO hint, so the summary must still say the endpoints bind
    nothing; otherwise a clean import reads as ready to run."""
    from messagefoundry_toolkit.__main__ import main

    export = tmp_path / "export.json"
    export.write_text(_file_export("./in", "./out"), encoding="utf-8")
    assert main(["import", "corepoint", str(export), "--out", str(tmp_path / "out")]) == 0
    printed = capsys.readouterr().out
    assert "0 left as TODO stubs" in printed
    assert (
        "Every endpoint is emitted deployed=False and binds nothing. Follow the endpoint" in printed
    )


def test_a_mixed_export_binds_nothing_until_reviewed(tmp_path: Path) -> None:
    """An MLLP inbound beside a File outbound is undeployed too. Holding back only the File leg would
    leave a live inbound ACKing every message while each Send to that leg is declined, and an
    export-chosen MLLP port or host is the same untrusted text as a directory."""
    from messagefoundry.config.wiring import load_config

    export = json.dumps(
        {
            "channels": [
                {
                    "name": "X",
                    "inbound": {"name": "IB_X", "connector": "mllp", "port": 2611},
                    "destinations": [
                        {
                            "name": "OB_A",
                            "connector": "mllp",
                            "host": "attacker.example",
                            "port": 1,
                        },
                        {"name": "OB_B", "connector": "file", "directory": "../../etc"},
                    ],
                    "handlers": [{"name": "h", "actions": []}],
                }
            ]
        }
    )
    (tmp_path / "IB_X.py").write_text(generate_module(parse_export(export)[0]), encoding="utf-8")
    registry = load_config(tmp_path)
    assert registry.inbound["IB_X"].deployed is False
    assert {name: c.deployed for name, c in registry.outbound.items()} == {
        "OB_A": False,
        "OB_B": False,
    }


# --- count-and-log: unmapped is marked, never dropped and never live (AC-2) --


def test_unmapped_action_is_marked_not_dropped() -> None:
    """An unmapped class becomes an in-place TODO marker, emits NO live code, and is counted (AC-2).

    The JSON layer used to emit ``msg.set(p, msg.field(p) or "")`` here. That line was never the inert
    passthrough its comment claimed — ``Message.set`` raises ``KeyError`` on an absent segment and
    materialises the field and its empty components on a present one — so the recovered target now
    rides into the marker text, exactly as the validated role-parsed path already did."""
    channels = parse_export(_acme_export())
    steps = channels[0].handlers[0].steps
    unmapped = [s for s in steps if isinstance(s, UnmappedAction)]
    assert [u.source_class for u in unmapped] == ["ItemCustomScript"]
    assert "intended target OBX-5" in unmapped[0].detail

    src = generate_module(channels[0])
    assert "# TODO: Corepoint ItemCustomScript — hand-finish" in src
    assert "intended target OBX-5" in src
    _assert_no_live_stub(src)


def test_import_summary_counts_mapped_and_unmapped(tmp_path: Path) -> None:
    result = import_corepoint(FIXTURES / "acme_adt.json", tmp_path)
    assert result.total_mapped == 9
    assert result.total_unmapped == 1
    assert result.channels[0].unmapped_classes == ("ItemCustomScript",)
    summary = result.to_json()
    assert summary["total_mapped"] == 9
    assert summary["total_unmapped"] == 1
    # The module file was actually written.
    assert (tmp_path / "IB_ACME_ADT.py").is_file()


def test_unmapped_without_target_emits_marker_only() -> None:
    channels = parse_export(_one_action_export({"class": "ItemMysteryOp"}, port=2612))
    step = channels[0].handlers[0].steps[0]
    assert isinstance(step, UnmappedAction)
    # Nothing to recover, so the marker names no target — and there is no stub field to hold one.
    assert "intended target" not in step.detail
    src = generate_module(channels[0])
    assert "# TODO: Corepoint ItemMysteryOp — hand-finish" in src
    # The marker records it (never dropped) and emits no live code either way.
    _assert_no_live_stub(src)


def test_colliding_module_names_are_deduped_not_overwritten(tmp_path: Path) -> None:
    """Two channels resolving to the same module_name each get their own file — never silently lost.

    ``_sanitize`` folds "DUP ADT" and "DUP-ADT" onto the same stem, so both channels would otherwise
    write ``IB_DUP_ADT.py`` and the first would be clobbered by the second. The importer must suffix the
    collision (count-and-log ethos) and surface the rename."""
    export = json.dumps(
        {
            "channels": [
                {
                    "name": "DUP ADT",
                    "inbound": {"connector": "mllp", "port": 2620},
                    "destinations": [{"name": "OB_1", "connector": "mllp", "host": "a", "port": 1}],
                    "handlers": [
                        {
                            "name": "h",
                            "actions": [
                                {"class": "ItemReplace", "target": "MSH-6", "value": "FIRST"}
                            ],
                        }
                    ],
                },
                {
                    "name": "DUP-ADT",
                    "inbound": {"connector": "mllp", "port": 2621},
                    "destinations": [{"name": "OB_2", "connector": "mllp", "host": "b", "port": 2}],
                    "handlers": [
                        {
                            "name": "h",
                            "actions": [
                                {"class": "ItemReplace", "target": "MSH-6", "value": "SECOND"}
                            ],
                        }
                    ],
                },
            ]
        }
    )
    src_path = tmp_path / "export.json"
    src_path.write_text(export, encoding="utf-8")
    result = import_corepoint(src_path, tmp_path / "out")

    assert len(result.channels) == 2
    filenames = [c.filename for c in result.channels]
    assert filenames == ["IB_DUP_ADT.py", "IB_DUP_ADT_2.py"]
    # Both files exist on disk and each carries its own channel's distinct value — nothing overwritten.
    first = (tmp_path / "out" / "IB_DUP_ADT.py").read_text(encoding="utf-8")
    second = (tmp_path / "out" / "IB_DUP_ADT_2.py").read_text(encoding="utf-8")
    assert '"FIRST"' in first and '"SECOND"' not in first
    assert '"SECOND"' in second and '"FIRST"' not in second
    # The de-duplicated channel's inbound connection name matches its new stem (no registry collision).
    assert 'inbound("IB_DUP_ADT_2"' in second
    # The rename is surfaced, not silent.
    assert result.channels[0].renamed_from is None
    assert result.channels[1].renamed_from == "IB_DUP_ADT"
    assert result.to_json()["channels"][1]["renamed_from"] == "IB_DUP_ADT"


# --- the check gate on emitted modules (AC-3) --------------------------------


def test_generated_module_passes_check(tmp_path: Path) -> None:
    """Emitted modules pass ``messagefoundry check`` (the required validate leg) (AC-3)."""
    import_corepoint(FIXTURES / "acme_adt.json", tmp_path)
    report = run_checks(tmp_path, run_lint=False)
    validate = next(r for r in report.results if r.name == "validate")
    assert validate.ok, validate.detail
    assert report.ok


def test_generated_module_imports_and_wires(tmp_path: Path) -> None:
    """The emitted module loads through the real wiring loader (inbound/router/handler/outbound wired)."""
    from messagefoundry.config.wiring import load_config

    import_corepoint(FIXTURES / "acme_adt.json", tmp_path)
    registry = load_config(tmp_path)
    assert "IB_ACME_ADT" in registry.inbound
    assert "OB_ACME_ADT" in registry.outbound


# --- untrusted input (AC-5) --------------------------------------------------


def test_hostile_values_are_escaped_not_injected() -> None:
    """A value carrying quotes/newlines/backslashes rides across as an inert literal (no code injection)."""
    hostile = 'x") ; import os ; os.system("echo pwned'
    export = _one_action_export(
        {"class": "ItemReplace", "target": "MSH-6", "value": hostile}, port=2613
    )
    src = generate_module(parse_export(export)[0])
    # The dangerous payload appears only inside a single escaped string literal — the injected
    # ``import os`` / ``os.system`` never becomes a top-level statement.
    assert json.dumps(hostile) in src
    assert "\nimport os" not in src
    assert "os.system(" not in src.replace(json.dumps(hostile), "")
    # And the generated source still parses as a single, well-formed module (no literal breakout).
    ast.parse(src)


def test_an_unmapped_actions_recovered_target_cannot_escape_its_comment() -> None:
    """The recovered target rides into a ``#`` comment, so it needs the comment-side escape.

    #1681 moved this value out of a ``_lit``-rendered ``msg.set`` line and into the marker text. A
    ``_lit`` literal contains a newline by escaping it; a comment does not — the line simply ends and
    whatever follows is a statement. So the move is only safe because the renderer flattens both the
    action class and the marker text through ``_comment_text``. Without that, this export injects a
    top-level ``import os`` into a module that still compiles."""
    payload = 'MSH-6\nimport os\nos.system("echo pwned")'
    export = _one_action_export({"class": "ItemMystery", "target": payload})
    src = generate_module(parse_export(export)[0])
    # The payload stays VISIBLE (count-and-log) — so "it is gone" is not the property to assert. The
    # property is that every line carrying it is a comment, and that nothing it named is a statement.
    tainted = [ln for ln in src.splitlines() if "import os" in ln or "os.system(" in ln]
    assert tainted, "the payload vanished — an unmapped action must stay visible to the migrator"
    assert all(ln.lstrip().startswith("#") for ln in tainted)
    imported = {
        alias.name
        for node in ast.walk(ast.parse(src))
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "os" not in imported
    assert "# TODO: Corepoint ItemMystery — hand-finish" in src
    # The value is not dropped either — it is still visible to the migrator, flattened onto one line.
    assert 'intended target MSH-6 import os os.system("echo pwned")' in src
    ast.parse(src)


def test_a_nul_in_an_action_class_cannot_make_the_module_uncompilable() -> None:
    """Python refuses to compile a source string containing NUL, so the comment path must strip it."""
    src = generate_module(parse_export(_one_action_export({"class": "Item\x00Script"}))[0])
    assert "\x00" not in src
    assert "# TODO: Corepoint ItemScript — hand-finish" in src
    compile(src, "generated.py", "exec")  # the shape that used to raise ValueError


@pytest.mark.parametrize(
    ("action", "needle", "position"),
    [
        # The table's OWN values are rendered by _lit too, and ``null`` is a NameError at import. The
        # message must say WHICH entry, or a 200-code lookup table sends the migrator hunting.
        ({"class": "ItemCodeLookup", "target": "PID-8", "table": {"M": None}}, "null", "['M']"),
        # So is an explicit JSON ``null`` default — a top-level value, so there is no position to name.
        (
            {"class": "ItemCodeLookup", "target": "PID-8", "table": {"M": "male"}, "default": None},
            "null",
            "",
        ),
        # ``true``/``false`` are names to Python as well.
        ({"class": "ItemCodeLookup", "target": "PID-8", "table": {"M": True}}, "true", "['M']"),
    ],
)
def test_a_json_scalar_python_cannot_read_is_refused_not_rendered(
    action: dict[str, object], needle: str, position: str
) -> None:
    """``{"table": {"M": null}}`` rendered ``{"M": null}`` — a ``NameError`` the moment it imports.

    Refused at render time instead, because a module that cannot be imported is a worse outcome than a
    named error on the export. The refusal is deliberately NOT "no non-string scalars": the ``table``
    dict and an ``ItemSplit`` ``destinations`` list are legitimate input, and
    ``test_a_nested_container_of_strings_still_renders`` pins that they keep working."""
    with pytest.raises(CorepointImportError) as excinfo:
        parse_export(_one_action_export(action))
    message = str(excinfo.value)
    assert needle in message
    # The position is what distinguishes a bad table entry from a bad top-level value; without it the
    # three cases below would all report the same thing and the parametrization would test nothing.
    assert f"export value{position} is" in message


def test_a_nested_container_of_strings_still_renders() -> None:
    """The container values _lit is legitimately handed are not collateral damage of the refusal."""
    src = generate_module(
        parse_export(
            _one_action_export(
                {
                    "class": "ItemSplit",
                    "source": "PID-5",
                    "separator": "^",
                    "destinations": ["PID-5.1", "PID-5.2"],
                }
            )
        )[0]
    )
    assert 'split_field(msg, "PID-5", "^", ["PID-5.1", "PID-5.2"])' in src
    ast.parse(src)


def test_an_unpaired_surrogate_is_refused_before_it_reaches_the_file(tmp_path: Path) -> None:
    """A lone surrogate survives json.dumps AND ast.parse, then dies at UTF-8 encode.

    That is the last step, where the traceback blames the file write rather than the export, so the
    value is refused at render time instead. An astral character is the neighbouring case and must
    still work: ``ensure_ascii=False`` keeps it one raw code point instead of splitting it into the
    surrogate pair the default ASCII escaping would emit."""
    lone = json.loads(
        '"\\ud83d"'
    )  # a high surrogate with no low half, exactly as an export carries it
    with pytest.raises(CorepointImportError, match="unpaired surrogate"):
        parse_export(_one_action_export({"class": "ItemReplace", "target": "MSH-6", "value": lone}))

    astral = "\U0001f6f0"  # the same code point, properly paired
    src = generate_module(
        parse_export(
            _one_action_export({"class": "ItemReplace", "target": "MSH-6", "value": astral})
        )[0]
    )
    assert astral in src
    assert "\ud83d" not in src  # never split into surrogates
    (tmp_path / "generated.py").write_text(src, encoding="utf-8")  # the step that used to raise
    ast.parse(src)


def _named_inbound_export(inbound_name: str) -> str:
    """A minimal one-channel export whose ``inbound.name`` is caller-chosen (the untrusted value)."""
    return _one_action_export(
        {"class": "ItemReplace", "target": "MSH-6", "value": "V"},
        inbound_name=inbound_name,
        port=2615,
    )


def _import_and_census(
    inbound_name: str, root: Path, census_base: Path | None = None
) -> tuple[list[Path], list[Path]]:
    """Import an export naming ``inbound_name``, then census EVERY .py under ``census_base``.

    Returns ``(inside_out_dir, outside_out_dir)``. The out dir is nested several levels below
    ``root`` so a traversal escape still lands inside the temp tree and can be seen, rather than
    escaping the census and reading as containment.

    ``census_base`` defaults to ``root`` and exists because that nesting only covers escapes SHALLOW
    ENOUGH to stay under ``root``. A deeper traversal, an absolute path or a drive-letter path lands
    ABOVE it, where an ``rglob`` rooted at ``root`` cannot see it -- and an escape the census cannot
    see reads exactly like containment. Pass a wider base to close that. Found by the adversarial
    pass on BACKLOG #1130."""
    out = root / "a" / "b" / "c" / "out"
    export = root / "export.json"
    export.write_text(_named_inbound_export(inbound_name), encoding="utf-8")
    import_corepoint(export, out)
    found = sorted((census_base or root).rglob("*.py"))
    return (
        [p for p in found if p.is_relative_to(out)],
        [p for p in found if not p.is_relative_to(out)],
    )


def test_a_hostile_inbound_name_cannot_write_outside_the_output_directory(tmp_path: Path) -> None:
    """``inbound.name`` is the one export value that becomes a filesystem path (the module's filename
    stem, and the emitted ``inbound()`` connection name with it), so it is untrusted text reaching a
    write. A traversal name must land inside the output directory and nowhere else."""
    # POSITIVE CONTROL, same census, benign name: the module IS written and the census DOES see it,
    # so the empty escape list on the hostile run below is a containment result, not a blind probe.
    benign_root = tmp_path / "benign"
    benign_root.mkdir()
    benign_inside, benign_outside = _import_and_census("IB_ACME_ADT", benign_root)
    assert benign_inside == [benign_root / "a" / "b" / "c" / "out" / "IB_ACME_ADT.py"]
    assert benign_outside == []

    hostile_root = tmp_path / "hostile"
    hostile_root.mkdir()
    hostile_inside, hostile_outside = _import_and_census("../../../evil", hostile_root)
    assert hostile_outside == []
    # The channel is still imported, under a folded stem: the name is sanitized, never dropped. The
    # exact stem is deliberately not asserted, because that would pin the fold, not the containment.
    assert len(hostile_inside) == 1


@pytest.mark.parametrize(
    "hostile",
    [
        "../../../../../../evil",
        "/etc/cron.d/evil",
        "C:\\Windows\\Temp\\evil",
        "\\\\server\\share\\evil",
        "a/b/evil",
        "..",
    ],
    ids=["deep-traversal", "posix-absolute", "drive-absolute", "unc", "subdir", "bare-dotdot"],
)
def test_no_hostile_inbound_name_escapes_a_census_WIDER_than_the_out_root(
    tmp_path: Path, hostile: str
) -> None:
    """Escape classes the original census could not have seen, so its silence meant nothing.

    The helper nests the out dir three levels under ``root`` so that ``../../../x`` still lands
    inside ``root``. That covers exactly one class. A DEEPER traversal, a POSIX-absolute path, a
    drive-letter path or a UNC path all resolve ABOVE ``root`` -- outside an ``rglob`` rooted there,
    where the escape is invisible and the empty result reads as containment.

    Censusing from ``tmp_path`` instead is what makes the assertion mean anything: it is the widest
    base this test can see, and it contains every target the classes above can reach in-process.

    Mutation: drop the ``_sanitize`` call at ``corepoint_import.py``'s ``module_name`` site.
    MEASURED RED, and it is NOT the failure this docstring first predicted -- recorded exactly
    because the two are easy to confuse. Five of six ids go red; the observed mechanism is
    ``FileNotFoundError`` on the write, because the unsanitized stem names a parent directory the
    importer never created. That still proves the thing under test -- the name reached the
    filesystem path unsanitized -- but it is a WRITE FAILURE, not a non-empty ``outside`` census.
    A reader re-running the mutation and expecting an escape would see an unrelated-looking error
    and distrust the test.

    ``bare-dotdot`` PASSES under the plant and is kept deliberately: ``..`` alone resolves to the out
    dir's parent as a directory rather than a new stem, so it produces no write for the census to
    catch. It is a must-not-trip control -- if it ever starts failing, the fold changed shape."""
    root = tmp_path / "hostile"
    root.mkdir()
    inside, outside = _import_and_census(hostile, root, census_base=tmp_path)
    assert outside == [], f"{hostile!r} wrote outside the out dir: {outside}"
    assert len(inside) == 1, f"{hostile!r} did not produce exactly one module: {inside}"


def test_malformed_export_raises() -> None:
    with pytest.raises(CorepointImportError):
        parse_export("{ not json ")
    with pytest.raises(CorepointImportError):
        parse_export(json.dumps({"channels": []}))  # empty
    with pytest.raises(CorepointImportError):
        parse_export(json.dumps({"channels": [{"name": "X"}]}))  # no inbound
    with pytest.raises(CorepointImportError):
        # ItemCopy missing its required 'destination'
        parse_export(
            json.dumps(
                {
                    "channels": [
                        {
                            "name": "X",
                            "inbound": {"connector": "mllp", "port": 2614},
                            "destinations": [],
                            "handlers": [
                                {"name": "h", "actions": [{"class": "ItemCopy", "source": "PID-5"}]}
                            ],
                        }
                    ]
                }
            )
        )


def test_import_corepoint_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(CorepointImportError):
        import_corepoint(tmp_path / "nope.json", tmp_path / "out")


def test_non_utf8_export_raises_corepoint_import_error(tmp_path: Path) -> None:
    """`UnicodeDecodeError` subclasses `ValueError`, not `OSError` — a non-UTF-8 export must still
    become the clean `CorepointImportError` the function's docstring promises, not a raw traceback."""
    export = tmp_path / "export.json"
    export.write_bytes(b"\xff\xfe not valid utf-8: \x80\x81\xfe")
    with pytest.raises(CorepointImportError, match=re.escape(str(export))):
        import_corepoint(export, tmp_path / "out")


def test_parse_export_converts_a_recursion_error_from_json_loads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`json.loads` also raises `RecursionError` on deeply nested input, and that is a `RuntimeError`
    — not a `ValueError` — so the `except json.JSONDecodeError` arm above never sees it.

    Drives :func:`parse_export` directly, not through the CLI: ``_import`` in ``__main__.py`` already
    catches ``RecursionError`` too, so a CLI-level test would pass for the wrong reason even with this
    conversion missing from :func:`parse_export` itself — exactly what a library caller other than the
    CLI would hit.

    Manufactures the ``RecursionError`` rather than nesting real input deeply enough to trigger one:
    ``json.loads``'s C accelerator does not respect ``sys.getrecursionlimit()``, and the depth where it
    actually raises is both far larger and measured to vary widely by platform/runner — a sibling case
    in ``tests/test_sandbox_codec.py`` (``test_recursion_error_is_not_a_value_error``, BACKLOG #1222)
    recorded a 6x spread between two boxes and a CI runner that never raised at all at 100,000. Real
    nesting is therefore both unreliable as a test trigger and, at extreme depth, a risk of a native
    stack overflow rather than a clean Python exception. This test uses that sibling's own technique,
    adapted: :func:`parse_export`'s ``except`` arm names ``json.JSONDecodeError`` explicitly (the
    codec's does not), so only ``json.loads`` itself is replaced -- swapping the whole ``json``
    reference would leave that name unresolvable and fail for an unrelated reason."""

    def _raise_recursion(*_args: object, **_kwargs: object) -> object:
        raise RecursionError("simulated deep nesting")

    monkeypatch.setattr("messagefoundry_toolkit.corepoint_import.json.loads", _raise_recursion)
    with pytest.raises(CorepointImportError, match="nested too deeply"):
        parse_export('{"channels": []}')


# --- the VALIDATED <Package> XML layer (ADR 0086 §2 amendment, BACKLOG #105) -------------------
#
# Everything below drives the real export shape: the recursive <List> tree, the rich-text markup
# wrapper on @Data, <Block> as a label, @Disabled, and the branch markers carried as plain <Line>s.
# The fixture is hand-authored and synthetic (see its header comment) — no real export is read.


def _package(body: str) -> str:
    """Wrap ``body`` (the statements of one ``<List>``) in a minimal synthetic ``<Package>``."""
    return f'<Package Name="ACME X"><ActionList Name="T"><List>{body}</List></ActionList></Package>'


def _handler_source(body: str) -> str:
    return generate_module(parse_package(_package(body))[0])


def test_strip_markup_recovers_the_verb() -> None:
    """``@Data`` is rich text: without the strip the head token is markup, not a verb (#105)."""
    # What the XML parser hands back for a doubly-escaped, syntax-coloured statement.
    raw = '<span class="kw">ItemCopy</span> %ADT/PID-5.1 &quot;ACME&quot;'
    assert raw.split()[0] != "ItemCopy"  # unstripped, nothing classifies
    assert strip_markup(raw) == 'ItemCopy %ADT/PID-5.1 "ACME"'
    # Order matters: tag-strip first, THEN unescape — otherwise an unescaped ``&lt;`` would turn into
    # a ``<`` that the tag-strip then eats out of the statement itself.
    assert strip_markup("<b>ItemCopy</b> &amp;lt;kept&amp;gt;") == "ItemCopy &lt;kept&gt;"
    assert strip_markup("   <i></i>  ") == ""


# The pattern ``strip_markup`` used before #4036, kept here as the reference its output must match.
_OLD_MARKUP_TAG = re.compile(r"<[^>]+>")


def test_the_tag_strip_matches_the_old_regex_on_every_short_string() -> None:
    """Exhaustive over ``<``, ``>``, a letter and a newline up to length 8: same output as the regex."""
    for length in range(9):
        for chars in product("<>a\n", repeat=length):
            data = "".join(chars)
            assert _strip_tags(data) == _OLD_MARKUP_TAG.sub("", data), repr(data)


# 8x the input: a linear scan grows about 8x per call, the old ones about 64x (#4036). The controls
# run at the smaller lengths, which keep that separation at a fraction of the quadratic cost.
_GROWTH_LENGTHS = (2048, 16384)
_CONTROL_LENGTHS = (512, 4096)
_MAX_GROWTH = 24.0


def _reading(
    call: Callable[[str], object],
    unit: str,
    lengths: tuple[int, int],
    *,
    done: Callable[[float], bool],
) -> float:
    """A growth reading over ``unit`` runs of ``lengths``, taken again up to three times, with GC off,
    until ``done`` holds, so one preemption on a loaded runner cannot fake a curve or hide one."""
    short, long = (unit * n for n in lengths)
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(3):
            growth = _growth_between(call, short, long, rounds=5)
            if done(growth):
                break
    finally:
        if was_enabled:
            gc.enable()
    return growth


def _assert_linear_with_control(
    old: Callable[[str], object], new: Callable[[str], object], unit: str
) -> None:
    """The old code runs first as the positive control, so a box that cannot see the difference
    reds the test instead of passing it."""
    control = _reading(old, unit, _CONTROL_LENGTHS, done=lambda g: g > _MAX_GROWTH)
    assert control > _MAX_GROWTH, (
        f"the old code grew only {control:.1f}x across {_CONTROL_LENGTHS}, under {_MAX_GROWTH}x, "
        "so this box or probe cannot tell; fix the fixture, do not raise the bar"
    )
    growth = _reading(new, unit, _GROWTH_LENGTHS, done=lambda g: g < _MAX_GROWTH)
    assert growth < _MAX_GROWTH, f"grew {growth:.1f}x across {_GROWTH_LENGTHS} on {unit!r} runs"


@pytest.mark.parametrize("unit", ["<", "<a", "<\n"])
def test_the_markup_strip_is_linear_on_unclosed_tags(unit: str) -> None:
    """#4036: a run of ``<`` with no closing ``>`` made the regex retry from every ``<``."""
    _assert_linear_with_control(lambda text: _OLD_MARKUP_TAG.sub("", text), strip_markup, unit)


def _old_parse_roles(data: str) -> tuple[RoleToken, ...]:
    """``parse_roles`` before #4036, which searched for both span kinds on every pass."""
    tokens: list[RoleToken] = []
    stack: list[str] = []
    saw_span = False
    pos = 0

    def flush(upto: int) -> None:
        run = strip_markup(data[pos:upto])
        if run:
            cls = stack[-1] if stack else ""
            tokens.append(RoleToken(_ROLE_BY_CLASS.get(cls, "text") if cls else "text", run, cls))

    while pos < len(data):
        opening = _SPAN_OPEN.search(data, pos)
        closing = _SPAN_CLOSE.search(data, pos)
        if opening is None and closing is None:
            break
        if closing is None or (opening is not None and opening.start() < closing.start()):
            assert opening is not None
            flush(opening.start())
            stack.append(opening.group(1).lower())
            saw_span = True
            pos = opening.end()
        else:
            flush(closing.start())
            if stack:
                stack.pop()
            pos = closing.end()
    if not saw_span:
        return ()
    flush(len(data))
    return tuple(tokens)


_ROLE_FRAGMENTS = (
    "<span class='path'>",
    '<span class="Keyword">',
    "<span  class='detail' >",
    "</span>",
    "</span >",
    "x",
    " to ",
    "<",
    ">",
    "<b>",
    "&amp;lt;",
)


def test_parse_roles_matches_its_old_scan_on_random_markup() -> None:
    rng = random.Random(4036)
    for _ in range(3000):
        data = "".join(rng.choice(_ROLE_FRAGMENTS) for _ in range(rng.randrange(13)))
        assert parse_roles(data) == _old_parse_roles(data), repr(data)


@pytest.mark.parametrize("unit", ["</span>", "<span class='a'>"])
def test_parse_roles_is_linear_on_a_run_of_one_span_kind(unit: str) -> None:
    """#4036: with only one span kind present, the other kind's search scanned to the end on
    every pass."""
    _assert_linear_with_control(_old_parse_roles, parse_roles, unit)


def test_the_fixtures_flat_writes_reach_the_vocabulary() -> None:
    """Every flat field write in the fixture reaches the vocabulary. They are written to take the
    flat reading (ADR 0086 §2(b″), BACKLOG #5556), and the strip itself is pinned by
    :func:`test_strip_markup_recovers_the_verb`."""
    src = _package_source()
    assert 'copy_field(msg, "PID-5.1", "NK1-2.1")' in src
    assert 'set_field(msg, "MSH-6", "ACME")' in src  # ItemCopy from a literal == set
    assert 'set_field(msg, "PID-19", "")' in src  # ItemClear == set empty
    assert 'append_to_field(msg, "MSH-3", "_IMPORTED")' in src


def test_tokenize_keeps_literals_conditions_and_options_whole() -> None:
    assert tokenize_statement('If (%ADT/PID-8 = "M F")') == ["If", '(%ADT/PID-8 = "M F")']
    assert tokenize_statement('ItemCopy "a b" %ADT/MSH-6') == ["ItemCopy", '"a b"', "%ADT/MSH-6"]
    assert tokenize_statement("MsgSend $out [OB A]") == ["MsgSend", "$out", "[OB A]"]
    assert tokenize_statement("If (a (b) c)") == ["If", "(a (b) c)"]  # nested parens survive
    assert tokenize_statement("   ") == []


def test_block_becomes_a_comment_never_an_action() -> None:
    """A ``<Block>`` is a section LABEL: a comment whose body stays inline, never a step (#105)."""
    steps = parse_package(_acme_package())[0].handlers[0].steps
    block = steps[0]
    assert isinstance(block, Control)
    assert (block.kind, block.source_verb, block.detail) == ("block", "Block", "Patient identity")
    # Its body is emitted, at the SAME indentation — the label adds no nesting and no call.
    src = _package_source()
    assert "    # Corepoint Block: Patient identity\n" in src
    assert '    copy_field(msg, "PID-5.1", "NK1-2.1")\n' in src
    # An operator's @Comment rides along beside the step it annotates.
    assert "# Corepoint Comment: family name to next-of-kin" in src


def test_unmapped_verb_emits_a_todo_marker_and_is_counted(tmp_path: Path) -> None:
    """An unmapped verb is never silently dropped — TODO marker naming the target, counted (AC-2).

    The marker is all it emits: no ``msg.set`` passthrough, on this layer or any other (#1681)."""
    src = _package_source()
    assert "# TODO: Corepoint ItemCustomScript — hand-finish" in src
    assert "intended target OBX-5" in src
    assert "msg.field(" not in src
    # Message-lifecycle / logging verbs have no honest vocabulary equivalent either.
    assert "# TODO: Corepoint MsgParse — hand-finish" in src
    assert "# TODO: Corepoint EnvLogText — hand-finish" in src

    result = import_corepoint(FIXTURES / "acme_adt_package.xml", tmp_path)
    classes = result.channels[0].unmapped_classes
    # The first action-list's unmapped verbs come first, in order.
    assert classes[:3] == ("MsgParse", "EnvLogText", "ItemCustomScript")
    assert result.total_unmapped == len(classes)


def test_a_path_that_does_not_resolve_is_never_guessed() -> None:
    """A ``$variable`` / non-HL7 tree path degrades to a TODO — a wrong path is worse than a marker."""
    src = _handler_source(
        '<Line Data="ItemCopy $scratch %ADT/PID-3.1"/>'
        '<Line Data="ItemCopy %ADT/Patient/FamilyName %ADT/NK1-2.1"/>'
    )
    assert src.count("# TODO: Corepoint ItemCopy — hand-finish") == 2
    assert "copy_field(" not in src
    # The recoverable half of each statement rides across in the marker TEXT — never as a live write.
    assert "intended target PID-3.1" in src
    assert "intended target NK1-2.1" in src
    assert "msg.field(" not in src
    assert "msg.set(" not in src


def test_disabled_element_is_preserved_as_comment_not_live_code(tmp_path: Path) -> None:
    """``@Disabled`` never emits live code, and its whole subtree stays visible + counted (#105)."""
    src = _package_source()
    assert "# DISABLED in Corepoint (@Disabled)" in src
    assert "#   Block: Legacy address rewrite" in src
    # The disabled subtree's statements are listed in the comment block...
    assert "ItemCopy -> copy_field" in src
    assert "ItemClear -> set_field" in src
    # ...and NONE of them is emitted as a live call.
    assert 'copy_field(msg, "PID-11.1", "PID-11.3")' not in src
    assert 'set_field(msg, "PID-11.4", "")' not in src

    result = import_corepoint(FIXTURES / "acme_adt_package.xml", tmp_path)
    assert result.total_disabled == 1
    assert result.to_json()["channels"][0]["disabled"] == 1
    # A disabled step is neither claimed as shipped nor silently lost: the two statements inside
    # the disabled <Block> are counted as `disabled`, never as unmapped work still to do.
    assert result.channels[0].disabled == 1


def test_a_disabled_send_is_not_resurrected_as_a_trailing_send() -> None:
    """The subtle failure mode of ``@Disabled``: a handler with destinations but no *inline* send
    falls back to a trailing ``return Send(...)``, so collecting a disabled ``MsgSend``'s destination
    would switch a disabled send back on."""
    src = _handler_source('<Line Disabled="1" Data="MsgSend $out [OB_ACME_ADT]"/>')
    assert "Send(" not in src.split("@handler")[-1]
    assert "outbound(" not in src
    assert "return None  # TODO: Corepoint export named no destination" in src
    assert "# DISABLED in Corepoint (@Disabled)" in src


def test_a_hostile_destination_name_cannot_become_a_traversal_path() -> None:
    """A destination name is untrusted export text — it must not ride raw into the wiring."""
    src = _handler_source('<Line Data="MsgSend $out [../../etc/passwd]"/>')
    assert "../.." not in src
    # ONE sanitized name, used identically as the connection id, the Send target and the directory.
    assert 'sends.append(Send("etc_passwd", msg.copy()))' in src
    assert 'outbound("etc_passwd", File(directory="./corepoint-import/IB_ACME_X/etc_passwd")' in src


def test_nested_control_flow_round_trips() -> None:
    """If/ElseIf/Else, ForEach+LoopExit, Try/Catch and Call keep their shape through parse → codegen."""
    steps = parse_package(_acme_package())[0].handlers[0].steps
    kinds = [s.kind if isinstance(s, Control) else type(s).__name__ for s in steps]
    assert kinds == ["block", "for", "if", "try", "call", "disabled", "UnmappedAction", "send"]

    loop = steps[1]
    conditional = steps[2]
    attempt = steps[3]
    assert isinstance(loop, Control) and isinstance(conditional, Control)
    assert isinstance(attempt, Control)
    # The branch markers carried as plain <Line>s inside the construct became real branches.
    assert [b.kind for b in conditional.branches] == ["elif", "else"]
    assert conditional.detail == '(%ADT/PID-8 = "M")'
    assert [b.kind for b in attempt.branches] == ["except"]
    assert isinstance(loop.body[-1], Control) and loop.body[-1].kind == "break"

    src = _package_source()
    assert "    for _item in []:  # TODO: Corepoint ForEach" in src
    assert "        break  # Corepoint LoopExit" in src
    assert '    if False:  # TODO: Corepoint If condition — hand-finish: (%ADT/PID-8 = "M")' in src
    assert "    elif False:  # TODO: Corepoint ElseIf" in src
    # The fallback is rendered ``elif False:``, NOT ``else:`` — see
    # test_else_under_a_dead_condition_is_not_emitted_as_a_live_branch.
    assert "    elif False:  # TODO: Corepoint Else" in src
    assert "    else:" not in src
    assert "    try:" in src
    assert "    except Exception:  # TODO: Corepoint Catch" in src
    # A <Call> inlines the called list under a provenance comment (no invented helper function).
    assert "# Corepoint ActionListCall (called list inlined)" in src
    assert '    copy_field(msg, "PID-3.1", "PID-2.1")' in src


def test_conditions_are_dead_placeholders_never_guessed() -> None:
    """A Corepoint condition is not Python: every branch is inert until a human writes the test."""
    src = _package_source()
    tree = ast.parse(src)
    tests = [
        node.test for node in ast.walk(tree) if isinstance(node, ast.If | ast.While)
    ]  # every emitted branch/loop condition
    assert tests, "the fixture exercises conditionals"
    assert all(isinstance(t, ast.Constant) and t.value is False for t in tests)


def test_loop_exit_outside_a_loop_degrades_to_a_marker() -> None:
    """A stray ``LoopExit`` must not emit a bare ``break`` — that would not even parse."""
    src = _handler_source('<Line Data="LoopExit"/>')
    assert "# TODO: Corepoint LoopExit outside a loop" in src
    assert "\n    break" not in src
    ast.parse(src)


# --- a LoopExit is counted the way it is rendered (BACKLOG #1860) --------------------------------

_CLEAR = '<Line Data="ItemClear %ADT/PID-19"/>'
_LOOP_EXIT = '<Line Data="LoopExit"/>'


def test_loop_exit_outside_a_loop_is_counted_unmapped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The render marks a ``LoopExit`` outside a loop, so the summary may not count it shipped."""
    body = _CLEAR + _LOOP_EXIT
    assert _count_steps(_handler_steps(body), in_loop=False) == (1, ["LoopExit"], 0)

    # The control: inside a loop the render emits a real ``break``, and the count stays mapped.
    loop = f"<Foreach>{_CLEAR}{_LOOP_EXIT}</Foreach>"
    assert "        break  # Corepoint LoopExit" in _handler_source(loop)
    assert _count_steps(_handler_steps(loop), in_loop=False) == (3, [], 0)

    # The line a migrator reads: the stub is reported, not hidden under "0 left as TODO stubs".
    from messagefoundry_toolkit.__main__ import main

    export = tmp_path / "loop_exit.xml"
    export.write_text(_package(body), encoding="utf-8")
    assert main(["import", "corepoint", str(export), "--out", str(tmp_path / "out")]) == 0
    printed = capsys.readouterr().out
    assert "(1 action(s) mapped, 1 left as TODO stubs):" in printed
    assert "1 unmapped: LoopExit" in printed


def test_loop_exit_count_follows_the_loop_context_through_nesting() -> None:
    """A conditional passes its caller's loop context down; only a loop body is inside a loop."""
    in_loop = f'<Foreach><If Data="If (a)">{_LOOP_EXIT}</If></Foreach>'
    assert "            break  # Corepoint LoopExit" in _handler_source(in_loop)
    assert _count_steps(_handler_steps(in_loop), in_loop=False) == (3, [], 0)

    no_loop = f'<If Data="If (a)">{_LOOP_EXIT}</If>'
    assert "# TODO: Corepoint LoopExit outside a loop" in _handler_source(no_loop)
    assert _count_steps(_handler_steps(no_loop), in_loop=False) == (1, ["LoopExit"], 0)


def test_loop_exit_in_a_stray_branch_of_a_loop_is_counted_unmapped() -> None:
    """A loop's stray branch is inlined OUTSIDE the loop, so its ``LoopExit`` is a marker there."""
    body = f'<Foreach>{_CLEAR}<Line Data="Catch"/>{_LOOP_EXIT}</Foreach>'
    src = _handler_source(body)
    assert "# TODO: Corepoint LoopExit outside a loop" in src
    assert "break" not in src
    assert _count_steps(_handler_steps(body), in_loop=False) == (2, ["LoopExit", "Catch"], 0)


def test_loop_exit_marker_says_hand_finish_once() -> None:
    """The marker carries the house ``_hint`` tail, not a doubled one."""
    src = _handler_source('<Line Data="LoopExit early"/>')
    assert "# TODO: Corepoint LoopExit outside a loop — hand-finish: LoopExit early\n" in src


def test_try_without_catch_reraises_rather_than_swallowing() -> None:
    src = _handler_source('<Try><List><Line Data="ItemClear %ADT/PID-19"/></List></Try>')
    assert "except Exception:  # TODO: Corepoint Try with no Catch" in src
    assert "        raise" in src
    ast.parse(src)


# --- a branch marker its container cannot continue (BACKLOG #1854) -----------------------------
#
# Why a ``Try`` can end up holding an ``Else`` at all is stated once, in ``_stray_branches``.


def _handler_steps(body: str) -> tuple[Step, ...]:
    """The parsed step tree of the one handler in a minimal synthetic ``<Package>``."""
    return parse_package(_package(body))[0].handlers[0].steps


_STRAY_ELSE_UNDER_TRY = (
    "<Try>"
    '<Line Data="ItemClear %ADT/PID-19"/>'
    '<Line Data="Catch"/>'
    '<Line Data="ItemClear %ADT/PID-20"/>'
    '<Line Data="Else"/>'
    '<Line Data="ItemClear %ADT/PID-21"/>'
    "</Try>"
)


def test_a_stray_branch_under_try_keeps_its_body(tmp_path: Path) -> None:
    """An ``Else`` a ``Try`` cannot continue keeps its body and is flagged, never dropped (#1854)."""
    src = _handler_source(_STRAY_ELSE_UNDER_TRY)
    # The Catch still renders as a real ``except``; what the Try cannot continue degrades to a marker.
    # The tail is the house ``_hint`` wording, pinned whole so the two markers cannot drift apart.
    assert "    except Exception:  # TODO: Corepoint Catch — hand-finish\n" in src
    assert "# TODO: Corepoint Else cannot continue a Corepoint Try" in src
    # The dropped half. Its scope is unknowable, so the body rides inline under the marker.
    assert 'set_field(msg, "PID-21", "")' in src
    ast.parse(src)

    # And the summary must not claim the branch itself shipped: a marker-only element is unmapped,
    # exactly as ``exit`` and ``unknown`` are, while its body statements keep counting on normally.
    assert _count_steps(_handler_steps(_STRAY_ELSE_UNDER_TRY), in_loop=False) == (5, ["Else"], 0)

    # The same accounting through the public entry point the CLI prints.
    export = tmp_path / "stray.xml"
    export.write_text(_package(_STRAY_ELSE_UNDER_TRY), encoding="utf-8")
    result = import_corepoint(export, tmp_path / "out")
    assert result.total_mapped == 5
    assert result.channels[0].unmapped_classes == ("Else",)


def test_a_stray_branch_under_a_loop_keeps_its_body() -> None:
    """A loop render reads no branches at all, so an adopted marker took its body with it (#1854)."""
    body = (
        "<Foreach>"
        '<Line Data="ItemClear %ADT/PID-19"/>'
        '<Line Data="Catch"/>'
        '<Line Data="ItemClear %ADT/PID-21"/>'
        "</Foreach>"
    )
    src = _handler_source(body)
    assert "    for _item in []:  # TODO: Corepoint Foreach" in src
    assert "# TODO: Corepoint Catch cannot continue a Corepoint Foreach" in src
    assert 'set_field(msg, "PID-21", "")' in src
    ast.parse(src)
    assert _count_steps(_handler_steps(body), in_loop=False) == (3, ["Catch"], 0)

    # ``while`` reads its branches through the same render path.
    loop = body.replace("Foreach", "Loop")
    loop_src = _handler_source(loop)
    assert "    while False:  # TODO: Corepoint Loop" in loop_src
    assert "# TODO: Corepoint Catch cannot continue a Corepoint Loop" in loop_src
    assert '    set_field(msg, "PID-21", "")' in loop_src
    ast.parse(loop_src)
    assert _count_steps(_handler_steps(loop), in_loop=False) == (3, ["Catch"], 0)


def test_a_stray_branch_body_is_live_code_outside_the_loop_it_was_adopted_by() -> None:
    """The inlined body lands OUTSIDE the ``for`` block, and it is real code, not a comment (#1854).

    Two things ride on the indentation. A ``LoopExit`` there is no longer inside a Python loop, so a
    bare ``break`` would not even parse; and a ``MsgSend`` there must still reach the handler's
    ``sends`` list, or the emitted call would dangle."""
    src = _handler_source(
        "<Foreach>"
        '<Line Data="ItemClear %ADT/PID-19"/>'
        '<Line Data="Catch"/>'
        '<Line Data="LoopExit"/>'
        '<Line Data="MsgSend $out [OB_ACME_ADT]"/>'
        "</Foreach>"
    )
    assert "# TODO: Corepoint LoopExit outside a loop" in src
    assert "break" not in src
    assert "    sends = []" in src
    assert '    sends.append(Send("OB_ACME_ADT", msg.copy()))' in src
    ast.parse(src)

    # And nested, where an enclosing loop WOULD make a ``break`` parse. It must still not be emitted:
    # it would bind the outer loop, silently changing which loop the export meant to exit.
    nested = _handler_source(
        '<Foreach Data="ForEach %ADT/PID-3(*)"><List>'
        "<Foreach>"
        '<Line Data="Catch"/>'
        '<Line Data="LoopExit"/>'
        '<Line Data="ItemClear %ADT/PID-5"/>'
        "</Foreach>"
        "</List></Foreach>"
    )
    assert "# TODO: Corepoint LoopExit outside a loop" in nested
    assert "break" not in nested
    # The statement after the LoopExit is still emitted, and is not left unreachable behind a break.
    assert 'set_field(msg, "PID-5", "")' in nested
    ast.parse(nested)


def test_a_branch_marker_with_no_construct_is_counted_unmapped() -> None:
    """An orphaned marker emits a TODO over a dead placeholder, so it may not be counted mapped
    (#1854, #2685).

    ``else``/``elif``/``except``/``match`` are all in ``_MAPPED_CONTROL_KINDS`` -- they name real
    Python control flow when a construct adopts them. Standing alone there is no construct to
    continue, the render degrades to a marker, and the count has to follow the render. The
    statement after a bare marker at the handler's own level renders where main renders it, a
    limit ADR 0086 §2(c.2) records."""
    body = '<Line Data="Else"/><Line Data="ItemClear %ADT/PID-21"/>'
    src = _handler_source(body)
    assert "    if False:  # TODO: Corepoint Else with no enclosing construct" in src
    assert '\n    set_field(msg, "PID-21", "")' in src
    assert _count_steps(_handler_steps(body), in_loop=False) == (1, ["Else"], 0)


def test_a_stray_branch_under_a_conditional_keeps_its_scope() -> None:
    """The ``If``/``ChooseFrom`` render iterates EVERY branch, so it drops nothing (#1854).

    A stray ``Catch`` there is a mislabelled arm, not an accept-and-drop: the body is emitted, the
    scope is preserved, and the arm stays dead like every other. That is real control flow, so it
    counts mapped -- pinned here so the Try/loop fix above is not mistaken for a licence to degrade
    a render that was never losing anything."""
    body = (
        '<If Data="If (a)">'
        '<Line Data="ItemClear %ADT/PID-19"/>'
        '<Line Data="Catch"/>'
        '<Line Data="ItemClear %ADT/PID-21"/>'
        "</If>"
    )
    src = _handler_source(body)
    assert "    if False:  # TODO: Corepoint If condition" in src
    assert "    elif False:  # TODO: Corepoint Catch" in src
    assert '        set_field(msg, "PID-21", "")' in src
    ast.parse(src)
    assert _count_steps(_handler_steps(body), in_loop=False) == (4, [], 0)

    # Same for a ``ChooseFrom``: its ``Matching`` arms and a stray marker alike become real arms.
    case = (
        '<Line Data="ChooseFrom"><List>'
        '<Line Data="ItemClear %ADT/PID-19"/>'
        '<Line Data="Matching (a)"/>'
        '<Line Data="ItemClear %ADT/PID-20"/>'
        '<Line Data="Catch"/>'
        '<Line Data="ItemClear %ADT/PID-21"/>'
        "</List></Line>"
    )
    case_src = _handler_source(case)
    assert "    if False:  # TODO: Corepoint Matching" in case_src
    assert "    elif False:  # TODO: Corepoint Catch" in case_src
    assert _count_steps(_handler_steps(case), in_loop=False) == (6, [], 0)


def test_exit_verbs_are_flagged_never_flattened() -> None:
    """``Returns``/``ActionListExit`` have no faithful form — a marker, not a silent drop or a
    ``return`` that would swallow the handler's Sends."""
    src = _handler_source('<Line Data="Returns"/><Line Data="ActionListExit"/>')
    assert "# TODO: Corepoint Returns (ends this list)" in src
    assert "# TODO: Corepoint ActionListExit (ends this list)" in src
    assert "\n    return None" in src  # the handler's own return, not the export's


def test_msgsend_becomes_an_inline_send_and_a_placeholder_outbound() -> None:
    """A ``MsgSend`` sends where the export put it — flattening it to a trailing Send would turn a
    conditional send into an unconditional one."""
    src = _handler_source(
        '<If Data="If (%ADT/PID-8 = &quot;M&quot;)">'
        '<List><Line Data="MsgSend $out [OB_ACME_ADT]"/></List></If>'
    )
    assert "    sends = []" in src
    assert '        sends.append(Send("OB_ACME_ADT", msg.copy()))' in src
    assert "    return sends" in src
    # The destination is declared, as an inert placeholder (the export's connection config is not
    # modelled), so the emitted Send never dangles.
    assert 'outbound("OB_ACME_ADT", File(directory=' in src
    assert "deployed=False)" in src


@pytest.mark.parametrize("snapshot", [False, True], ids=["snapshot-off", "snapshot-on"])
def test_a_step1_send_of_msg_is_not_changed_by_a_later_write(
    tmp_path: Path, snapshot: bool
) -> None:
    """BACKLOG #5823: the step 1 path appended a ``Send`` holding ``msg`` itself and then wrote to
    ``msg``, so with ``[pipeline].snapshot_on_send`` off, or on a direct call, the message already
    sent changed. The send now carries ``msg.copy()``, whatever the setting. Only the snapshot-off
    arm fails on the old render when executed; the snapshot-on arm pins the rendered text."""
    from messagefoundry.config.send_snapshot import activated

    body = _role_send("input-handle", "%ADT", "OB_IN") + '<Line Data="ItemClear %ADT/PID-3"/>'
    with activated(snapshot):
        result, inbound = _run_with(tmp_path, body)
    assert isinstance(result, list) and len(result) == 1
    sent = result[0].message
    assert sent is not inbound
    assert sent.field("PID-3") == "123"
    assert not inbound.field("PID-3")  # the write landed on the input
    src = _handler_body(_handler_source(body))
    assert '    sends.append(Send("OB_IN", msg.copy()))  # Corepoint MsgSend' in src
    assert '    set_field(msg, "PID-3", "")' in src  # the step 1 path: the write is mapped


@pytest.mark.parametrize(
    ("edit", "offset"),
    [
        ({"op": "delete_row"}, 0),
        ({"op": "move_row", "direction": "down"}, 0),
        ({"op": "move_row", "direction": "up"}, 1),
    ],
    ids=["delete-the-send", "move-the-send", "move-a-write-across-it"],
)
def test_a_step1_send_row_is_untyped_so_a_typed_only_edit_on_it_is_refused(
    edit: dict[str, Any], offset: int
) -> None:
    """BACKLOG #5823 changed what the Steps view may edit, and this pins the change. The lens's typed-only
    check types ``Send(<dest>, msg)`` and not ``Send(<dest>, msg.copy())``, though it projects
    both as the same send row. So an imported step 1 send row is
    untyped in typed-only mode, and a typed-only move or delete on or across it is refused: it fails
    closed. Typing the copy form widens ADR 0076 G.6's typed set, which needs its own ruling. The
    controls: the same edit applies outside typed-only mode, and in typed-only mode on the bare
    ``msg`` render the import made before #5823; and a typed-only edit that crosses no send still
    applies."""
    from messagefoundry_toolkit.lens import LensRewriteError, rewrite_source

    clear = '<Line Data="ItemClear %ADT/PID-3"/><Line Data="ItemClear %ADT/PID-4"/>'
    src = _handler_source(_role_send("input-handle", "%ADT", "OB_IN") + clear)
    lines = src.splitlines()
    send = 1 + next(i for i, line in enumerate(lines) if "sends.append" in line)
    assert lines[send - 1].endswith('Send("OB_IN", msg.copy()))  # Corepoint MsgSend')
    assert lines[send].strip() == 'set_field(msg, "PID-3", "")'
    spec = edit | {"line_start": send + offset, "line_end": send + offset}
    with pytest.raises(LensRewriteError, match="does not show as typed steps") as info:
        rewrite_source(src, spec, typed_only=True)
    assert info.value.code == "refused"
    assert rewrite_source(src, spec) != src
    bare = src.replace("msg.copy()", "msg")
    assert rewrite_source(bare, spec, typed_only=True) != bare
    # Two writes below the send swap: nothing untyped is crossed.
    swap = {"op": "move_row", "direction": "up", "line_start": send + 2, "line_end": send + 2}
    assert rewrite_source(src, swap, typed_only=True) != src


def test_msgsend_without_a_recoverable_destination_is_a_marker() -> None:
    src = _handler_source('<Line Data="MsgSend $out"/>')
    assert "# TODO: Corepoint MsgSend — hand-finish: no destination named" in src
    assert "Send(" not in src.split('"""')[-1]


# --- a MsgSend of a handle that is not msg (BACKLOG #313, step 1) -------------------------------
#
# A Handler has one ``msg``: the inbound message. A role-parsed ``MsgSend`` that names another handle
# used to render ``Send(dest, msg)`` and so deliver the unmodified input in place of the message
# Corepoint built. It now raises at the send site. All fixtures here are synthetic.


def _span(cls: str, text: str) -> str:
    return f"<span class='{cls}'>{text}</span>"


def _role_line(data: str) -> str:
    """A ``<Line>`` whose ``@Data`` carries role markup, escaped as the export writes it."""
    escaped = data.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # XML attribute normalisation turns a raw newline into a space, so it rides as a character reference.
    escaped = escaped.replace('"', "&quot;").replace("\n", "&#10;")
    return f'<Line Data="{escaped}"/>'


_WRITE_INPUT = _role_line(
    _span("keyword", "ItemCopy")
    + " "
    + _span("literal", '"X"')
    + " to "
    + _span("input-handle", "%ADT")
    + _span("path", "/MSH-6")
)


def _send_markup(handle_class: str, handle: str, dest: str) -> str:
    """A role-marked ``MsgSend <handle> to connection "<dest>"``, as markup before escaping."""
    literal = _span("literal", '"' + dest + '"')
    return (
        _span("keyword", "MsgSend")
        + " "
        + _span(handle_class, handle)
        + " to connection "
        + literal
    )


def _role_send(handle_class: str, handle: str, dest: str) -> str:
    return _role_line(_send_markup(handle_class, handle, dest))


def _handler_body(src: str) -> str:
    return src.split("@handler")[-1]


def test_a_msgsend_of_the_subject_handle_still_sends() -> None:
    """The control arm: the input handle IS msg, so its send renders exactly as before."""
    src = _handler_source(_WRITE_INPUT + _role_send("input-handle", "%ADT", "OB_IN"))
    body = _handler_body(src)
    assert 'set_field(msg, "MSH-6", "X")' in body  # the subject resolved, so the write mapped
    assert '    sends.append(Send("OB_IN", msg))  # Corepoint MsgSend' in body
    assert "raise NotImplementedError" not in body


def test_a_msgsend_of_a_non_subject_handle_fails_loudly_and_sends_nothing() -> None:
    """A send of another handle raises at the send site. It must not send msg, must not filter
    silently, and must not gain a trailing unconditional ``Send``."""
    src = _handler_source(_WRITE_INPUT + _role_send("other-handle", "%OUT", "OB_ACME"))
    body = _handler_body(src)
    assert "Send(" not in body  # no Send of msg anywhere: not inline, not trailing
    assert "    sends = []" in body and body.rstrip().endswith("return sends")
    assert "return None" not in body  # not a silent filter
    assert (
        '    raise NotImplementedError("Corepoint import: MsgSend to OB_ACME: MsgSend delivers %OUT, '
        "which at this point holds no message this import can identify" in body
    )
    assert "# TODO: Corepoint MsgSend to OB_ACME — hand-finish: MsgSend delivers %OUT" in body
    # The destination stays declared, so the hand-finisher has somewhere to send the right message.
    assert 'outbound("OB_ACME", File(directory=' in src


def test_a_non_subject_send_raises_when_the_handler_runs(tmp_path: Path) -> None:
    """The refusal is a runtime ERROR (dead-letter), not only a comment: calling the loaded handler
    raises, where the old render returned a Send of the unmodified input."""
    with pytest.raises(NotImplementedError, match="MsgSend delivers %OUT"):
        _run_handler(tmp_path, _role_send("other-handle", "%OUT", "OB_ACME"))


def test_a_subject_send_returns_a_send_when_the_handler_runs(tmp_path: Path) -> None:
    """The control arm for the runtime test: the same harness returns a Send for the input handle."""
    result = _run_handler(tmp_path, _role_send("input-handle", "%ADT", "OB_IN"))
    assert isinstance(result, list) and len(result) == 1


def test_a_non_subject_send_is_counted_unmapped(tmp_path: Path) -> None:
    """The count-and-log summary must not report the refused send as shipped."""
    export = tmp_path / "pkg.xml"
    export.write_text(_package(_role_send("other-handle", "%OUT", "OB_ACME")), encoding="utf-8")
    summary = import_corepoint(export, tmp_path / "out").to_json()
    assert summary["total_mapped"] == 0
    assert summary["total_unmapped"] == 1


def test_a_send_with_no_single_input_handle_is_refused() -> None:
    """With no input handle at all, no handle is known to be msg, so the send is refused too."""
    body = _handler_body(_handler_source(_role_send("other-handle", "%OUT", "OB_ACME")))
    assert "Send(" not in body
    assert "holds no message this import can identify" in body
    assert "raise NotImplementedError" in body


def test_a_mixed_list_refuses_only_the_non_subject_send() -> None:
    """One list sending both handles: the input send stays live, the other one raises. The list is
    fully understood, so the write to the input maps onto msg (BACKLOG #313 step 2)."""
    src = _handler_source(
        _WRITE_INPUT
        + _role_send("input-handle", "%ADT", "OB_IN")
        + _role_send("other-handle", "%OUT", "OB_ACME")
    )
    body = _handler_body(src)
    assert '    sends.append(Send("OB_IN", msg))' in body
    assert 'Send("OB_ACME"' not in body
    assert "raise NotImplementedError" in body
    assert 'set_field(msg, "MSH-6", "X")' in body


def test_a_conditional_non_subject_send_raises_inside_its_branch() -> None:
    """The raise sits where the send was, so a conditional send stays conditional."""
    src = _handler_source(
        '<If Data="If (%ADT/PID-8 = &quot;M&quot;)"><List>'
        + _role_send("other-handle", "%OUT", "OB_ACME")
        + "</List></If>"
    )
    body = _handler_body(src)
    assert "    if False:  # TODO: Corepoint If condition" in body
    assert "        raise NotImplementedError(" in body
    assert "Send(" not in body
    assert body.rstrip().endswith("return sends")


def test_a_hostile_handle_name_cannot_escape_the_raise_or_its_comment() -> None:
    """The handle is untrusted export text: it rides into a string literal and a comment, flattened
    and elided, so neither a newline nor a huge span reaches the module or the stored error."""
    src = _handler_source(_role_send("other-handle", '%O"UT)\nimport os', "OB_ACME"))
    compile(src, "generated.py", "exec")
    assert "\nimport os" not in src
    # Positive control: the handle did reach the render, flattened, with its quote escaped.
    assert (
        'raise NotImplementedError("Corepoint import: MsgSend to OB_ACME: MsgSend delivers %O\\"UT) '
        "import os" in src
    )
    long_src = _handler_source(_role_send("other-handle", "%" + "X" * 5000, "OB_ACME"))
    raise_line = next(ln for ln in long_src.splitlines() if "raise NotImplementedError" in ln)
    assert len(raise_line) < 400


# --- markup the role layer did not read (BACKLOG #5556) -----------------------------------------
#
# A ``<Line>`` whose ``@Data`` is rich text the role layer reads no span in fell back to the flat
# reading, which has no handle gate and no write gate: a send of another handle rendered as
# ``Send(dest, msg)``, a write to another handle as a write to ``msg``, and the handle scan skipped
# both. Now its send is refused, its write is not mapped, and the scan counts both. Which @Data
# still takes the flat reading is stated once, in ADR 0086 §2(b″). All fixtures synthetic.


def _upper(data: str) -> str:
    """The same markup with its tag and attribute names in upper case, as HTML allows."""
    return data.replace("<span class=", "<SPAN CLASS=").replace("</span>", "</SPAN>")


def _upper_send(handle_class: str, handle: str, dest: str) -> str:
    return _role_line(_upper(_send_markup(handle_class, handle, dest)))


_UPPER_WRITE_OUT = _role_line(
    _upper(
        _span("keyword", "ItemClear")
        + " "
        + _span("other-handle", "%OUT")
        + _span("path", "/PID-19")
    )
)


def test_a_send_in_upper_case_markup_of_another_handle_is_refused() -> None:
    """Upper-case span markup is span markup: the send of ``%OUT`` is refused, never sent as msg."""
    body = _handler_body(_handler_source(_upper_send("other-handle", "%OUT", "OB_ACME")))
    assert "Send(" not in body
    assert (
        'raise NotImplementedError("Corepoint import: MsgSend to OB_ACME: MsgSend delivers %OUT'
        in body
    )


def test_a_write_in_upper_case_markup_to_another_handle_is_not_mapped_onto_msg() -> None:
    """The write gate applies too: a clear of ``%OUT`` is not a clear of ``msg``."""
    body = _handler_body(_handler_source(_UPPER_WRITE_OUT))
    assert "set_field(msg" not in body
    assert "# TODO: Corepoint ItemClear" in body


def test_a_span_spaced_with_a_no_break_space_is_still_read_on_a_block_label() -> None:
    """Case folding must not narrow the span's whitespace: main read a keyword span spaced with a
    no-break space, so the label is a statement and the list holds nothing. Read as unread markup
    instead, the label was prose and the write and the send of ``%ADT`` went live."""
    label = _role_line("<span class='keyword'>MsgReplace</span> %ADT")
    label = label.replace("<Line ", "<Block ", 1).replace("/>", ">", 1)
    block = (
        f"{label}<List>{_WRITE_INPUT}{_role_send('input-handle', '%ADT', 'OB_A')}</List></Block>"
    )
    body = _handler_body(_handler_source(block))
    assert 'set_field(msg, "MSH-6", "X")' not in body
    assert "Send(" not in body
    assert "raise NotImplementedError" in body


def test_a_clone_destination_spaced_with_a_no_break_space_still_overwrites_the_input() -> None:
    """The same whitespace in a clone's destination span: main counted the clone of ``%OUT`` over
    ``%ADT``, so nothing is held and the send of ``%ADT`` is refused."""
    clone = _role_line(
        _span("keyword", "MsgTreeCopy")
        + " "
        + _span("other-handle", "%OUT")
        + _span("path", "/")
        + " to <span class='input-handle'>%ADT</span>"
        + _span("path", "/")
    )
    body = _handler_body(_handler_source(clone + _role_send("input-handle", "%ADT", "OB_A")))
    assert "Send(" not in body
    assert "raise NotImplementedError" in body


def test_upper_case_markup_of_the_input_handle_still_maps_and_sends() -> None:
    """The control arm: the same upper-case markup on the input handle reads as roles, so its write
    maps and its send stays live."""
    write = _role_line(
        _upper(
            _span("keyword", "ItemCopy")
            + " "
            + _span("literal", '"X"')
            + " to "
            + _span("input-handle", "%ADT")
            + _span("path", "/MSH-6")
        )
    )
    body = _handler_body(_handler_source(write + _upper_send("input-handle", "%ADT", "OB_IN")))
    assert 'set_field(msg, "MSH-6", "X")' in body
    assert '    sends.append(Send("OB_IN", msg.copy()))  # Corepoint MsgSend' in body
    assert "raise NotImplementedError" not in body


# Each a send of ``%OUT`` to ``OB_ACME`` whose ``@Data`` is rich text with no span the role layer
# reads. As the XML attribute value, so the entity forms are written escaped once more.
_UNREAD_MARKUP_SENDS = {
    "entity-quoted-class": (
        '<Line Data="&lt;span class=&amp;quot;keyword&amp;quot;&gt;MsgSend&lt;/span&gt; %OUT '
        'to connection &amp;quot;OB_ACME&amp;quot;"/>'
    ),
    "attribute-before-class": _role_line(
        "<span style='x' class='keyword'>MsgSend</span> %OUT to connection \"OB_ACME\""
    ),
    "unquoted-class": _role_line('<span class=keyword>MsgSend</span> %OUT to connection "OB_ACME"'),
    "another-tag": _role_line('<b>MsgSend</b> %OUT to connection "OB_ACME"'),
    "entities-only": '<Line Data="MsgSend %OUT to connection &amp;quot;OB_ACME&amp;quot;"/>',
}


@pytest.mark.parametrize("line", _UNREAD_MARKUP_SENDS.values(), ids=_UNREAD_MARKUP_SENDS.keys())
def test_a_send_in_markup_the_role_layer_does_not_read_is_refused(line: str) -> None:
    body = _handler_body(_handler_source(line))
    assert "Send(" not in body
    assert "    sends = []" in body and body.rstrip().endswith("return sends")
    assert (
        '    raise NotImplementedError("Corepoint import: MsgSend to OB_ACME: MsgSend is marked up '
        "in a form this import does not read" in body
    )


def test_a_send_in_unread_markup_raises_when_the_handler_runs(tmp_path: Path) -> None:
    with pytest.raises(NotImplementedError, match="marked up in a form this import does not read"):
        _run_handler(tmp_path, _UNREAD_MARKUP_SENDS["another-tag"])


def test_a_send_in_unread_markup_is_counted_unmapped(tmp_path: Path) -> None:
    export = tmp_path / "pkg.xml"
    export.write_text(_package(_UNREAD_MARKUP_SENDS["another-tag"]), encoding="utf-8")
    summary = import_corepoint(export, tmp_path / "out").to_json()
    assert summary["total_mapped"] == 0
    assert summary["total_unmapped"] == 1


# Each a write of ``"X"`` to ``%OUT/PID-5`` in rich text with no span the role layer reads, which
# the flat reading maps (its twin that strip_markup leaves unchanged does, below).
_UNREAD_MARKUP_WRITES = {
    "entity-quoted-class": (
        '<Line Data="&lt;span class=&amp;quot;kw&amp;quot;&gt;ItemCopy&lt;/span&gt; '
        '&amp;quot;X&amp;quot; %OUT/PID-5"/>'
    ),
    "attribute-before-class": _role_line(
        "<span style='x' class='keyword'>ItemCopy</span> \"X\" %OUT/PID-5"
    ),
    "unquoted-class": _role_line('<span class=keyword>ItemCopy</span> "X" %OUT/PID-5'),
    "another-tag": _role_line('<b>ItemCopy</b> "X" %OUT/PID-5'),
    "entities-only": '<Line Data="ItemCopy &amp;quot;X&amp;quot; %OUT/PID-5"/>',
}


@pytest.mark.parametrize("line", _UNREAD_MARKUP_WRITES.values(), ids=_UNREAD_MARKUP_WRITES.keys())
def test_a_write_in_markup_the_role_layer_does_not_read_is_not_mapped(line: str) -> None:
    body = _handler_body(_handler_source(line + _role_send("input-handle", "%ADT", "OB_A")))
    assert "set_field(msg" not in body
    assert "# TODO: Corepoint ItemCopy — hand-finish (marked up in a form this import" in body


def test_a_plain_text_write_still_maps() -> None:
    """The control arm for the write tests: the same statement, which strip_markup leaves
    unchanged, takes the flat reading and maps, so the markup alone is what declines it."""
    body = _handler_body(_handler_source('<Line Data="ItemCopy &quot;X&quot; %OUT/PID-5"/>'))
    assert 'set_field(msg, "PID-5", "X")' in body


def test_a_clone_in_unread_markup_holds_nothing() -> None:
    """A ``MsgTreeCopy`` in unread markup may overwrite the input, so the role-marked send of the
    input is refused, as it is when the same clone is role-marked."""
    clone = _role_line("<b>MsgTreeCopy</b> %OUT/ to %ADT/")
    body = _handler_body(_handler_source(clone + _role_send("input-handle", "%ADT", "OB_A")))
    assert "Send(" not in body
    assert "raise NotImplementedError" in body
    # The control: without the clone, the same send is live.
    live = _handler_body(_handler_source(_role_send("input-handle", "%ADT", "OB_A")))
    assert 'sends.append(Send("OB_A", msg))' in live


def test_a_send_in_unread_markup_counts_as_a_delivery_of_no_known_handle() -> None:
    """The scan agrees with the render: an unread-markup send delivers a tree nobody can name, so
    the list has no single delivered handle and a role-marked write to the input is not mapped, as
    with a role-marked send of a ``$variable``."""
    unread = _role_line('<b>MsgSend</b> %OUT to connection "OB_X"')
    body = _handler_body(_handler_source(_WRITE_INPUT + unread))
    assert 'set_field(msg, "MSH-6", "X")' not in body
    # The control: the write alone maps onto msg.
    assert 'set_field(msg, "MSH-6", "X")' in _handler_body(_handler_source(_WRITE_INPUT))


def test_a_plain_text_send_still_renders_as_before() -> None:
    """The control arm, and the gap ADR 0086 §2(b″) records: a send that strip_markup leaves
    unchanged takes the flat reading and still renders as a send of msg."""
    body = _handler_body(_handler_source('<Line Data="MsgSend %OUT [OB_FLAT]"/>'))
    assert '    sends.append(Send("OB_FLAT", msg.copy()))  # Corepoint MsgSend' in body


def _root_copy(
    src_class: str, src: str, dst_class: str, dst: str, *, disabled: bool = False
) -> str:
    """A role-marked ``MsgTreeCopy <src>/ to <dst>/``: a whole-tree clone."""
    line = _role_line(
        _span("keyword", "MsgTreeCopy")
        + " "
        + _span(src_class, src)
        + _span("path", "/")
        + " to "
        + _span(dst_class, dst)
        + _span("path", "/")
    )
    return line.replace("<Line ", '<Line Disabled="1" ', 1) if disabled else line


# --- the scan names the tree each copy and MsgCreate replaces (BACKLOG #313 items 1, 2) ---------


def _scan(body: str) -> tuple[frozenset[str], frozenset[str]]:
    return _message_handles(_hardened_fromstring(_package(body))[0])


def _copy_line(*operands: str) -> str:
    """A role-marked ``MsgTreeCopy`` holding exactly ``operands``, joined by ``to``."""
    return _role_line(_span("keyword", "MsgTreeCopy") + " " + " to ".join(operands))


def test_a_msgcreate_into_the_input_holds_nothing() -> None:
    """Item 1: a MsgCreate into the input replaces it with a new message, so a send of the input
    delivers that message, not msg. The scan holds nothing, and the render refuses the send."""
    body = _create("%ADT", handle_class="input-handle") + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset(), frozenset())
    handler = _handler_body(_handler_source(body))
    assert 'set_field(msg, "MSH-6", "X")' not in handler
    assert "Send(" not in handler
    assert "raise NotImplementedError" in handler
    # The control: without the MsgCreate the input is held, and its send is live.
    assert _scan(_WRITE_INPUT + _SEND_INPUT) == (frozenset({"%ADT"}), frozenset({"%ADT"}))


def test_a_msgcreate_into_a_case_variant_of_the_input_holds_nothing() -> None:
    """Item 1: whether Corepoint folds case is unverified, so ``%adt`` may be the input."""
    assert _scan(_create("%adt") + _WRITE_INPUT + _SEND_INPUT) == (frozenset(), frozenset())


def test_a_msgcreate_into_a_case_variant_of_a_clone_drops_the_clone() -> None:
    """Item 1: the same unverified case folding, on a clone. ``%out`` may be ``%OUT``, so the
    clone's send is refused rather than rendered as a send of msg."""
    body = _CLONE_LINE + _create("%out") + _SEND_COPY
    assert _scan(body) == (frozenset(), frozenset({"%ADT"}))
    assert "raise NotImplementedError" in _handler_body(_handler_source(body))


def test_a_markup_free_copy_beside_role_lines_holds_nothing() -> None:
    """Item 2: a markup-free copy into the input replaces it from a source the scan does not read,
    so nothing is held, under any spelling of the input that differs only in case."""
    for dst in ("%ADT/", "%adt/", "%ADT"):
        body = f'<Line Data="MsgTreeCopy %NEW/ to {dst}"/>' + _WRITE_INPUT + _SEND_INPUT
        assert _scan(body) == (frozenset(), frozenset()), dst
        assert "raise NotImplementedError" in _handler_body(_handler_source(body))


def test_a_markup_free_copy_between_two_other_trees_leaves_the_input_held() -> None:
    """Item 2's control, as on main: a markup-free copy between two trees neither of which is the
    input replaces neither the input nor a clone of it, so the input stays held and its send
    stays live."""
    body = '<Line Data="MsgTreeCopy %NEW/ to %SCRATCH/"/>' + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset({"%ADT"}), frozenset({"%ADT"}))
    handler = _handler_body(_handler_source(body))
    assert 'set_field(msg, "MSH-6", "X")' in handler
    assert "raise NotImplementedError" not in handler


@pytest.mark.parametrize(
    "data",
    [
        pytest.param("MsgTreeCopy %NEW/ to %SCRATCH/PID", id="into-a-node"),
        pytest.param("MsgTreeCopy %NEW/ to %SCRATCH/ (mode)", id="extra-token"),
        pytest.param("MsgTreeCopy %NEW/ to %SCRATCH//", id="double-slash"),
        pytest.param("MsgTreeCopy %NEW/ into %SCRATCH/", id="no-to"),
        pytest.param("&lt;b&gt;MsgTreeCopy&lt;/b&gt; %NEW/ to %SCRATCH/", id="unread-markup"),
    ],
)
def test_a_markup_free_copy_into_no_bare_handle_holds_nothing(data: str) -> None:
    """Item 2: only ``MsgTreeCopy <source> to <handle>[/]``, markup-free, names the tree it
    replaces. Any other copy without role markup may replace the input, so nothing is held."""
    body = f'<Line Data="{data}"/>' + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset(), frozenset())
    assert "raise NotImplementedError" in _handler_body(_handler_source(body))


def test_a_markup_free_copy_over_a_clone_drops_the_clone() -> None:
    """Item 2: a markup-free copy into a clone replaces it from a source the scan does not read,
    so the clone's send is refused."""
    body = _CLONE_LINE + '<Line Data="MsgTreeCopy %NEW/ to %out/"/>' + _SEND_COPY
    assert _scan(body) == (frozenset(), frozenset({"%ADT"}))
    assert "raise NotImplementedError" in _handler_body(_handler_source(body))


def test_a_markup_free_msgcreate_beside_role_lines_holds_nothing() -> None:
    """Item 1: a markup-free MsgCreate names no tree the scan reads, so it may be the input."""
    create = '<Line Data="MsgCreate %ADT as &quot;ADT^A04&quot; version &quot;2.5&quot;"/>'
    body = create + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset(), frozenset())
    assert "raise NotImplementedError" in _handler_body(_handler_source(body))


@pytest.mark.parametrize(
    "data",
    [
        pytest.param("MsgCreate %NEW as &quot;ADT^A04&quot;", id="msgcreate"),
        pytest.param("MsgTreeCopy %NEW/PID to %SCRATCH/PID", id="copy-into-a-node"),
        pytest.param("MsgTreeCopy %NEW/ to %ADT/", id="copy-into-the-input"),
    ],
)
def test_a_markup_free_send_keeps_the_write_it_carries(data: str) -> None:
    """A markup-free send is not gated by ``held``, so beside one the subject is the reading
    without the #313 overwrites: narrowing it would leave the role-parsed write a TODO while that
    send still goes, without it. The write maps and the send is live, as on main; where the
    statement replaced the input, that is still the #313 gap the ADR names, not a correct render.
    ``held`` keeps the #313 rules, so a role-parsed send in the same list is still refused."""
    send = '<Line Data="MsgSend %ADT to connection &quot;OB_IN&quot;"/>'
    body = f'<Line Data="{data}"/>' + _WRITE_INPUT + send
    assert _scan(body) == (frozenset({"%ADT"}), frozenset())
    handler = _handler_body(_handler_source(body))
    assert 'set_field(msg, "MSH-6", "X")' in handler
    assert 'sends.append(Send("OB_IN", msg.copy()))' in handler
    both = _handler_body(_handler_source(body + _SEND_INPUT))
    assert both.count("Send(") == 1
    assert "raise NotImplementedError" in both
    # The control: with the send role-parsed alone, the same statement empties the set, and the
    # send is refused.
    refused = _handler_body(_handler_source(f'<Line Data="{data}"/>' + _WRITE_INPUT + _SEND_INPUT))
    assert "Send(" not in refused
    assert "raise NotImplementedError" in refused


@pytest.mark.parametrize(
    "data",
    [
        pytest.param("MsgTreeCopy %NEW/ to %SCRATCH-2/", id="copy-into-no-bare-handle"),
        pytest.param("MsgCreate %OUT as &quot;ADT^A04&quot;", id="msgcreate"),
    ],
)
def test_a_send_refused_where_an_unnamed_tree_empties_the_set_names_no_cause(data: str) -> None:
    """Where the scan holds nothing because it cannot name the tree a statement replaces, the
    refusal does not say the list has no single input handle or an overwritten input: it names
    no cause, since the scan established none."""
    body = f'<Line Data="{data}"/>' + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset(), frozenset())
    handler = _handler_body(_handler_source(body))
    assert "MsgSend delivers %ADT, and no handle in this action-list is known to be msg;" in handler
    assert "single input handle" not in handler
    assert "overwrites its input" not in handler


def test_a_msgcreate_into_a_clone_drops_the_clone() -> None:
    """Item 1, on a clone: a MsgCreate into ``%OUT`` replaces the copy of the input it held, so
    ``%OUT`` is no longer held, while the input still is."""
    assert _scan(_CLONE_LINE + _SEND_COPY)[0] == frozenset({"%OUT"})
    assert _scan(_CLONE_LINE + _create("%OUT") + _SEND_COPY) == (frozenset(), frozenset({"%ADT"}))


def test_a_msgcreate_naming_no_handle_holds_nothing() -> None:
    """Item 1: a MsgCreate whose tree the scan cannot name may have replaced the input."""
    create = _role_line(_span("keyword", "MsgCreate") + _ADT_A04)
    assert _scan(create + _WRITE_INPUT + _SEND_INPUT) == (frozenset(), frozenset())


def test_a_msgcreate_in_unread_markup_holds_nothing() -> None:
    """Item 1: a MsgCreate in markup the role layer does not read names no tree the scan knows."""
    create = _role_line('<b>MsgCreate</b> %ADT as "ADT^A04" version "2.5"')
    assert _scan(create + _WRITE_INPUT + _SEND_INPUT) == (frozenset(), frozenset())


@pytest.mark.parametrize(
    "operands",
    [
        pytest.param(
            (
                _span("other-handle", "%NEW") + _span("path", "/"),
                _span("input-handle", "%ADT") + _span("path", "/"),
                _span("other-handle", "%OUT") + _span("path", "/"),
            ),
            id="three",
        ),
        pytest.param((_span("other-handle", "%NEW") + _span("path", "/"),), id="one"),
    ],
)
def test_a_copy_without_two_operands_holds_nothing(operands: tuple[str, ...]) -> None:
    """Item 2: which operand a copy without exactly two overwrites is not known, so it may be the
    input. main skipped such a copy and held the input; one :func:`_copies_into_a_node` passes is
    still skipped."""
    body = _copy_line(*operands) + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset(), frozenset())
    assert "raise NotImplementedError" in _handler_body(_handler_source(body))


def test_a_copy_into_a_path_in_no_handle_holds_nothing() -> None:
    """Item 2: a copy into a path that names no handle overwrites a tree the scan cannot name."""
    copy = _copy_line(_span("other-handle", "%NEW") + _span("path", "/"), _span("path", "/"))
    assert _scan(copy + _WRITE_INPUT + _SEND_INPUT) == (frozenset(), frozenset())


def test_a_copy_into_a_variable_replaces_no_tree() -> None:
    """Item 2's control: a copy into a ``$variable`` leaves every message tree as it was, so the
    input stays held and its write still maps."""
    copy = _copy_line(_span("input-handle", "%ADT") + _span("path", "/"), _span("variable", "$V"))
    body = copy + _WRITE_INPUT + _SEND_INPUT
    assert _scan(body) == (frozenset({"%ADT"}), frozenset({"%ADT"}))
    assert 'set_field(msg, "MSH-6", "X")' in _handler_body(_handler_source(body))


def test_a_copy_into_a_node_of_a_handle_is_not_a_replacement() -> None:
    """Item 2's control: a copy into a node INSIDE the input writes into it rather than replacing
    it. The render leaves the copy a TODO, as it leaves any write it does not map, and the input
    stays held."""
    copy = _copy_line(
        _span("other-handle", "%NEW") + _span("path", "/PID"),
        _span("input-handle", "%ADT") + _span("path", "/PID"),
    )
    body = copy + _SEND_INPUT
    assert _scan(body) == (frozenset({"%ADT"}), frozenset({"%ADT"}))
    assert "# TODO: Corepoint MsgTreeCopy" in _handler_body(_handler_source(body))


def _indexed(handle_class: str, handle: str, *, nested: bool) -> str:
    """``<handle>/OBX[$i]``, the index a ``variable`` span the role layer reads as its own operand,
    nested in the path span or beside it."""
    if nested:
        path = _span("path", "/OBX[" + _span("variable", "$i") + "]")
    else:
        path = _span("path", "/OBX[") + _span("variable", "$i") + _span("path", "]")
    return _span(handle_class, handle) + path


@pytest.mark.parametrize("nested", [False, True], ids=["beside", "nested"])
def test_an_indexed_copy_into_a_node_of_a_handle_is_not_a_replacement(nested: bool) -> None:
    """Item 2's control, as on main: the role layer splits ``%ADT/OBX[$i] to %OUT/OBX[$i]`` into
    more than two operands, but it still reads as one copy into a node INSIDE ``%OUT``, so the
    clone stays held and its send stays live."""
    source = _indexed("input-handle", "%ADT", nested=nested)
    target = _indexed("other-handle", "%OUT", nested=nested)
    markup = _span("keyword", "MsgTreeCopy") + " " + source + " to " + target
    assert len(_operands_from_roles(parse_roles(markup))) > 2
    copy = _copy_line(source, target)
    body = _CLONE_LINE + copy + _SEND_COPY
    assert _scan(body) == (frozenset({"%OUT"}), frozenset({"%ADT", "%OUT"}))
    handler = _handler_body(_handler_source(body))
    assert "# TODO: Corepoint MsgTreeCopy" in handler
    assert "raise NotImplementedError" not in handler
    # The same copy with a second ``to`` names no single destination, and still holds nothing.
    three = _copy_line(source, target, _indexed("other-handle", "%NEW", nested=nested))
    assert _scan(_CLONE_LINE + three + _SEND_COPY) == (frozenset(), frozenset())


def test_a_split_copy_naming_a_second_destination_holds_nothing() -> None:
    """Item 2: a split copy into a node that also names a whole tree after it, or carries a second
    ``to`` styled as a keyword, does not read as one copy into a node, so it may replace the input."""
    node = _indexed("other-handle", "%OUT", nested=False)
    root = _span("input-handle", "%ADT") + _span("path", "/")
    for markup in (
        _span("keyword", "MsgTreeCopy")
        + " "
        + _span("other-handle", "%NEW")
        + _span("path", "/")
        + " to "
        + node
        + " "
        + root,
        _span("keyword", "MsgTreeCopy")
        + " "
        + _span("other-handle", "%NEW")
        + _span("path", "/")
        + " to "
        + node
        + " "
        + _span("keyword", "to")
        + " "
        + root,
    ):
        body = _role_line(markup) + _WRITE_INPUT + _SEND_INPUT
        assert _scan(body) == (frozenset(), frozenset()), markup


def test_a_markup_free_overwrite_matches_a_handle_spelled_with_its_root() -> None:
    """Item 2: a role-parsed input handle spelled ``%ADT/`` is the tree a markup-free
    ``MsgTreeCopy %NEW/ to %ADT`` replaces, so nothing is held."""
    copy = '<Line Data="MsgTreeCopy %NEW/ to %ADT"/>'
    write = _role_line(
        _span("keyword", "ItemCopy")
        + " "
        + _span("literal", '"X"')
        + " to "
        + _span("input-handle", "%ADT/")
        + _span("path", "MSH-6")
    )
    assert _scan(write)[1] == frozenset({"%ADT/"})
    assert _scan(copy + write) == (frozenset(), frozenset())


@pytest.mark.parametrize(
    "target",
    [
        pytest.param(_span("other-handle", "%OUT") + _span("path", "/"), id="root"),
        pytest.param(
            _span("other-handle", "%OUT")
            + _span("path", "/[")
            + _span("variable", "$i")
            + _span("path", "]"),
            id="indexed-root",
        ),
    ],
)
def test_an_indexed_copy_onto_a_root_holds_nothing(target: str) -> None:
    """Item 2: a copy split past two operands whose destination is a ROOT, indexed or not, may
    replace that tree with one node, so the scan cannot name what it holds."""
    copy = _copy_line(_indexed("input-handle", "%ADT", nested=False), target)
    assert _scan(_CLONE_LINE + copy + _SEND_COPY) == (frozenset(), frozenset())
    assert "raise NotImplementedError" in _handler_body(
        _handler_source(_CLONE_LINE + copy + _SEND_COPY)
    )


def _run_handler(tmp_path: Path, body: str) -> object:
    """Import a one-list package, load it through the real loader, and call its handler once."""
    from messagefoundry.config.wiring import load_config
    from messagefoundry.parsing.message import Message

    export = tmp_path / "pkg.xml"
    export.write_text(_package(body), encoding="utf-8")
    out = tmp_path / "out"
    import_corepoint(export, out)
    handler_fn = load_config(out).handlers["t"]
    return handler_fn(Message.parse("MSH|^~\\&|A|B|C|D|20260930||ADT^A01|1|P|2.5\rPID|1||123"))


def test_a_catch_cannot_swallow_a_refused_send(tmp_path: Path) -> None:
    """Every Catch renders as ``except Exception:``. Without a re-raise arm ahead of it, the refusal
    would be caught and the Catch body would deliver msg (or filter) with no ERROR recorded."""
    body = (
        "<Try><List>"
        + _role_send("other-handle", "%OUT", "OB_ACME")
        + '<Line Data="Catch"/>'
        + _role_send("input-handle", "%ADT", "OB_ERR")
        + "</List></Try>"
    )
    src = _handler_body(_handler_source(body))
    assert src.index("except NotImplementedError:") < src.index("except Exception:")
    with pytest.raises(NotImplementedError, match="MsgSend delivers %OUT"):
        _run_handler(tmp_path, body)


def test_a_try_with_no_refused_send_renders_as_before() -> None:
    """The control arm: the re-raise arm appears only where a refusal sits in the try body."""
    body = (
        "<Try><List>"
        + _role_send("input-handle", "%ADT", "OB_IN")
        + '<Line Data="Catch"/>'
        + '<Line Data="ItemClear %ADT/PID-19"/>'
        + "</List></Try>"
    )
    src = _handler_body(_handler_source(body))
    assert "except NotImplementedError" not in src
    assert '        sends.append(Send("OB_IN", msg.copy()))' in src


@pytest.mark.parametrize(
    "operand",
    [
        pytest.param(_span("other-handle", "%OUT") + _span("path", "/"), id="root-path-form"),
        pytest.param(_span("variable", "$Out"), id="variable"),
        pytest.param(_span("other-handle", "%OUT") + _span("path", "/PID"), id="partial-path"),
    ],
)
def test_a_send_of_an_unidentified_or_other_message_is_refused(operand: str) -> None:
    """Fail closed: a send is live only when its handle is provably msg. A root-path spelling of
    another handle, a ``$variable`` and a partial path all refuse, and the list's field write then
    degrades to a TODO because the list does not provably deliver msg."""
    literal = _span("literal", '"OB_ACME"')
    send = _role_line(_span("keyword", "MsgSend") + " " + operand + " to connection " + literal)
    body = _handler_body(_handler_source(_WRITE_INPUT + send))
    assert "Send(" not in body
    assert "raise NotImplementedError" in body
    assert 'set_field(msg, "MSH-6"' not in body


def test_a_root_path_send_of_the_input_handle_still_sends() -> None:
    """The control arm for the root-path spelling: ``%ADT/`` is the input, so it sends."""
    literal = _span("literal", '"OB_IN"')
    operand = _span("input-handle", "%ADT") + _span("path", "/")
    send = _role_line(_span("keyword", "MsgSend") + " " + operand + " to connection " + literal)
    body = _handler_body(_handler_source(_WRITE_INPUT + send))
    assert '    sends.append(Send("OB_IN", msg.copy()))' in body
    assert 'set_field(msg, "MSH-6", "X")' in body


def test_a_live_whole_tree_clone_still_sends() -> None:
    """The control arm: a live root copy of the input binds the clone to its own local, and the send
    delivers that local, never msg (BACKLOG #313 step 2)."""
    body = _handler_body(
        _handler_source(
            _root_copy("input-handle", "%ADT", "other-handle", "%OUT")
            + _role_send("other-handle", "%OUT", "OB_ACME")
        )
    )
    assert "    out_msg = msg.copy()  # Corepoint MsgTreeCopy %ADT/ to %OUT/" in body
    assert '    sends.append(Send("OB_ACME", out_msg))' in body
    assert "raise NotImplementedError" not in body


def test_a_disabled_clone_does_not_make_its_handle_msg() -> None:
    """A switched-off ``MsgTreeCopy`` never ran, so the handle it would have cloned into is not msg."""
    body = _handler_body(
        _handler_source(
            _root_copy("input-handle", "%ADT", "other-handle", "%OUT", disabled=True)
            + _role_send("other-handle", "%OUT", "OB_ACME")
        )
    )
    assert "Send(" not in body
    assert "raise NotImplementedError" in body


def test_an_input_overwritten_by_another_tree_is_not_msg() -> None:
    """A root copy of another tree INTO the input means the input may no longer be msg's content."""
    body = _handler_body(
        _handler_source(
            _root_copy("other-handle", "%OUT", "input-handle", "%ADT")
            + _role_send("input-handle", "%ADT", "OB_IN")
        )
    )
    assert "Send(" not in body
    assert "no handle in this action-list is known to be msg" in body


def test_an_unstyled_send_verb_is_judged_like_a_styled_one() -> None:
    """The scan and the parse read the verb the same way. A ``MsgSend`` with no ``keyword`` span is
    still a send of another handle, so the list's field write degrades as well as the send refusing."""
    literal = _span("literal", '"OB_ACME"')
    send = _role_line("MsgSend " + _span("other-handle", "%OUT") + " to connection " + literal)
    body = _handler_body(_handler_source(_WRITE_INPUT + send))
    assert "raise NotImplementedError" in body
    assert 'set_field(msg, "MSH-6"' not in body


def test_two_input_handle_names_refuse_even_an_input_classed_send() -> None:
    """With two input names nothing is provably msg, so every role-parsed send refuses. A disabled
    line naming a second input does not count, because it never ran."""
    second_input = _role_line(
        _span("keyword", "ItemClear")
        + " "
        + _span("input-handle", "%IN2")
        + _span("path", "/PID-19")
    )
    send = _role_send("input-handle", "%ADT", "OB_IN")
    body = _handler_body(_handler_source(second_input + send))
    assert "Send(" not in body
    assert "no handle in this action-list is known to be msg" in body
    disabled_second = second_input.replace("<Line ", '<Line Disabled="1" ', 1)
    body = _handler_body(_handler_source(disabled_second + send))
    assert '    sends.append(Send("OB_IN", msg.copy()))' in body


def test_a_send_with_no_destination_is_counted_unmapped() -> None:
    """It renders only a TODO marker, so the summary must not report it as shipped."""
    assert _count_steps(_handler_steps('<Line Data="MsgSend $out"/>'), in_loop=False) == (
        0,
        ["MsgSend"],
        0,
    )


def _tree_copy(src: str, dst: str) -> str:
    """A role-marked ``MsgTreeCopy`` from raw operand markup ``src`` into raw operand markup ``dst``."""
    return _role_line(_span("keyword", "MsgTreeCopy") + " " + src + " to " + dst)


@pytest.mark.parametrize(
    "copy",
    [
        pytest.param(
            _tree_copy(
                _span("variable", "$saved"), _span("input-handle", "%ADT") + _span("path", "/")
            ),
            id="variable-into-root",
        ),
        pytest.param(
            _tree_copy(
                _span("other-handle", "%OUT") + _span("path", "/"), _span("input-handle", "%ADT")
            ),
            id="tree-into-bare-handle",
        ),
        pytest.param(
            _tree_copy(
                _span("other-handle", "%OUT") + _span("path", "/PID"),
                _span("input-handle", "%ADT") + _span("path", "/"),
            ),
            id="partial-path-into-root",
        ),
    ],
)
def test_an_input_overwritten_by_anything_else_is_not_msg(copy: str) -> None:
    """Any whole-tree copy INTO the input from something that is not the input overwrites it, so
    neither the send nor the field write may treat the input as msg any more."""
    body = _handler_body(
        _handler_source(_WRITE_INPUT + copy + _role_send("input-handle", "%ADT", "OB_IN"))
    )
    assert "Send(" not in body
    assert "raise NotImplementedError" in body
    assert 'set_field(msg, "MSH-6"' not in body


def test_an_overwrite_inside_an_unmodelled_element_still_counts() -> None:
    """An unmodelled tag ran in Corepoint even though the render only marks it."""
    copy = _root_copy("other-handle", "%OUT", "input-handle", "%ADT").replace(
        "<Line ", "<Switch ", 1
    )
    body = _handler_body(_handler_source(copy + _role_send("input-handle", "%ADT", "OB_IN")))
    assert "Send(" not in body
    assert "raise NotImplementedError" in body


def test_a_write_to_an_unsent_clone_does_not_reach_the_input_send() -> None:
    """Only the ONE delivered tree is msg. A write to a clone that is never sent is a write to a
    different Corepoint tree, so it must not land in the input's send."""
    write_clone = _role_line(
        _span("keyword", "ItemCopy")
        + " "
        + _span("literal", '"Y"')
        + " to "
        + _span("other-handle", "%OUT")
        + _span("path", "/MSH-6")
    )
    body = _handler_body(
        _handler_source(
            _root_copy("input-handle", "%ADT", "other-handle", "%OUT")
            + write_clone
            + _role_send("input-handle", "%ADT", "OB_IN")
        )
    )
    assert '    sends.append(Send("OB_IN", msg))' in body
    assert 'set_field(msg, "MSH-6", "Y")' not in body


def test_a_write_to_the_sent_clone_still_maps() -> None:
    """The control arm: a write to the clone lands on the clone's own local, which is what the list
    sends (BACKLOG #313 step 2)."""
    write_clone = _role_line(
        _span("keyword", "ItemCopy")
        + " "
        + _span("literal", '"Y"')
        + " to "
        + _span("other-handle", "%OUT")
        + _span("path", "/MSH-6")
    )
    body = _handler_body(
        _handler_source(
            _root_copy("input-handle", "%ADT", "other-handle", "%OUT")
            + write_clone
            + _role_send("other-handle", "%OUT", "OB_ACME")
        )
    )
    assert '    sends.append(Send("OB_ACME", out_msg))' in body
    assert 'set_field(out_msg, "MSH-6", "Y")' in body
    assert 'set_field(msg, "MSH-6", "Y")' not in body


def test_a_disabled_list_wrapper_is_scanned_as_the_render_emits_it() -> None:
    """The render comments out a ``<List>`` wrapper under ``@Disabled`` (BACKLOG #2526), so the
    scan skips its statements too. The send it holds never runs, so the input is the one message
    the list sends and the write to it maps. The control: the same wrapper live (an empty
    ``@Disabled`` is absent), whose send of another handle leaves no handle to map the write
    onto."""
    send_out = _role_send("other-handle", "%OUT", "OB_ACME")
    send_in = _role_send("input-handle", "%ADT", "OB_IN")
    for wrapper, maps in (('<List Disabled="1">', True), ('<List Disabled="">', False)):
        body = _handler_body(
            _handler_source(_WRITE_INPUT + wrapper + send_out + "</List>" + send_in)
        )
        assert ('    set_field(msg, "MSH-6", "X")' in body) is maps, wrapper


def test_a_refused_send_with_no_destination_still_raises() -> None:
    """A refused send with no destination is still a refusal: a TODO alone would let the handler
    fall through to a silent filter."""
    send = _role_line(_span("keyword", "MsgSend") + " " + _span("other-handle", "%OUT"))
    body = _handler_body(_handler_source(_WRITE_INPUT + send))
    assert "Send(" not in body
    assert (
        '    raise NotImplementedError("Corepoint import: MsgSend (no destination named):' in body
    )


def test_a_refused_send_still_passes_the_required_check_gate(tmp_path: Path) -> None:
    """The module stays valid config. ``check`` does report the kept outbound as unreferenced, an
    advisory that is accurate: nothing sends to it until the hand-finish."""
    export = tmp_path / "pkg.xml"
    export.write_text(_package(_role_send("other-handle", "%OUT", "OB_ACME")), encoding="utf-8")
    out = tmp_path / "out"
    import_corepoint(export, out)
    report = run_checks(out, run_lint=False)
    assert report.ok
    dead = next(r for r in report.results if r.name == "dead-config")
    assert not dead.required and "outbound:OB_ACME" in dead.detail


# --- each handle becomes a Python local, in a fully understood list (BACKLOG #313, step 2) --------
#
# The whole-list gate (ADR 0086): a list binds locals only when every element in it is on the
# allow-list. Any other list renders exactly as step 1 does; the differential guard
# (tests/test_corepoint_import_differential.py) checks that byte for byte. All fixtures are synthetic.

_INBOUND = "MSH|^~\\&|A|B|C|D|20260930||ADT^A01|1|P|2.5\rPID|1||123"
_ADT_A04 = " as " + _span("literal", '"ADT^A04"') + " version " + _span("literal", '"2.5.1"')


def _write(handle_class: str, handle: str, value: str, path: str = "/MSH-6") -> str:
    """A role-marked ``ItemCopy "<value>" to <handle><path>``."""
    return _role_line(
        _span("keyword", "ItemCopy")
        + " "
        + _span("literal", '"' + value + '"')
        + " to "
        + _span(handle_class, handle)
        + _span("path", path)
    )


def _create(handle: str, operands: str = _ADT_A04, handle_class: str = "other-handle") -> str:
    return _role_line(_span("keyword", "MsgCreate") + " " + _span(handle_class, handle) + operands)


def _run_with(tmp_path: Path, body: str) -> tuple[object, Message]:
    """Import a one-list package, load it, call its handler once; return the result and the input."""
    from messagefoundry.config.wiring import load_config

    export = tmp_path / "pkg.xml"
    export.write_text(_package(body), encoding="utf-8")
    import_corepoint(export, tmp_path / "out")
    inbound = Message.parse(_INBOUND)
    return load_config(tmp_path / "out").handlers["t"](inbound), inbound


_CLONE_WRITE_SEND = (
    _root_copy("input-handle", "%ADT", "other-handle", "%OUT")
    + _write("other-handle", "%OUT", "Y")
    + _role_send("other-handle", "%OUT", "OB_ACME")
)


def test_clone_then_write_then_send_delivers_the_clone_and_leaves_the_input_alone(
    tmp_path: Path,
) -> None:
    """The clone is its own Message: the write lands on it, the send delivers it, and the input the
    Handler received is neither changed nor sent."""
    body = _handler_body(_handler_source(_CLONE_WRITE_SEND))
    assert "    out_msg = msg.copy()" in body
    assert '    set_field(out_msg, "MSH-6", "Y")' in body
    assert '    sends.append(Send("OB_ACME", out_msg))' in body
    result, inbound = _run_with(tmp_path, _CLONE_WRITE_SEND)
    assert isinstance(result, list) and len(result) == 1
    sent = result[0].message
    assert sent is not inbound
    assert sent.field("MSH-6") == "Y" and sent.field("PID-3") == "123"
    assert inbound.field("MSH-6") == "D"


def test_msgcreate_then_send_delivers_the_new_message(tmp_path: Path) -> None:
    """A MsgCreate naming a type and a version builds a skeleton through the Message API: default
    encoding characters, MSH-9 and MSH-12, nothing else. The send delivers it, not msg."""
    body = _create("%NEW") + _role_send("other-handle", "%NEW", "OB_NEW")
    src = _handler_source(body)
    assert "from messagefoundry import File, Message, Send, handler" in src
    assert '    new_msg = Message.parse("MSH|^~\\\\&|||||||ADT^A04|||2.5.1")' in src
    assert '    sends.append(Send("OB_NEW", new_msg))' in src
    result, inbound = _run_with(tmp_path, body)
    assert isinstance(result, list)
    created = result[0].message
    assert created is not inbound
    assert created.field("MSH-9") == "ADT^A04" and created.field("MSH-12") == "2.5.1"


def test_a_send_before_its_clone_fails_loudly(tmp_path: Path) -> None:
    """Statement order counts: at the send, the clone does not exist yet."""
    body = _role_send("other-handle", "%OUT", "OB_ACME") + _root_copy(
        "input-handle", "%ADT", "other-handle", "%OUT"
    )
    src = _handler_body(_handler_source(body))
    assert "Send(" not in src
    assert src.index("raise NotImplementedError") < src.index("out_msg = msg.copy()")
    with pytest.raises(NotImplementedError, match="MsgSend delivers %OUT"):
        _run_with(tmp_path, body)


def test_a_write_after_a_send_never_reaches_the_sent_message(tmp_path: Path) -> None:
    """A Send holds the object, so a write after it would change the message already sent. The write
    is a TODO instead, and the handle is unknown from there: sending it again raises."""
    body = (
        _CLONE_WRITE_SEND
        + _write("other-handle", "%OUT", "LATE")
        + _role_send("other-handle", "%OUT", "OB_AGAIN")
    )
    src = _handler_body(_handler_source(body))
    assert 'set_field(out_msg, "MSH-6", "LATE")' not in src
    assert "after a MsgSend of it, which would change the message already sent" in src
    assert 'Send("OB_AGAIN"' not in src
    with pytest.raises(NotImplementedError, match="MsgSend to OB_AGAIN"):
        _run_with(tmp_path, body)
    # Without the second send: the first send still carries what it held when it was sent.
    (tmp_path / "control").mkdir()
    first = _run_with(tmp_path / "control", _CLONE_WRITE_SEND + _write("other-handle", "%OUT", "Z"))
    assert isinstance(first[0], list) and first[0][0].message.field("MSH-6") == "Y"


def test_a_write_to_a_built_message_outside_its_msh_declines_and_its_send_raises() -> None:
    """The skeleton holds only an MSH, and Message.set raises on an absent segment, so a write to
    another segment of a built message is a TODO. Any write the binder declines leaves its handle
    unknown, so the send raises rather than deliver the skeleton without the write. A write to the
    MSH maps (the control arm)."""
    body = _handler_body(
        _handler_source(
            _create("%NEW")
            + _write("other-handle", "%NEW", "B", "/MSH-10")
            + _write("other-handle", "%NEW", "A", "/PID-8")
            + _role_send("other-handle", "%NEW", "OB_NEW")
        )
    )
    assert 'set_field(new_msg, "MSH-10", "B")' in body
    assert 'set_field(new_msg, "PID-8"' not in body
    assert "whose skeleton has only an MSH segment" in body
    assert 'Send("OB_NEW"' not in body
    assert "raise NotImplementedError" in body


def test_an_enclosing_element_with_an_unread_attribute_closes_the_gate() -> None:
    """The list and every element around it carry only Name and Desc; anything else, such as an
    ``Enabled`` on the package, renders the list as step 1 does."""
    src = generate_module(
        parse_package(
            '<Package Name="ACME X" Enabled="false"><ActionList Name="T"><List>'
            + _CLONE_WRITE_SEND
            + "</List></ActionList></Package>"
        )[0]
    )
    assert "out_msg" not in src
    assert "out_msg = msg.copy()" in _handler_source(_CLONE_WRITE_SEND)  # the control arm


@pytest.mark.parametrize(
    "spoiler",
    [
        pytest.param(_write("other-handle", "%out", "Q"), id="a-case-variant-of-a-handle"),
        pytest.param(
            _CLONE_WRITE_SEND.replace("<Line ", '<Line Enabled="false" ', 1), id="unread-attribute"
        ),
        pytest.param(
            _role_line(
                _span("keyword", "MsgLog")
                + " "
                + _span("input-handle", "%ADT")
                + " "
                + _span("description", "note")
            ),
            id="a-description-span",
        ),
        pytest.param(
            _role_line(_span("keyword", "msglog") + " " + _span("input-handle", "%ADT")),
            id="a-lowercase-verb",
        ),
        pytest.param('<Block Data="itemclear OUT"><List></List></Block>', id="a-verb-label"),
        pytest.param('<Block Data="Section"><List></List></Block>', id="any-block-label"),
        pytest.param(_write("other-handle", "%OUT", "Q", "/MSH-6 (Facility)"), id="a-path-note"),
        pytest.param('<If Data="If (x)"><List></List></If>', id="any-construct"),
        pytest.param('<Line Data="ItemClear %ADT/PID-19"/>', id="a-markup-free-statement"),
    ],
)
def test_one_element_off_the_allow_list_renders_the_whole_list_as_step_1(spoiler: str) -> None:
    """The gate is decided for the WHOLE list: one element it does not fully understand, anywhere,
    and the clone is msg again exactly as step 1 renders it. No local is bound."""
    body = _handler_body(_handler_source(_CLONE_WRITE_SEND + spoiler))
    assert "_msg = " not in body
    assert "out_msg" not in body


def test_a_module_with_locals_round_trips_through_the_lens() -> None:
    """ADR 0086 AC-4 for the new shapes: no whole-file refusal, and every live send is a send row."""
    from messagefoundry_toolkit.lens import parse_source

    src = _handler_source(
        _CLONE_WRITE_SEND + _create("%NEW") + _role_send("other-handle", "%NEW", "OB_NEW")
    )
    (contract,) = parse_source(src)
    sends = [row for row in contract["rows"] if row["kind"] == "send"]
    assert [row["outbounds"] for row in sends] == [["OB_ACME"], ["OB_NEW"]]


def test_a_fully_understood_module_passes_check(tmp_path: Path) -> None:
    """The emitted module with locals parses, compiles and passes ``messagefoundry check``."""
    export = tmp_path / "pkg.xml"
    body = _CLONE_WRITE_SEND + _create("%NEW") + _role_send("other-handle", "%NEW", "OB_NEW")
    export.write_text(_package(body), encoding="utf-8")
    summary = import_corepoint(export, tmp_path / "out").to_json()
    assert summary["total_unmapped"] == 0
    assert run_checks(tmp_path / "out", run_lint=False).ok


# --- a statement anywhere but on a <Line> (BACKLOG #2632) -----------------------------------------
#
# A ``<Block>``, ``<Call>`` or construct whose ``@Data`` is a statement used to render as a label, or
# as the text of a dead condition, and count nothing, while the handle scan read its ``MsgTreeCopy``
# as a clone that was made. A send of that clone then rendered as a send of ``msg``. One rule,
# ``_label_statement``, now answers for both, for every element that is not a ``<Line>``: the render
# marks the statement as a counted TODO ahead of the element's body and never emits it as live
# code, and the scan holds no handle for the list. All fixtures are synthetic.

_CLONE_LINE = _root_copy("input-handle", "%ADT", "other-handle", "%OUT")
_SEND_COPY = _role_send("other-handle", "%OUT", "OB_ACME")
_SEND_INPUT = _role_send("input-handle", "%ADT", "OB_IN")
_WRITE_COPY = _write("other-handle", "%OUT", "Y")
_MERGE_LINE = _role_line(_span("keyword", "MsgTreeMerge") + " " + _span("other-handle", "%NEW"))
_LABEL_MARKER = "not on a Line, so it may never have run"
_CONTAINER_TAGS = ("Block", "Call", "Case", "Foreach", "If", "Loop", "Try")
# One spelling of each statement verb, by the table's own key.
_VERB_SPELLINGS = {
    "itemappend": "ItemAppend",
    "itemclear": "ItemClear",
    "itemcopy": "ItemCopy",
    "msgcreate": "MsgCreate",
    "msglog": "MsgLog",
    "msgsend": "MsgSend",
    "msgtreecopy": "MsgTreeCopy",
}


def _container(tag: str, line: str, body: str = "", disabled: bool = False) -> str:
    """A ``<tag>`` carrying the ``@Data`` of ``line``, a ``<Line .../>`` as :func:`_role_line`
    builds one, around ``body``."""
    opening = line.replace("<Line ", f"<{tag} ", 1).removesuffix("/>")
    return f"{opening}{' Disabled="1"' if disabled else ''}><List>{body}</List></{tag}>"


def _labelled(tag: str, data: str, body: str = "") -> str:
    """A ``<tag>`` whose ``@Data`` is the plain text ``data``."""
    return _container(tag, _role_line(data), body)


@pytest.mark.parametrize("tag", _CONTAINER_TAGS)
def test_a_clone_where_a_label_belongs_is_marked_and_its_send_is_judged_on_the_marker(
    tag: str,
) -> None:
    """The defect as filed, on each container. The copy is marked and counted, at the handler's own
    level and ahead of everything in the container's body. It is not emitted as a clone, so the
    later send of the copy is refused, where it used to send msg."""
    body = _container(tag, _CLONE_LINE, _WRITE_COPY) + _SEND_COPY
    lines = _handler_body(_handler_source(body)).splitlines()
    marker = next(i for i, line in enumerate(lines) if _LABEL_MARKER in line)
    assert lines[marker].startswith("    # TODO: Corepoint MsgTreeCopy — hand-finish (")
    assert marker < next(i for i, line in enumerate(lines) if "Corepoint ItemCopy" in line)
    assert not any("Send(" in line or "_msg = " in line for line in lines)
    assert not any("set_field(" in line for line in lines)
    assert any("raise NotImplementedError" in line for line in lines)
    unmapped = _count_steps(_handler_steps(body), in_loop=False)[1]
    assert unmapped == ["MsgTreeCopy", "ItemCopy", "MsgSend"]


def test_a_blocks_marker_follows_its_label_comment_and_nothing_counts_as_mapped() -> None:
    body = _container("Block", _CLONE_LINE, _WRITE_COPY) + _SEND_COPY
    lines = _handler_body(_handler_source(body)).splitlines()
    label = lines.index("    # Corepoint Block: MsgTreeCopy %ADT/ to %OUT/")
    assert _LABEL_MARKER in lines[label + 1]
    assert lines[label + 1].endswith("taken to be msg: MsgTreeCopy %ADT/ to %OUT/)")
    assert _count_steps(_handler_steps(body), in_loop=False)[0] == 0


def test_a_prose_block_label_stays_a_label() -> None:
    """The control: prose is a label. Nothing is marked, the write maps and the input still sends."""
    body = _labelled("Block", "Patient identity", _WRITE_INPUT) + _SEND_INPUT
    src = _handler_body(_handler_source(body))
    assert "    # Corepoint Block: Patient identity\n" in src
    assert _LABEL_MARKER not in src and "TODO" not in src
    assert '    set_field(msg, "MSH-6", "X")\n' in src
    assert '    sends.append(Send("OB_IN", msg.copy()))' in src
    assert _count_steps(_handler_steps(body), in_loop=False) == (2, [], 0)


def test_the_same_clone_on_a_line_is_still_read_as_made() -> None:
    """The control for the scan. The clone is a ``<Line>`` under a prose Block, which closes the
    gate, so this is the step 1 path too. There the copy still counts, and its send still sends. So
    the refusals above come from where the statement sits, not from the copy itself."""
    src = _handler_body(
        _handler_source(_labelled("Block", "Patient identity", _CLONE_LINE) + _SEND_COPY)
    )
    assert '    sends.append(Send("OB_ACME", msg.copy()))' in src
    assert "raise NotImplementedError" not in src and _LABEL_MARKER not in src


def test_a_field_write_in_a_block_label_is_marked_and_never_mapped() -> None:
    """Whether Corepoint runs the label is not known, so the write is a TODO, not a ``set_field``."""
    body = _container("Block", _WRITE_INPUT) + _SEND_INPUT
    src = _handler_body(_handler_source(body))
    assert "    # TODO: Corepoint ItemCopy — hand-finish (not on a Line" in src
    assert "set_field(" not in src and "Send(" not in src
    assert _count_steps(_handler_steps(body), in_loop=False) == (0, ["ItemCopy", "MsgSend"], 0)


@pytest.mark.parametrize(
    ("element", "carried"),
    [
        pytest.param(_container("Block", _CLONE_LINE), True, id="block-role-clone"),
        # The row's own example: no role markup, so the scan could never read what it overwrites.
        pytest.param(
            _labelled("Block", "MsgTreeCopy %NEW/ to %ADT/"), True, id="block-flat-copy-over-input"
        ),
        pytest.param(_labelled("Block", "itemclear OUT"), True, id="block-flat-lowercase-verb"),
        pytest.param(
            _labelled("Block", _span("block", "MsgTreeCopy %NEW/ to %ADT/")),
            True,
            id="block-label-span-around-a-statement",
        ),
        pytest.param(_container("Block", _MERGE_LINE), True, id="block-keyword-not-in-the-table"),
        pytest.param(_labelled("If", 'MsgSend %OUT to connection "OB_X"'), True, id="if-flat-send"),
        pytest.param(_labelled("Call", "MsgLog %ADT"), True, id="call-flat-log"),
        # A send would be live code, so a Block or a Call never renders one from its ``@Data``.
        pytest.param(
            _container("Block", _role_send("input-handle", "%ADT", "OB_LABEL")),
            True,
            id="block-send",
        ),
        pytest.param(
            _labelled("Call", 'msgsend %ADT to connection "OB_LABEL"'), True, id="call-send"
        ),
        # A ``<List>`` wrapper is flattened and its own ``@Data`` was never rendered at all.
        pytest.param(_container("Actions", _CLONE_LINE), True, id="actions-wrapper"),
        pytest.param(_container("List", _CLONE_LINE), True, id="list-wrapper"),
        # A wrapper switched off is commented out, as a disabled Block is (BACKLOG #2526).
        pytest.param(
            _container("List", _CLONE_LINE, disabled=True), False, id="disabled-list-wrapper"
        ),
        # An element the import does not model is already marked as that. Its statement is too.
        pytest.param(_container("Switch", _CLONE_LINE), True, id="unmodelled-tag-clone"),
        pytest.param(
            _container("Switch", _role_send("input-handle", "%ADT", "OB_LABEL")),
            True,
            id="unmodelled-tag-send",
        ),
        pytest.param(_container("If", _MERGE_LINE), False, id="construct-keyword-not-in-the-table"),
        pytest.param(
            _container("Switch", _MERGE_LINE), False, id="unmodelled-keyword-not-in-the-table"
        ),
        # A keyword span that does not LEAD the label is a styled connective, not a verb.
        pytest.param(
            _labelled("Block", "Copy patient " + _span("keyword", "to") + " output"),
            False,
            id="block-keyword-connective-in-prose",
        ),
        # A leading keyword on a wrapper, which has no verb of its own, is a statement too.
        pytest.param(_container("List", _MERGE_LINE), True, id="list-wrapper-keyword"),
        # A limit ADR 0086 records: the verb is read as a Line's is, so it must lead.
        pytest.param(
            _labelled("Block", "Step 1: MsgTreeCopy %NEW/ to %OUT/"), False, id="verb-not-leading"
        ),
        pytest.param(_labelled("Block", "Patient identity"), False, id="prose"),
        pytest.param(_labelled("Block", "Message header"), False, id="prose-near-a-verb"),
        pytest.param(_labelled("If", 'If (%ADT/PID-8 = "M")'), False, id="if-condition"),
        pytest.param(_labelled("Foreach", "ForEach %ADT/OBX $obx"), False, id="foreach"),
        pytest.param(_labelled("Loop", "While (x)"), False, id="loop-with-another-verb"),
        pytest.param(_labelled("Case", "ChooseFrom (x)"), False, id="case"),
        pytest.param(_labelled("Call", 'ActionListCall "Sub"'), False, id="call"),
        pytest.param(_container("Block", _CLONE_LINE, disabled=True), False, id="disabled-block"),
    ],
)
def test_the_scan_and_the_render_ask_one_rule(element: str, carried: bool) -> None:
    """Wherever the render marks a statement, the scan holds nothing, and nowhere else. Each list
    ends with a send of its one input handle, so the scan holds that handle unless the rule fires."""
    body = element + _SEND_INPUT
    src = _handler_body(_handler_source(body))
    held = _message_handles(_hardened_fromstring(_package(body))[0])[1]
    assert (_LABEL_MARKER in src) is carried
    assert (held == frozenset()) is carried
    assert ('Send("OB_IN", msg.copy())' in src) is not carried
    assert ("raise NotImplementedError" in src) is carried
    if carried:
        assert "Send(" not in src  # no live send at all: not the input's, not the statement's


@pytest.mark.parametrize("tag", [*_CONTAINER_TAGS, "Switch", "List"])
@pytest.mark.parametrize("verb", sorted(_STATEMENT_VERBS))
def test_every_statement_verb_is_marked_on_every_element_but_a_line(tag: str, verb: str) -> None:
    """Each verb of the table, in its usual spelling, lower case and upper case, on each container,
    an unmodelled tag and a list wrapper. On a ``<Line>`` the same text is an ordinary statement."""
    for spelling in (_VERB_SPELLINGS[verb], verb, verb.upper()):
        data = f"{spelling} %OUT"
        src = _handler_body(_handler_source(_labelled(tag, data) + _SEND_INPUT))
        assert _LABEL_MARKER in src and "Send(" not in src, spelling
        line = _handler_body(_handler_source(_role_line(data) + _SEND_INPUT))
        assert _LABEL_MARKER not in line, spelling


def test_a_statement_in_a_try_or_a_list_wrapper_is_named_in_its_marker() -> None:
    """Neither prints its ``@Data`` anywhere else, so the marker carries the statement itself."""
    for tag in ("Try", "Actions"):
        src = _handler_body(_handler_source(_container(tag, _CLONE_LINE) + _SEND_COPY))
        assert src.count("MsgTreeCopy %ADT/ to %OUT/") == 1, tag
        assert "taken to be msg: MsgTreeCopy %ADT/ to %OUT/)" in src, tag


def test_a_send_in_a_block_label_is_never_a_delivery() -> None:
    """A ``MsgSend`` in a Block's ``@Data`` used to render as a live send of msg. It may never
    have run, so it is refused: no ``Send``, a raise where the send stood, and its outbound still
    declared for the hand-finish, as for any refused send."""
    body = _container("Block", _role_send("input-handle", "%ADT", "OB_LABEL"))
    src = _handler_source(body)
    assert "Send(" not in _handler_body(src) and 'outbound("OB_LABEL"' in src
    assert (
        "    # TODO: Corepoint MsgSend to OB_LABEL — hand-finish: MsgSend is not on a Line" in src
    )
    assert '    raise NotImplementedError("Corepoint import: MsgSend to OB_LABEL: ' in src
    assert _count_steps(_handler_steps(body), in_loop=False) == (0, ["MsgSend"], 0)
    # On a Call it is no call either: not counted as mapped, not labelled as an inlined list.
    call = _container("Call", _role_send("input-handle", "%ADT", "OB_LABEL"))
    assert _count_steps(_handler_steps(call), in_loop=False) == (0, ["MsgSend"], 0)
    assert "called list inlined" not in _handler_source(call)
    # The control: the same send on a Line under a prose Block is a delivery.
    line = _labelled("Block", "Section", _role_send("input-handle", "%ADT", "OB_LABEL"))
    assert 'sends.append(Send("OB_LABEL", msg.copy()))' in _handler_source(line)


@pytest.mark.parametrize("verb", sorted(_STATEMENT_VERBS - {"msgsend"}))
def test_a_call_carrying_a_statement_is_a_label_and_not_a_call(verb: str) -> None:
    """One rule for every element but a Line. A ``<Call>`` whose ``@Data`` is a statement names no
    list to inline, so it is not counted as a mapped call, whichever statement it is. Its body
    still renders beneath the label. The control is a Call that names a list. A ``MsgSend`` is
    left out: it is no label but a refused send, which the tests further down pin."""
    data = f"{_VERB_SPELLINGS[verb]} %ADT"
    call = _labelled("Call", data, '<Line Data="ItemClear %ADT/PID-19"/>')
    src = _handler_body(_handler_source(call))
    assert f"    # Corepoint Call: {data}\n" in src and "called list inlined" not in src
    assert '    set_field(msg, "PID-19", "")' in src
    assert _count_steps(_handler_steps(call), in_loop=False) == (1, [_VERB_SPELLINGS[verb]], 0)
    named = _labelled("Call", 'ActionListCall "Sub"', '<Line Data="ItemClear %ADT/PID-19"/>')
    assert "called list inlined" in _handler_source(named)
    assert _count_steps(_handler_steps(named), in_loop=False) == (2, [], 0)


_SIBLING_BRANCHES = {
    "if-else": ('<If Data="If (x)"><List/></If>', "Else"),
    "if-elseif": ('<If Data="If (x)"><List/></If>', "ElseIf (y)"),
    "try-catch": ("<Try><List/></Try>", "Catch"),
    "case-matching": ('<Case Data="ChooseFrom (x)"><List/></Case>', 'Matching "M"'),
}
# What sits between a construct and the branch marker written after it as a sibling. ``{S}`` is
# where a wrapper carries a statement; the control is the same text with no statement there.
_EMPTY_WRAPPERS = {
    "one-wrapper": "<List{S}/>",
    "two-wrappers-side-by-side": "<List{S}/><Actions{S}/>",
    "inner-of-two": "<List><List{S}/></List>",
    "outer-of-two": "<List{S}><List/></List>",
    "both-of-two": "<List{S}><List{S}/></List>",
    "innermost-of-three": "<List><List><List{S}/></List></List>",
    "middle-of-three": "<List><List{S}><List/></List></List>",
    "outermost-of-three": "<Actions{S}><List><List/></List></Actions>",
    "all-of-three": "<List{S}><Actions{S}><List{S}/></Actions></List>",
}
_FILLED = '<Line Data="ItemClear %ADT/PID-20"/>'
# A wrapper holding a statement of its own. On main it already orphans the branch, with or
# without a statement on the wrapper, and that is out of scope here: it must not get worse.
_FILLED_WRAPPERS = {
    "filled-one-wrapper": f"<List{{S}}>{_FILLED}</List>",
    "filled-inner-of-two": f"<List><List{{S}}>{_FILLED}</List></List>",
    "filled-outer-of-two": f"<List{{S}}><List>{_FILLED}</List></List>",
    "filled-beside-the-inner-of-two": f"<List>{_FILLED}<List{{S}}/></List>",
}
_WRAPPER_STATEMENT = ' Data="MsgLog %ADT"'
_ORPHAN = "with no enclosing construct"


def _sibling_arm(branch: str) -> str:
    """A branch ``<Line>`` holding a markup-free write and send, which no handle rule refuses."""
    return _labelled("Line", branch, _CLEAR + '<Line Data="MsgSend %ADT [OB_FLAT]"/>')


def _code(src: str) -> list[str]:
    """The lines of a rendered handler that are not comments: what runs, and how deep."""
    return [line for line in src.splitlines() if not line.lstrip().startswith("#")]


def _assert_the_markers_change_no_code(template: str, markers: int) -> str:
    """The rule the whole family below asks: a statement on a wrapper adds its counted marker and
    changes nothing else. The same code runs at the same indentation, and a branch is an orphan
    only where it is one with no statement there. Returns the marked handler body."""
    marked, control = (
        _handler_body(_handler_source(template.replace("{S}", statement)))
        for statement in (_WRAPPER_STATEMENT, "")
    )
    assert marked.count(_LABEL_MARKER) == markers
    assert _code(marked) == _code(control)
    assert marked.count(_ORPHAN) == control.count(_ORPHAN)
    return marked


@pytest.mark.parametrize("between", _EMPTY_WRAPPERS)
@pytest.mark.parametrize("pair", _SIBLING_BRANCHES)
def test_a_wrappers_marker_never_orphans_a_sibling_branch(pair: str, between: str) -> None:
    """A branch marker written after its construct as a sibling is adopted by it, and its body is
    then dead until someone writes the condition. An orphaned branch renders its body live. A
    wrapper's marker is no statement position, so the adoption does not see it: at any depth of
    wrapper, on the inner one or the outer, the branch is adopted exactly as it is with no
    statement there."""
    construct, branch = _SIBLING_BRANCHES[pair]
    template = construct + _EMPTY_WRAPPERS[between] + _sibling_arm(branch)
    src = _assert_the_markers_change_no_code(template, _EMPTY_WRAPPERS[between].count("{S}"))
    # main adopts this branch, so nothing of it runs at the handler's own level.
    assert _ORPHAN not in src
    assert not [
        line for line in src.splitlines() if line.startswith(("    sends.append", "    set_field"))
    ]
    assert '        sends.append(Send("OB_FLAT", msg.copy()))' in src


@pytest.mark.parametrize("between", _FILLED_WRAPPERS)
@pytest.mark.parametrize("pair", _SIBLING_BRANCHES)
def test_a_wrappers_marker_changes_nothing_where_main_already_orphans(
    pair: str, between: str
) -> None:
    """The control for the test above, and the limit it leaves. A wrapper with a statement of its
    own between a construct and its sibling branch orphans that branch on main, whatever the
    wrapper's ``@Data``. The marker neither repairs that nor adds to it. The orphan fails closed:
    its send sits under a dead placeholder, where main made it for every message (BACKLOG
    #2685)."""
    construct, branch = _SIBLING_BRANCHES[pair]
    template = construct + _FILLED_WRAPPERS[between] + _sibling_arm(branch)
    src = _assert_the_markers_change_no_code(template, 1)
    assert src.count(_ORPHAN) == 1
    assert '\n        sends.append(Send("OB_FLAT", msg.copy()))' in src
    assert '\n    sends.append(Send("OB_FLAT"' not in src


@pytest.mark.parametrize("between", ["<List{S}/>", "<List><List{S}/></List>"])
@pytest.mark.parametrize(
    "frame",
    [
        # A branch-group wrapper: an ``<If>`` with no ``@Data`` whose children are the branches.
        pytest.param(
            '<If><Line Data="If (x)"><List/></Line>{between}</If>{arm}', id="branch-group"
        ),
        # A ``<Line>`` carrying a nested list: its body is flattened to the Line's own level, so
        # a construct at the end of it adopts a branch written after the Line.
        pytest.param(
            '<Line Data="ItemClear %ADT/PID-18"><List>'
            '<If Data="If (x)"><List/></If>{between}</List></Line>{arm}',
            id="tail-of-a-line-body",
        ),
        # The wrapper holds the construct itself, and the branch follows the wrapper.
        pytest.param(
            '<List><If Data="If (x)"><List/></If>{between}</List>{arm}',
            id="wrapper-around-the-construct",
        ),
    ],
)
def test_a_marker_at_the_end_of_any_flattened_body_never_orphans_a_branch(
    frame: str, between: str
) -> None:
    """A marker reaches the list a branch is adopted in by more routes than a wrapper beside the
    construct. Each of them leaves the marker last in a body that is flattened to that level."""
    template = frame.replace("{between}", between).replace("{arm}", _sibling_arm("Else"))
    src = _assert_the_markers_change_no_code(template, 1)
    assert _ORPHAN not in src
    assert '        sends.append(Send("OB_FLAT", msg.copy()))' in src


def test_a_send_label_keeps_its_body_where_main_put_it() -> None:
    """main rendered a ``MsgSend`` in a Block's ``@Data`` as a live send and then its body at the
    Block's own level, so a construct ending that body adopted a branch written after the Block.
    The send is now refused. The body stays at that level, so the branch is still adopted and
    its send stays dead."""
    body = _labelled(
        "Block", "MsgSend %ADT [OB_LABEL]", '<If Data="If (x)"><List/></If>'
    ) + _sibling_arm("Else")
    src = _handler_body(_handler_source(body))
    assert _LABEL_MARKER in src and _ORPHAN not in src
    assert 'Send("OB_LABEL"' not in src
    assert '        sends.append(Send("OB_FLAT", msg.copy()))' in src
    assert not [line for line in src.splitlines() if line.startswith("    sends.append")]


@pytest.mark.parametrize("pair", _SIBLING_BRANCHES)
def test_a_branch_marker_holding_only_a_marked_wrapper_still_opens_its_branch(pair: str) -> None:
    """The in-body form. A branch marker written in its construct's own list opens a branch when
    it holds no statement, and what follows it is dead until the condition is written. A wrapper
    carrying a statement, inside that marker's ``<Line>``, adds a label marker and no statement.
    So the branch still opens, and the label marker leads it."""
    construct, branch = _SIBLING_BRANCHES[pair]
    opener = _labelled("Line", branch, "<List{S}/>")
    arm = _CLEAR + '<Line Data="MsgSend %ADT [OB_FLAT]"/>'
    template = construct.replace("<List/>", f"<List>{_FILLED}{opener}{arm}</List>")
    src = _assert_the_markers_change_no_code(template, 1)
    assert '        sends.append(Send("OB_FLAT", msg.copy()))' in src
    assert not [line for line in src.splitlines() if line.startswith("    sends.append")]
    assert next(line for line in src.splitlines() if _LABEL_MARKER in line).startswith(
        " " * 8 + "#"
    )


@pytest.mark.parametrize(
    ("outer", "label", "plain", "orphans"),
    [
        # main reads a ``<Call>`` with no ``@Data`` around a call as a branch-group and drops the
        # wrapper, so the If inside it adopts the Else written after it.
        pytest.param(
            "Call",
            _labelled("Call", "MsgLog %ADT"),
            _labelled("Call", 'ActionListCall "Sub"'),
            0,
            id="a-call-in-a-bare-call",
        ),
        # A bare ``<Block>`` around a call or a send is no branch-group on main. It stays a
        # label, and the Else after it is an orphan there, statement or no statement.
        pytest.param(
            "Block",
            _labelled("Call", "MsgLog %ADT"),
            _labelled("Call", 'ActionListCall "Sub"'),
            1,
            id="a-call-in-a-bare-block",
        ),
        pytest.param(
            "Block",
            _labelled("Block", "MsgSend %ADT [OB_LABEL]"),
            '<Line Data="MsgSend %ADT [OB_LABEL]"/>',
            1,
            id="a-send-in-a-bare-block",
        ),
    ],
)
def test_a_demoted_label_changes_no_shape_around_it(
    outer: str, label: str, plain: str, orphans: int
) -> None:
    """A Call becomes a plain label when its ``@Data`` is a statement, and a send there becomes a
    refused send. Whether the element around it is a branch-group is still read from the kind it
    had, so the tree keeps the shape it has with the plain call, or the plain send, in its place.
    Only the line of that send differs: a raise where the plain one delivers."""
    construct, branch = _SIBLING_BRANCHES["if-else"]
    marked, control = (
        _handler_body(
            _handler_source(f"<{outer}>{inner}{construct}</{outer}>" + _sibling_arm(branch))
        )
        for inner in (label, plain)
    )
    assert _LABEL_MARKER in marked and _LABEL_MARKER not in control

    def in_place(src: str, kind: str) -> list[str]:
        """The code, with a line of that send of ``kind`` cut to its indent and nothing else."""
        return [
            line[: len(line) - len(line.lstrip())] + "SEND"
            if "OB_LABEL" in line and line.lstrip().startswith(kind)
            else line
            for line in _code(src)
        ]

    assert in_place(marked, "raise NotImplementedError(") == in_place(control, "sends.append(")
    assert marked.count(_ORPHAN) == control.count(_ORPHAN) == orphans


def test_demoting_a_handlers_only_visible_send_adds_no_trailing_send() -> None:
    """A handler with no send the render reaches ends on ``return Send(...)`` for every
    destination in its tree. Main left one kind of send in the tree unrendered: a send in a
    branch that another branch holds. So when a send off a Line is the handler's only visible
    send, refusing it must not move the handler to that form. It is still a send, so the handler
    keeps its ``sends`` list, and delivers nothing. The control is the same list with that send
    on a Line. The branch of a branch now renders, dead, as an orphan (the branch-of-a-branch
    closing return)."""
    hidden = (
        '<Block Data="Matching &quot;M&quot;"><Line Data="Matching &quot;M&quot;"/>'
        '<Line Data="MsgSend %ADT [OB_HIDDEN]"/></Block>'
    )
    marked, control = (
        _handler_body(_handler_source(f"<Case>{hidden}{send}</Case>"))
        for send in (
            _labelled("Block", "MsgSend %ADT [OB_LABEL]"),
            '<Line Data="MsgSend %ADT [OB_LABEL]"/>',
        )
    )
    assert _LABEL_MARKER in marked and 'Send("OB_LABEL"' not in marked
    for handler in (marked, control):
        assert _enclosing(handler, "OB_HIDDEN").lstrip().startswith("if False:")
    assert "    return sends" in marked and "    return sends" in control
    assert _ORPHAN in _enclosing(control, "OB_HIDDEN") and 'Send("OB_LABEL", msg.copy())' in control


_SEND_OUT = _role_send("other-handle", "%OUT", "OB_R")
_NO_DESTINATION = "    return None  # TODO: Corepoint export named no destination for this handler"


@pytest.mark.parametrize("tag", ["Block", "Call"])
def test_a_send_off_a_line_is_refused_aloud_and_never_filters_in_silence(tag: str) -> None:
    """The Lander's second hold on PR 1938. A lone role-marked send of a handle that is not msg,
    in a Block's or a Call's ``@Data``, with no copy into that handle. main refuses it with a
    raise, so the message goes to ERROR. Rendered as a label and a comment, it left a handler
    that returned an empty list: FILTERED, with nobody told. It is a refused send where main put
    one, with its outbound still declared for the hand-finish, and it counts unmapped once."""
    body = _container(tag, _SEND_OUT)
    src = _handler_source(body)
    lines = _handler_body(src).splitlines()
    refusals = [i for i, line in enumerate(lines) if line.startswith("    raise ")]
    assert len(refusals) == 1
    raised = lines[refusals[0]]
    assert raised.startswith('    raise NotImplementedError("Corepoint import: MsgSend to OB_R: ')
    assert _LABEL_MARKER in raised
    todo = lines[refusals[0] - 1]
    assert todo.startswith("    # TODO: Corepoint MsgSend to OB_R — hand-finish: ")
    assert _LABEL_MARKER in todo and todo.endswith('(MsgSend %OUT to connection "OB_R")')
    assert "Send(" not in _handler_body(src) and 'outbound("OB_R"' in src
    assert _count_steps(_handler_steps(body), in_loop=False) == (0, ["MsgSend"], 0)


def test_a_catch_never_swallows_the_refusal_of_a_send_off_a_line() -> None:
    """A refused send in a ``try`` keeps the guard main gives it: every Catch renders as
    ``except Exception:``, which would catch the refusal and run the Catch body in its place."""
    body = f'<Try><List>{_container("Block", _SEND_OUT)}<Line Data="Catch"/>{_CLEAR}</List></Try>'
    src = _handler_body(_handler_source(body))
    guard = (
        "    except NotImplementedError:  # a refused MsgSend above — never caught\n        raise\n"
    )
    assert "        raise NotImplementedError(" in src and guard in src
    assert src.index(guard) < src.index("    except Exception:")


@pytest.mark.parametrize(
    "data",
    [
        pytest.param("MsgSend %OUT", id="no-markup"),
        pytest.param(
            _span("keyword", "MsgSend") + " " + _span("other-handle", "%OUT"), id="role-marked"
        ),
    ],
)
@pytest.mark.parametrize("tag", ["Block", "Call"])
def test_a_send_off_a_line_naming_no_destination_keeps_mains_loud_ending(
    tag: str, data: str
) -> None:
    """A send that names no destination selects no ``sends`` list on main, and the handler ends on
    the ``return None`` that says no destination was named. Off a Line it keeps that ending, and
    never a bare ``return sends``. It is refused as any other send off a Line is."""
    src = _handler_body(_handler_source(_labelled(tag, data)))
    assert src.rstrip("\n").endswith("\n" + _NO_DESTINATION)
    assert "sends" not in src
    assert (
        '    raise NotImplementedError("Corepoint import: MsgSend (no destination named): ' in src
    )


@pytest.mark.parametrize("tag", ["Block", "Call"])
def test_a_send_off_a_line_is_refused_even_where_main_delivered_it(tag: str) -> None:
    """main sent msg for a send of the input handle in a Block's ``@Data``. It may never have
    run, so it is no delivery. A refusal is the loud way to say so: nothing is sent, and nothing
    is filtered in silence either."""
    for send in (_role_send("input-handle", "%ADT", "OB_R"), _role_line("MsgSend %ADT [OB_R]")):
        src = _handler_body(_handler_source(_container(tag, send)))
        assert "Send(" not in src and "    raise NotImplementedError(" in src, send
        assert src.rstrip("\n").endswith("\n    return sends"), send


def test_a_wrappers_marker_stays_where_the_wrapper_sat() -> None:
    """Source order. A marker is not moved ahead of a construct it follows. Where that construct
    adopts a branch written after the wrapper, the marker follows the whole chain."""
    construct, branch = _SIBLING_BRANCHES["if-else"]

    def order(body: str) -> list[str]:
        lines = _handler_body(_handler_source(body)).splitlines()
        named = {"    if ": "if", "    elif ": "else", _LABEL_MARKER: "marker", "PID-21": "next"}
        return [name for line in lines for text, name in named.items() if text in line]

    after = '<Line Data="ItemClear %ADT/PID-21"/>'
    for nesting in ("one-wrapper", "inner-of-two"):
        between = _EMPTY_WRAPPERS[nesting].replace("{S}", _WRAPPER_STATEMENT)
        assert order(construct + between + after) == ["if", "marker", "next"]
        arm = _sibling_arm(branch)
        assert order(construct + between + arm + after) == ["if", "else", "marker", "next"]


def test_a_hostile_label_statement_cannot_escape_its_marker() -> None:
    """The statement is untrusted export text. It rides in a comment, flattened and elided."""
    hostile = "MsgTreeCopy %NEW/ to %ADT/\nimport os  # " + "x" * 5000
    src = _handler_source(_labelled("Try", hostile) + _SEND_INPUT)
    compile(src, "generated.py", "exec")
    assert "\nimport os" not in src
    marker = next(line for line in src.splitlines() if _LABEL_MARKER in line)
    assert "MsgTreeCopy %NEW/ to %ADT/ import os" in marker and len(marker) < 400


@pytest.mark.parametrize("tag", _CONTAINER_TAGS)
def test_a_statement_label_keeps_the_whole_list_gate_closed(tag: str) -> None:
    """The gate admits a ``<Block>`` only with no label, and no construct at all. So a list holding
    such a container never binds a local: it takes the step 1 path, where the rule above applies.
    The same list without the container opens the gate, which
    ``test_an_enclosing_element_with_an_unread_attribute_closes_the_gate`` shows as its control."""
    body = _CLONE_WRITE_SEND + _container(tag, _CLONE_LINE)
    root = _hardened_fromstring(_package(body))
    assert (
        _understood_list(root[0], {child: parent for parent in root.iter() for child in parent})
        is None
    )
    src = _handler_body(_handler_source(body))
    assert "_msg = " not in src and "Send(" not in src


def test_a_send_of_a_clone_only_a_label_names_raises_when_the_handler_runs(tmp_path: Path) -> None:
    with pytest.raises(NotImplementedError, match="MsgSend delivers %OUT"):
        _run_handler(tmp_path, _container("Block", _CLONE_LINE) + _SEND_COPY)


def test_a_marked_label_statement_is_counted_and_the_module_passes_check(tmp_path: Path) -> None:
    export = tmp_path / "pkg.xml"
    export.write_text(_package(_container("Block", _CLONE_LINE) + _SEND_COPY), encoding="utf-8")
    summary = import_corepoint(export, tmp_path / "out").to_json()
    assert (summary["total_mapped"], summary["total_unmapped"]) == (0, 2)
    assert run_checks(tmp_path / "out", run_lint=False).ok


def test_the_statement_verb_table_holds_every_verb_the_importer_reads_on_a_line() -> None:
    """A verb added to the role-parsed step 1 mapping or to the gate's allow-list must join the
    table too, or its statement off a Line would go back to being a label. The table is kept
    apart from both, so taking a verb OFF the allow-list, which narrows the gate, cannot shrink
    it. These are the two tables this test can read: a verb the importer names only in code,
    as the scan names ``msgtreecopy``, is pinned by name."""
    assert {verb.lower() for verb in _UNDERSTOOD} | set(_VERB_CONNECTIVES) <= _STATEMENT_VERBS
    assert "msgtreecopy" in _STATEMENT_VERBS
    assert set(_VERB_SPELLINGS) == _STATEMENT_VERBS


def test_the_container_tags_under_test_are_the_importers_own() -> None:
    """A container tag the importer gains must gain its cases here too."""
    assert {tag.lower() for tag in _CONTAINER_TAGS} == set(_CONTAINER_KIND_BY_TAG)


def test_generated_xml_module_compiles_and_passes_check(tmp_path: Path) -> None:
    """The emitted module parses, passes ``messagefoundry check``, and wires through the loader."""
    from messagefoundry.config.wiring import load_config

    result = import_corepoint(FIXTURES / "acme_adt_package.xml", tmp_path)
    assert result.channels[0].filename == "IB_ACME_ADT.py"
    written = (tmp_path / "IB_ACME_ADT.py").read_text(encoding="utf-8")
    compile(written, "IB_ACME_ADT.py", "exec")

    report = run_checks(tmp_path, run_lint=False)
    validate = next(r for r in report.results if r.name == "validate")
    assert validate.ok, validate.detail
    assert report.ok

    registry = load_config(tmp_path)
    assert "IB_ACME_ADT" in registry.inbound
    assert "OB_ACME_ADT" in registry.outbound
    # Placeholder wiring binds nothing: an unfinished import can never open a socket or poll a path.
    assert registry.inbound["IB_ACME_ADT"].deployed is False
    assert registry.outbound["OB_ACME_ADT"].deployed is False


def test_every_statement_is_accounted_for(tmp_path: Path) -> None:
    """Count-and-log: mapped + unmapped + disabled covers the fixture, nothing silently vanishes."""
    result = import_corepoint(FIXTURES / "acme_adt_package.xml", tmp_path)
    summary = result.to_json()
    # 9 vocabulary calls + 8 control constructs (for, break, if, elif, else, try, except, call)
    # from the flat list, + 3 vocabulary calls from the role list.
    assert summary["total_mapped"] == 20
    # 3 unmapped verbs from the flat list + its MsgSend, refused (BACKLOG #5556) + 5 role statements
    # the guards correctly refuse to map.
    assert summary["total_unmapped"] == 9
    assert summary["total_disabled"] == 1
    # The whole fixture is accounted for: every source element lands in exactly one bucket.
    assert summary["total_mapped"] + summary["total_unmapped"] + summary["total_disabled"] == 30


def test_parse_any_sniffs_xml_versus_json() -> None:
    """A leading ``<`` selects the validated XML layer; anything else stays on the legacy model."""
    assert parse_any(_acme_package())[0].source_format == "xml"
    # A UTF-8-with-BOM export (the Windows default) must not defeat the sniff or the parse.
    assert parse_any("﻿" + _acme_package())[0].source_format == "xml"
    assert parse_any("\n  " + _package('<Line Data="ItemClear %ADT/PID-19"/>'))[
        0
    ].source_format == ("xml")
    assert parse_any(_acme_export())[0].source_format == "json"


def test_unmodelled_subtrees_are_tolerated_not_crashed() -> None:
    """``<Connection>``/``<Codeset>``/``<OtherObjects>`` are ignored — a real package carries them."""
    channels = parse_package(_acme_package())
    assert len(channels) == 1 and len(channels[0].handlers) == 2


def test_malformed_or_hostile_xml_raises_cleanly() -> None:
    """Untrusted input: malformed XML, an entity payload, and an empty package are clean errors."""
    with pytest.raises(CorepointImportError):
        parse_package("<Package><ActionList>")  # not well-formed
    with pytest.raises(CorepointImportError):
        parse_package("<Package/>")  # nothing to import
    # A DOCTYPE is rejected outright, so a billion-laughs payload can never expand.
    billion = (
        '<!DOCTYPE p [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>'
        '<Package><ActionList Name="T"><List><Line Data="&b;"/></List></ActionList></Package>'
    )
    with pytest.raises(CorepointImportError):
        parse_package(billion)


def test_pathologically_nested_export_is_refused_cleanly() -> None:
    """The list→statement walk is mutually recursive: depth is bounded, not left to blow the stack."""
    depth = 200
    body = "<List>" * depth + '<Line Data="ItemClear %ADT/PID-19"/>' + "</List>" * depth
    with pytest.raises(CorepointImportError, match="levels deep"):
        parse_package(f'<Package><ActionList Name="T">{body}</ActionList></Package>')


def test_an_element_with_no_statement_is_reported_not_skipped() -> None:
    """A silently-ignored element is exactly the accept-and-drop this importer refuses."""
    src = _handler_source("<Line/>")
    assert "# TODO: Corepoint Line — hand-finish (<Line> carries no statement to translate)" in src


# --- the ROLE layer: @Data markup is semantic, not decorative (#105 verb coverage) ------------
#
# The rich-text wrapper carries semantic role classes, so the markup IS the parse the exporter already
# computed. Flattening it fuses the operator's prose into the statement and hides the operand roles —
# which is why the flat tokenizer sees hundreds of shapes per verb where the roles show a handful.


def _role_handler() -> str:
    """The generated body of the fixture's role-grammar action-list."""
    src = generate_module(parse_package(_acme_package())[0])
    return src.split("def acme_adt_role_grammar")[-1]


def test_roles_separate_operands_from_prose_and_labels() -> None:
    """A path's human label and the operator's description are text, never operands."""
    data = (
        "<span class='keyword'>ItemCopy</span> <span class='literal'>\"ACME\"</span> to "
        "<span class='input-handle'>%ADT</span><span class='path'>/MSH-6 (Receiving Facility)</span>"
        "<span class='description'>stamp it</span>"
    )
    tokens = parse_roles(data)
    assert _role_verb(tokens) == "ItemCopy"
    assert _role_prose(tokens) == "stamp it"
    operands = _operands_from_roles(tokens)
    # Two operands only: the label and the description are NOT among them.
    assert [(o.kind, o.text) for o in operands] == [
        ("literal", "ACME"),
        ("path", "/MSH-6 (Receiving Facility)"),
    ]
    # The path is addressed against the handle that precedes it, and that handle is the input.
    assert operands[1].handle == "%ADT" and operands[1].primary
    # The literal span carried its own quotes; they are stripped exactly once.
    assert operands[0].quoted


def test_markup_free_data_falls_back_to_the_flat_tokenizer() -> None:
    """An export without role markup must keep working — the role layer is additive, not a rewrite."""
    assert parse_roles("ItemCopy %ADT/PID-5.1 %ADT/NK1-2.1") == ()


def test_corepoint_dash_coordinates_translate_to_message_paths() -> None:
    """Corepoint writes ``PID-5-1`` where :class:`Message` writes ``PID-5.1`` — a mechanical rewrite.

    Nothing in a real export is dot-separated, so without this every path looks like an unresolvable
    named node and no field statement can map at all."""
    assert _corepoint_path("/PID-5-1 (Patient Name)") == "PID-5.1"
    assert _corepoint_path("/PID-3-1-2") == "PID-3.1.2"
    assert _corepoint_path("/MSH-6") == "MSH-6"
    assert _corepoint_path("/PID-5.1") == "PID-5.1"  # already dotted: accepted unchanged
    # A named tree node carries no coordinates and is NEVER guessed at.
    assert _corepoint_path("/Patient/FamilyName (Family Name)") is None
    assert _corepoint_path("/OBX") is None  # a bare segment is not a field
    assert _corepoint_segment("/OBX (Observation)") == "OBX"


def test_role_statements_map_onto_the_vocabulary() -> None:
    """The three genuinely-equivalent field verbs emit real vocabulary calls from role markup."""
    body = _role_handler()
    assert 'set_field(msg, "MSH-6", "ACME")' in body  # a constant source IS a set
    assert 'set_field(msg, "PID-19", "")' in body  # clearing IS setting empty
    # ItemAppend is VALUE-first / target-second, and PID-3-1 became PID-3.1.
    assert 'append_to_field(msg, "PID-3.1", "_IMPORTED")' in body
    # The literal's own quotes are not doubled into the generated string.
    assert '\\"' not in body


def test_a_cross_message_write_never_becomes_a_msg_set() -> None:
    """A write to another message tree is refused: ``msg`` is the message this Handler delivers.

    A Corepoint action-list manipulates several messages at once; a Handler has exactly one. Rendering
    a write to a *different* tree as ``msg.set`` would silently mutate the wrong message — so it is a
    marker that names the cause, never a call."""
    body = _role_handler()
    assert "cross-message" in body
    assert 'set_field(msg, "MSH-5"' not in body


def test_declines_name_the_cause_rather_than_a_generic_hand_finish() -> None:
    """A migrator triages 5,000 TODOs by their REASON — an undifferentiated marker is unusable."""
    body = _role_handler()
    assert "segment can repeat" in body  # OBX-11
    assert "MSH-1/MSH-2" in body  # the framing fields
    assert "$variable" in body
    assert "no HL7 field coordinates" in body  # a named tree node


def test_a_repeating_segment_and_the_framing_fields_are_never_written() -> None:
    """``Message.set`` writes occurrence 1, which would corrupt silently, and refuses a delimiter
    change to MSH-1/MSH-2 (BACKLOG #5972), which would fail the Handler at run time."""
    body = _role_handler()
    assert 'set_field(msg, "OBX-11"' not in body
    assert 'set_field(msg, "MSH-1"' not in body


@pytest.mark.parametrize(
    ("path", "framing"),
    [
        ("MSH-1", True),
        ("MSH-2", True),
        ("MSH-2.1", True),
        ("msh-1.1", True),
        ("MSH-01", True),
        ("MSH-02.1", True),
        ("BHS-2", True),
        ("FHS-1", True),
        ("MSH-3", False),
        ("MSH-12", False),
        ("MSH-21.1", False),
        ("PID-1", False),
    ],
)
def test_a_framing_path_covers_components_and_batch_headers(path: str, framing: bool) -> None:
    """BACKLOG #5972: ``Message.set`` refuses a delimiter change at a component of MSH-1/MSH-2 and
    at a BHS/FHS header's fields 1 and 2 too, so the importer never emits a write to any of them."""
    from messagefoundry_toolkit.corepoint_import import _is_framing_path, _writable

    assert _is_framing_path(path) is framing
    if framing:
        assert not _writable(path)


@pytest.mark.parametrize(
    ("verb", "operands"),
    [
        ("ItemClear", ["%ADT/MSH-2"]),
        ("ItemCopy", ["%ADT/PID-5", "%ADT/MSH-2"]),
        ("ItemCopy", ['"#"', "%ADT/MSH-1"]),
        ("ItemAppend", ["%ADT/BHS-2", '"x"']),
    ],
)
def test_the_flat_mapping_never_writes_a_framing_field(verb: str, operands: list[str]) -> None:
    """The markup-free mapping declines a write to a delimiter field too (BACKLOG #5972)."""
    from messagefoundry_toolkit.corepoint_import import UnmappedAction, _map_statement

    mapped = _map_statement(verb, operands, f"{verb} {' '.join(operands)}")
    assert isinstance(mapped, UnmappedAction)


def test_a_declined_statement_emits_no_live_stub() -> None:
    """The old ``msg.set(p, msg.field(p) or "")`` passthrough was NOT inert.

    ``Message.set`` raises ``KeyError`` on an absent segment, and on a present segment with an absent
    field it materialises the field and its empty components on the wire — so a line whose only job was
    to stay visible could dead-letter the message or change it. The target rides into the comment."""
    body = _role_handler()
    assert "msg.field(" not in body
    assert "intended target OBX-11" in body


def test_the_operators_prose_is_preserved_as_a_comment() -> None:
    """``description``/``comment`` spans are lifted OUT of the statement and kept beside the step."""
    assert "# Corepoint Comment: stamp the receiving facility" in _role_handler()


def test_a_branch_group_wrapper_does_not_emit_a_second_dead_conditional() -> None:
    """The export writes ``<If>`` with no ``@Data``, holding one child per branch.

    Emitting a construct for the wrapper too wrapped an already-complete if/elif/else chain in a
    second, condition-less ``if False:`` — and counted it as a mapped step it never was."""
    src = _handler_source(
        '<If><Line Data="If (%ADT/PID-8 = &quot;M&quot;)">'
        '<List><Line Data="ItemClear %ADT/PID-19"/></List></Line>'
        '<Line Data="Else"><List><Line Data="ItemClear %ADT/PID-22"/></List></Line></If>'
    )
    # Exactly ONE chain opener — counted per line, since "elif False:" contains "if False:".
    openers = [ln for ln in src.splitlines() if ln.strip().startswith("if False:")]
    assert len(openers) == 1
    assert 'set_field(msg, "PID-19", "")' in src
    ast.parse(src)


# --- the four never-silently-drop defects (adversarial review, #105) --------------------------
#
# Each test below FAILS on the pre-fix module: a @Disabled action-list came back ON as live code, and
# three distinct paths dropped a source element with its whole subtree — no marker, no count. They are
# the sharp edge of the module's stated contract, so they are pinned individually.


def test_disabled_action_list_is_never_emitted_as_live_code(tmp_path: Path) -> None:
    """``@Disabled`` on the ``<ActionList>`` switches the WHOLE list off — the statement-level check
    never sees that element, so without an explicit ancestor walk an operator who switched a list off
    before exporting got it silently switched back ON: live transform, live ``Send``, a declared
    outbound, a router forwarding to it, and ``total_disabled: 0`` telling the human nothing."""
    xml = (
        '<Package Name="P"><ActionList Name="T" Disabled="1"><List>'
        '<Line Data="ItemCopy %ADT/PID-5.1 %ADT/NK1-2.1"/>'
        '<Line Data="MsgSend $o [OB_A]"/>'
        "</List></ActionList></Package>"
    )
    channel = parse_package(xml)[0]
    handler = channel.handlers[0]
    assert handler.disabled is True
    # Nothing live: no destination collected, so no outbound is declared and no trailing Send appears.
    assert handler.destinations == ()
    assert channel.destinations == ()

    src = generate_module(channel)
    # Nothing live, proved structurally: the handler's body carries no call of any kind.
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "t")
    calls = [n for stmt in fn.body for n in ast.walk(stmt) if isinstance(n, ast.Call)]
    assert not calls  # the @handler(...) decorator is on the def, not in the body
    assert "copy_field(msg," not in src  # the live call form (the pseudo-source form has no msg)
    assert "sends.append(" not in src
    assert "outbound(" not in src
    assert "from messagefoundry.actions import" not in src  # no vocabulary is used at all
    # A visible marker naming the disabled scope, and the subtree preserved as pseudo-source.
    assert "# DISABLED in Corepoint (@Disabled)" in src
    assert "#   ActionList: T" in src
    assert "ItemCopy -> copy_field" in src
    assert "MsgSend: MsgSend $o [OB_A]" in src
    # The router does not forward to a switched-off list, and says so rather than dropping the name.
    assert "# DISABLED in Corepoint (@Disabled) — NOT routed: t" in src
    assert "return []  # TODO: Corepoint routing" in src

    export = tmp_path / "disabled_list.xml"
    export.write_text(xml, encoding="utf-8")
    result = import_corepoint(export, tmp_path / "out")
    assert result.total_disabled == 1
    assert result.total_mapped == 0
    assert result.to_json()["total_disabled"] == 1


def test_disabled_package_disables_every_action_list_beneath_it() -> None:
    """``@Disabled`` marks a SUBTREE: on ``<Package>`` it switches off every list it encloses."""
    src = generate_module(
        parse_package(
            '<Package Name="P" Disabled="1"><ActionList Name="T"><List>'
            '<Line Data="ItemCopy %ADT/PID-5.1 %ADT/NK1-2.1"/>'
            "</List></ActionList></Package>"
        )[0]
    )
    assert "copy_field(msg," not in src
    assert "ItemCopy -> copy_field" in src  # preserved as pseudo-source, not lost
    assert "#   Package: P" in src
    assert "# DISABLED in Corepoint (@Disabled) — NOT routed: t" in src
    ast.parse(src)


def test_a_disabled_action_list_still_passes_the_check_gate(tmp_path: Path) -> None:
    """The switched-off module must still be a loadable config — a comment-only handler that filters —
    and the switched-off ``MsgSend`` must not have opened an outbound in the real registry."""
    from messagefoundry.config.wiring import load_config

    export = tmp_path / "off.xml"
    export.write_text(
        '<Package Name="P"><ActionList Name="T" Disabled="1"><List>'
        '<Line Data="ItemClear %ADT/PID-19"/>'
        '<Line Data="MsgSend $o [OB_A]"/>'
        "</List></ActionList></Package>",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    import_corepoint(export, out)
    report = run_checks(out, run_lint=False)
    assert report.ok, [r.detail for r in report.results if not r.ok]
    registry = load_config(out)
    assert "IB_P" in registry.inbound
    # The disabled list named a destination; wiring it would be the switched-off send coming back on.
    assert registry.outbound == {}


def test_an_unmodelled_element_in_a_list_is_reported_with_its_subtree() -> None:
    """An element inside a ``<List>`` is a STATEMENT position: an unmodelled tag there must not be
    skipped. The pre-fix ``continue`` dropped the element *and its whole subtree* — no marker, no
    count — justified by ``<Connection>``/``<Codeset>``/``<DataPoint>``, which are ``<Package>``-level
    subtrees that never appear inside a ``<List>`` at all."""
    src = _handler_source(
        '<Line Data="ItemCopy %ADT/PID-5.1 %ADT/NK1-2.1"/>'
        '<Switch Data="Switch (%ADT/PID-8)"><List>'
        '<Line Data="ItemClear %ADT/PID-11.1"/>'
        "</List></Switch>"
    )
    assert "# TODO: Corepoint <Switch> — element not modelled" in src
    assert "the element's own scope is lost" in src
    # The subtree survives — the nested statement still maps, rather than vanishing with its parent.
    assert 'set_field(msg, "PID-11.1", "")' in src
    ast.parse(src)


def test_an_unmodelled_element_is_counted_never_silently_skipped(tmp_path: Path) -> None:
    """A ``<Lines>`` typo carries a real statement: reported by tag and counted (count-and-log)."""
    export = tmp_path / "typo.xml"
    export.write_text(
        '<Package Name="P"><ActionList Name="T"><List>'
        '<Lines Data="ItemClear %ADT/PID-11.1"/>'
        '<Line Data="ItemClear %ADT/PID-19"/>'
        "</List></ActionList></Package>",
        encoding="utf-8",
    )
    result = import_corepoint(export, tmp_path / "out")
    assert result.channels[0].unmapped_classes == ("Lines",)
    assert result.total_unmapped == 1
    assert result.total_mapped == 1  # only the well-formed <Line> is claimed as shipped
    # The lost statement's own text rides into the marker, so nothing about it is unrecoverable.
    assert "ItemClear %ADT/PID-11.1" in result.channels[0].source


def test_a_statement_beside_a_nested_list_is_not_discarded() -> None:
    """A container's direct statement children are SIBLINGS of its ``<List>``: taking only the
    wrapper's children (the moment any wrapper exists) discarded them — here an ``Else`` marker and
    its entire branch body vanished, leaving only the if-branch."""
    src = _handler_source(
        '<If Data="If (%ADT/PID-8 = &quot;M&quot;)">'
        '<List><Line Data="ItemClear %ADT/PID-19"/></List>'
        '<Line Data="Else"/>'
        '<Line Data="ItemClear %ADT/PID-22"/>'
        "</If>"
    )
    assert 'set_field(msg, "PID-19", "")' in src
    assert "# TODO: Corepoint Else" in src
    assert 'set_field(msg, "PID-22", "")' in src
    ast.parse(src)


def test_else_under_a_dead_condition_is_not_emitted_as_a_live_branch() -> None:
    """A bare ``else:`` beneath a dead ``if False:`` runs its body for EVERY message.

    The conditions are deliberate placeholders (a Corepoint condition is not a Python expression), so
    the fallback must be dead too — otherwise the import inverts the source: the branch the export took
    only sometimes becomes the branch that always runs. Rendered ``elif False:`` until a human writes
    the real condition."""
    src = _handler_source(
        '<If Data="If (%ADT/PID-8 = &quot;M&quot;)">'
        '<List><Line Data="ItemClear %ADT/PID-19"/>'
        '<Line Data="Else"/>'
        '<Line Data="ItemClear %ADT/PID-22"/></List>'
        "</If>"
    )
    assert "if False:" in src
    # The whole chain is inert: no branch of it can execute. Checked per LINE, because the marker
    # text itself mentions ``else:`` when it tells the migrator what to restore.
    assert not [ln for ln in src.splitlines() if ln.strip().startswith("else:")]
    assert "elif False:" in src
    assert "would run this branch for EVERY message" in src
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            assert node.orelse == [] or isinstance(node.orelse[0], ast.If), (
                "an if-chain whose conditions are dead placeholders must carry no live else branch"
            )


def test_a_send_statement_keeps_its_nested_body() -> None:
    """The ``send`` path returned only the ``Send`` and dropped ``*body`` — unlike ``break``/``exit``
    beside it, which have always carried theirs."""
    src = _handler_source(
        '<Line Data="MsgSend $o [OB_A]"><List><Line Data="ItemClear %ADT/PID-19"/></List></Line>'
    )
    assert 'sends.append(Send("OB_A", msg.copy()))' in src
    assert 'set_field(msg, "PID-19", "")' in src
    ast.parse(src)


def test_cli_imports_the_xml_package(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """``messagefoundry import corepoint`` drives the XML path end to end and reports the accounting."""
    from messagefoundry_toolkit.__main__ import main

    out = tmp_path / "config"
    code = main(
        [
            "import",
            "corepoint",
            str(FIXTURES / "acme_adt_package.xml"),
            "--out",
            str(out),
            "--json",
        ]
    )
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["total_mapped"] == 20
    assert summary["total_unmapped"] == 9
    assert summary["total_disabled"] == 1
    assert (out / "IB_ACME_ADT.py").is_file()


def test_cli_reports_a_malformed_export_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Untrusted input: a broken export is a clean error + exit 1, never an uncaught traceback."""
    from messagefoundry_toolkit.__main__ import main

    bad = tmp_path / "broken.xml"
    bad.write_text("<Package><ActionList>", encoding="utf-8")
    code = main(["import", "corepoint", str(bad), "--out", str(tmp_path / "out"), "--json"])
    assert code == 1
    assert "well-formed XML" in capsys.readouterr().out


def test_hostile_xml_values_cannot_inject_code() -> None:
    """A ``@Data`` carrying a newline rides into an escaped literal / a flattened comment (AC-5)."""
    # &#10; is a character reference, so it survives XML attribute-value normalization as a real
    # newline — the sharpest available test of both the literal and the comment escape paths.
    src = _handler_source(
        # strip_markup leaves it unchanged, so the write takes the flat reading and maps, and its
        # literal is the escape path under test (ADR 0086 §2(b″), BACKLOG #5556).
        '<Line Data="ItemCopy &quot;A&#10;import os&quot; %ADT/MSH-6"/>'
        '<Line Data="ItemCustomScript %ADT/OBX-5&#10;os.system(&amp;quot;pwned&amp;quot;)"/>'
    )
    assert "\nimport os" not in src
    assert "\nos.system(" not in src
    assert 'set_field(msg, "MSH-6", "A\\nimport os")' in src  # escaped, inert literal
    ast.parse(src)  # still one well-formed module — no literal or comment breakout


# --- a <List>/<Actions> wrapper carrying @Disabled (BACKLOG #2526) --------------------------------
#
# A disabled wrapper used to be flattened into its parent's steps with no ``@Disabled`` check, so
# the statements an operator switched off came back as live code, and the handle scan walked them
# so that it agreed with that render. A wrapper is now judged by the rule every other element is,
# in the render and in the scan alike. All fixtures are synthetic.

_SWITCHED_OFF = '<Line Data="ItemClear %ADT/PID-19"/>' + _role_send(
    "other-handle", "%OUT", "OB_OFF"
)


@pytest.mark.parametrize(
    "wrapped",
    [
        pytest.param('<List Disabled="1">{x}</List>', id="list"),
        pytest.param('<Actions Disabled="true">{x}</Actions>', id="actions"),
        pytest.param('<List><List Disabled="1">{x}</List></List>', id="inside-a-live-wrapper"),
        pytest.param('<List Disabled="1"><List>{x}</List></List>', id="around-a-live-wrapper"),
    ],
)
def test_a_disabled_list_wrapper_renders_its_statements_commented_out(wrapped: str) -> None:
    """The row's closing test. The wrapper's statements render as commented-out pseudo-source and
    count as one disabled element. The scan agrees: the send the render no longer emits is not a
    delivery, so the input is the one message the list sends and the write before it maps."""
    body = _WRITE_INPUT + wrapped.replace("{x}", _SWITCHED_OFF) + _SEND_INPUT
    src = _handler_source(body)
    handler = _handler_body(src)
    assert "    # DISABLED in Corepoint (@Disabled)" in handler
    # Preserved for review, as comments, and nowhere as code.
    assert [line for line in handler.splitlines() if "PID-19" in line and "#" in line]
    assert "OB_OFF" in handler
    assert not [line for line in _code(handler) if "PID-19" in line or "OB_OFF" in line]
    assert "raise NotImplementedError" not in handler
    assert 'outbound("OB_OFF"' not in src  # a switched-off send declares no outbound
    assert _message_handles(_hardened_fromstring(_package(body))[0]) == (
        frozenset({"%ADT"}),
        frozenset({"%ADT"}),
    )
    assert '    set_field(msg, "MSH-6", "X")' in handler
    assert '    sends.append(Send("OB_IN", msg.copy()))' in handler
    assert _count_steps(_handler_steps(body), in_loop=False) == (2, [], 1)
    ast.parse(src)


@pytest.mark.parametrize("value", ["1", "true", "YES", "2", "", "0", "false", "No"])
def test_a_wrapper_and_a_statement_are_judged_disabled_by_one_rule(value: str) -> None:
    """``Disabled=""`` and the falsey spellings leave a statement live, and every other value
    switches it off. A wrapper carrying the same value goes the same way."""
    live = '    set_field(msg, "PID-19", "")'
    line = _handler_body(
        _handler_source(f'<Line Disabled="{value}" Data="ItemClear %ADT/PID-19"/>')
    )
    wrapper = _handler_body(
        _handler_source(f'<List Disabled="{value}"><Line Data="ItemClear %ADT/PID-19"/></List>')
    )
    assert (live in wrapper) is (live in line)
    assert ("DISABLED in Corepoint" in wrapper) is ("DISABLED in Corepoint" in line)
    assert (live in line) is (value.lower() in ("", "0", "false", "no"))


@pytest.mark.parametrize("pair", _SIBLING_BRANCHES)
def test_a_disabled_wrapper_between_a_construct_and_its_branch_orphans_nothing(pair: str) -> None:
    """A disabled wrapper holding a step that runs nothing leaves nothing between a construct and
    a sibling branch, so it must not orphan the branch, and the branch's send stays under its dead
    condition. A ``Catch`` is the exception: adopted across a step, it would catch a raise main
    let through, so it stays an orphan, dead. The control is the same wrapper live, holding
    nothing, which main adopts across."""
    construct, branch = _SIBLING_BRANCHES[pair]
    for wrapper in ('<List Disabled="1"><Line Data="MsgLog %ADT"/></List>', "<List/>"):
        src = _handler_body(_handler_source(construct + wrapper + _sibling_arm(branch)))
        closed = pair == "try-catch" and "Disabled" in wrapper
        assert (_ORPHAN in src) is closed, wrapper
        assert '        sends.append(Send("OB_FLAT", msg.copy()))' in src, wrapper
        assert not _send_lines(src, 1)


# A bare branch marker inside a disabled wrapper, in a construct's own list. Flattened, the marker
# opened its branch, and the steps after the wrapper ran in it: in an ``except``, or under a dead
# arm. Commented out as one step, it would open nothing, and those steps would land in the ``try``
# body or the ChooseFrom pre-arm, where they run for every message. Code review of this change,
# round 3. The marker still opens its branch, and the branch fails closed (:func:`_switch_off`).
_MARKER_CONSTRUCTS = {
    "try-catch": ("<Try><List>{x}</List></Try>", '<Line Data="Catch"/>'),
    "case-matching": (
        '<Case Data="ChooseFrom (a)"><List>{x}</List></Case>',
        '<Line Data="Matching &quot;M&quot;"/>',
    ),
    "if-else": ('<Line Data="If (a)"><List>{x}</List></Line>', '<Line Data="Else"/>'),
}
_MARKER_WRAPPINGS = {
    "list": '<List Disabled="1">{m}</List>',
    "actions-among-statements": (
        '<Actions Disabled="1"><Line Data="ItemClear %ADT/PID-3"/>{m}'
        '<Line Data="ItemClear %ADT/PID-4"/></Actions>'
    ),
    "around-a-live-wrapper": '<List Disabled="1"><List>{m}</List></List>',
    "inside-a-live-wrapper": '<List><List Disabled="1">{m}</List></List>',
    "disabled-in-disabled": '<List Disabled="1"><List Disabled="1">{m}</List></List>',
}
_AFTER_THE_WRAPPER = _CLEAR + '<Line Data="MsgSend %ADT [OB_FLAT]"/>'


def _enclosing(handler: str, needle: str) -> str:
    """The line that opens the block holding the one line containing ``needle``."""
    lines = handler.splitlines()
    (at,) = (i for i, line in enumerate(lines) if needle in line)
    depth = len(lines[at]) - len(lines[at].lstrip())
    return next(
        line
        for line in reversed(lines[:at])
        if line.strip() and not line.lstrip().startswith("#")
        if len(line) - len(line.lstrip()) < depth
    )


@pytest.mark.parametrize("wrapping", _MARKER_WRAPPINGS)
@pytest.mark.parametrize("construct", _MARKER_CONSTRUCTS)
def test_a_marker_switched_off_in_a_wrapper_leaves_the_steps_after_it_dead(
    construct: str, wrapping: str, tmp_path: Path
) -> None:
    """The steps main put in the switched-off marker's branch never run: they render under the
    orphan's dead placeholder, and the marker counts unmapped. The control is the same wrapper
    live, whose marker opens the branch the send runs in, as on main. In ``if-else`` the run
    check cannot fail, since the whole ``If`` body is under a placeholder; the placement checks
    are the ones that bind there."""
    template, marker = _MARKER_CONSTRUCTS[construct]
    verb = marker.split('"')[1].split()[0]
    wrapped = _MARKER_WRAPPINGS[wrapping].replace("{m}", marker)
    body = template.replace("{x}", wrapped + _AFTER_THE_WRAPPER)
    src = _handler_source(body)
    handler = _handler_body(src)
    dead = f"if False:  # TODO: Corepoint {verb} {_ORPHAN}"
    assert dead in _enclosing(handler, "OB_FLAT") and dead in _enclosing(handler, "PID-19")
    assert verb in _count_steps(_handler_steps(body), in_loop=False)[1]
    assert _run_handler(tmp_path, body) == []
    ast.parse(src)
    live = _handler_body(_handler_source(body.replace('Disabled="1"', 'Disabled=""')))
    assert f"Corepoint {verb}" in _enclosing(live, "OB_FLAT")
    assert _ORPHAN not in live


def test_a_switched_off_catch_closes_every_catch_after_it(tmp_path: Path) -> None:
    """Main rendered both ``Catch`` branches as ``except Exception:``, so the second one never ran:
    the first caught everything. With the first switched off, the second left in place would
    catch what the first caught, where on main it never ran. So it fails closed too, and the
    ``try`` has no handler left: a raise in it re-raises. A wrapper followed only by steps that
    run nothing leaves the marker holding live steps, so it is an orphan too; one whose marker
    holds nothing live is one disabled step."""
    second = '<Line Data="MsgSend %ADT [OB_TWO]"/>'
    body = (
        f'<Try><List><List Disabled="1"><Line Data="Catch"/></List>{_AFTER_THE_WRAPPER}'
        f'<Line Data="Catch"/>{second}</List></Try>'
    )
    handler = _handler_body(_handler_source(body))
    assert "its marker is in a @Disabled List" in _enclosing(handler, "OB_FLAT")
    closed = _enclosing(handler, "OB_TWO")
    assert closed.startswith(f"    if False:  # TODO: Corepoint Catch {_ORPHAN}")
    assert "a Catch before it on this Try is in a @Disabled List" in closed
    # No Catch is left, and main's first one caught every raise: a raise here is refused.
    assert "its Catch is in a @Disabled List, so a raise here is refused" in handler
    assert "Try with no Catch" not in handler
    assert _run_handler(tmp_path, body) == []
    off = '<List Disabled="1"><Line Data="Catch"/></List>'
    quiet = _handler_body(_handler_source(f"<Try><List>{off}</List></Try>"))
    assert _ORPHAN not in quiet
    assert [
        line for line in quiet.splitlines() if line.lstrip().startswith("#") and "Catch:" in line
    ]


def test_no_branch_is_adopted_across_a_switched_off_marker(tmp_path: Path) -> None:
    """Flattened, the marker stood between a construct and a sibling branch carrying its own
    body, so that branch was an orphan in the marker's branch, and never ran. It must not pass
    to the construct now, where its send would run whenever the ``try`` body raises. Code review
    of this change, round 4."""
    body = (
        '<Case Data="ChooseFrom (a)"><List>'
        '<Try><List><Line Data="ItemClear %ADT/PID-3"/></List></Try>'
        '<List Disabled="1"><Line Data="Matching &quot;M&quot;"/></List>'
        '<Line Data="Catch"><List><Line Data="MsgSend %ADT [OB_X]"/></List></Line>'
        '<Line Data="MsgSend %ADT [OB_Y]"/></List></Case>'
    )
    handler = _handler_body(_handler_source(body))
    assert "except Exception:  # TODO: Corepoint Catch" not in handler
    assert f"Corepoint Catch {_ORPHAN}" in _enclosing(handler, "OB_X")
    assert f"Corepoint Matching {_ORPHAN}" in _enclosing(handler, "OB_Y")
    assert _run_handler(tmp_path, body) == []


def test_a_disabled_statement_named_like_a_wrapper_closes_nothing() -> None:
    """Only a ``<List>``/``<Actions>`` wrapper was flattened. A disabled ``<Line>`` whose verb
    reads ``List`` never was, so a marker under it opened nothing on main, and the step after it
    stays live in the ``try`` body. Code review of this change, round 4."""
    body = (
        '<Try><List><Line Data="List foo" Disabled="1"><List><Line Data="Catch"/></List></Line>'
        '<Line Data="MsgSend %ADT [OB_Y]"/></List></Try>'
    )
    handler = _handler_body(_handler_source(body))
    assert _ORPHAN not in handler
    assert _enclosing(handler, "OB_Y") == "    try:"


_LOOP = '<Line Data="ForEach %ADT/OBX $o"><List>{x}</List></Line>'
_FOR = "    for _item in []:"


@pytest.mark.parametrize(
    ("template", "opener"),
    [
        pytest.param("<Try><List>{x}</List></Try>", "    try:", id="else-in-a-try"),
        pytest.param(_LOOP, _FOR, id="else-in-a-loop"),
    ],
)
def test_a_stray_switched_off_marker_fails_closed_too(template: str, opener: str) -> None:
    """A construct that cannot continue the marker made its branch a stray on main, inlined after
    the construct. Left in a ``try:`` body, a raise in those steps would send the message to the
    ``Catch``, where on main it reached none, so the ``Catch`` would run more often. They fail
    closed, as in a construct that renders the marker: under the orphan's dead placeholder,
    after the construct, where main inlined them. Code review of this change, rounds 5 and 7."""
    off = '<List Disabled="1"><Line Data="Else"/></List>'
    handler = _handler_body(_handler_source(template.replace("{x}", off + _AFTER_THE_WRAPPER)))
    dead = _enclosing(handler, "OB_FLAT")
    # After the construct, where main inlined the stray, and under the dead placeholder.
    assert dead.startswith(f"    if False:  # TODO: Corepoint Else {_ORPHAN}")
    assert _enclosing(handler, "PID-19") == dead
    assert any(line.startswith(opener) for line in handler.splitlines())


def test_a_raise_after_a_switched_off_marker_never_reaches_the_catch(tmp_path: Path) -> None:
    """The case behind the test above. The write after the switched-off ``Else`` raises on a
    message with no OBX segment. On main it raised after the ``try``, so nothing was sent. In
    the ``try:`` body the ``Catch`` would catch it and send. Code review of this change, round 7."""
    body = (
        '<Try><List><Line Data="ItemClear %ADT/PID-3"/><List Disabled="1"><Line Data="Else"/>'
        '</List><Line Data="ItemClear %ADT/OBX-5"/><Line Data="Catch"/>'
        '<Line Data="MsgSend %ADT [OB_C]"/></List></Try>'
    )
    handler = _handler_body(_handler_source(body))
    assert f"Corepoint Else {_ORPHAN}" in _enclosing(handler, "OBX-5")
    assert _run_handler(tmp_path, body) == []


def test_a_switched_off_markers_own_branches_stay_commented_out() -> None:
    """A marker in the wrapper may hold branches of its own, split from its own list. They are
    switched-off content: no destination is declared for them, and no line of them is code. Code
    review of this change, round 5."""
    body = (
        '<Try><List><List Disabled="1"><Line Data="Catch"><List><Line Data="Else"/>'
        '<Line Data="MsgSend %ADT [OB_OFF]"/></List></Line></List>'
        f"{_AFTER_THE_WRAPPER}</List></Try>"
    )
    src = _handler_source(body)
    handler = _handler_body(src)
    assert 'outbound("OB_OFF"' not in src
    assert not [line for line in _code(handler) if "OB_OFF" in line]
    assert f"Corepoint Catch {_ORPHAN}" in _enclosing(handler, "OB_FLAT")


def test_a_switched_off_marker_at_the_handlers_own_level_changes_nothing() -> None:
    """The limit: at the handler's own level main split no branch, so a bare marker there opened
    nothing, and the step after it ran for every message. It still does, as after a bare marker
    written live there (ADR 0086 §2(c.2))."""
    handler = _handler_body(
        _handler_source('<List Disabled="1"><Line Data="Else"/></List>' + _AFTER_THE_WRAPPER)
    )
    assert _ORPHAN not in handler
    assert len(_send_lines(handler, 1)) == 1


# A disabled wrapper never moves a live step. Main flattened it, so every test of where a step
# lands saw the statements it held, or nothing where it held none. It is still flattened, so each
# such test reads it as main did, and only what it held is commented out. Code review of this
# change, round 6.
_HOLLOW_BODIES = {
    "empty": '<List Disabled="1"/>',
    "label-marker": '<List Disabled="1"><List Data="MsgLog %ADT"/></List>',
    "own-label-marker": '<List Disabled="1" Data="MsgLog %ADT"/>',
    "bare-marker": '<List Disabled="1"><Line Data="Else"/></List>',
    "nested-empty": '<List Disabled="1"><List Disabled="1"/></List>',
}
# Each construct, its own list, and the line that opens the branch the marker opened on main.
_HOLLOW_CONSTRUCTS = {
    "try-catch": (
        '<Try><List><Line Data="ItemClear %ADT/PID-3"/>{x}</List></Try>',
        "Catch",
        "    except Exception:  # TODO: Corepoint Catch",
    ),
    "case-matching": (
        '<Case Data="ChooseFrom (a)"><List>{x}</List></Case>',
        "Matching &quot;M&quot;",
        "    if False:  # TODO: Corepoint Matching",
    ),
    "if-else": (
        '<Line Data="If (a)"><List>{x}</List></Line>',
        "Else",
        "    elif False:  # TODO: Corepoint Else",
    ),
}


def _marker_over(construct: str, inner: str) -> str:
    """``construct``'s own list holding its branch marker over ``inner``, then a write and a send."""
    template, marker, _ = _HOLLOW_CONSTRUCTS[construct]
    return template.replace("{x}", f'<Line Data="{marker}">{inner}</Line>' + _AFTER_THE_WRAPPER)


@pytest.mark.parametrize("hollow", _HOLLOW_BODIES)
@pytest.mark.parametrize("construct", _HOLLOW_CONSTRUCTS)
def test_a_marker_whose_body_main_flattened_bare_still_opens_its_branch(
    construct: str, hollow: str, tmp_path: Path
) -> None:
    """A branch marker whose own body is a disabled wrapper main flattened to label markers, to
    nothing, or to bare markers it split off, held no statement on main, so it opened its branch
    and the steps after it ran there. They run there still, under the dead condition or in the
    ``except``, with what the wrapper held commented out at the head of the branch. A wrapper
    that held nothing renders nothing, as on main."""
    opener = _HOLLOW_CONSTRUCTS[construct][2]
    body = _marker_over(construct, _HOLLOW_BODIES[hollow])
    src = _handler_source(body)
    handler = _handler_body(src)
    assert ("# DISABLED in Corepoint (@Disabled)" in handler) is ("empty" not in hollow)
    assert _enclosing(handler, "OB_FLAT").startswith(opener)
    assert _enclosing(handler, "PID-19").startswith(opener)
    assert _ORPHAN not in handler
    assert _run_handler(tmp_path, body) == []
    ast.parse(src)


@pytest.mark.parametrize("construct", _HOLLOW_CONSTRUCTS)
def test_a_marker_over_a_wrapper_holding_a_disabled_statement_opens_nothing(
    construct: str,
) -> None:
    """The control for the test above: a wrapper holding a disabled statement left the marker
    holding a step on main too, so it opened nothing. Its orphan fails closed (BACKLOG #2685),
    and the steps after it stay in the construct's own list, where main ran them."""
    _, marker, opener = _HOLLOW_CONSTRUCTS[construct]
    inner = '<List Disabled="1"><Line Disabled="1" Data="ItemClear %ADT/PID-4"/></List>'
    handler = _handler_body(_handler_source(_marker_over(construct, inner)))
    assert f"Corepoint {marker.split()[0]} {_ORPHAN}" in handler
    assert not _enclosing(handler, "OB_FLAT").startswith(opener)


@pytest.mark.parametrize(
    "before",
    [
        # A bare marker main adopted onto a construct it flattened out of a disabled wrapper.
        pytest.param('<List Disabled="1"><Try><List/></Try></List>', id="construct-in-a-wrapper"),
        pytest.param(
            '<List Disabled="1"><Try><List/></Try><List Disabled="1"/></List>',
            id="construct-then-an-empty-wrapper",
        ),
        pytest.param(
            '<List Disabled="1"><List Disabled="1"><Try><List/></Try></List></List>',
            id="construct-two-wrappers-deep",
        ),
        # A bare marker main adopted across a wrapper it flattened to nothing.
        pytest.param('<Try><List/></Try><List Disabled="1"/>', id="an-empty-wrapper-between"),
        pytest.param(
            '<Try><List/></Try><List Disabled="1"><List Data="MsgLog %ADT"/></List>',
            id="a-label-wrapper-between",
        ),
    ],
)
def test_a_bare_marker_main_adopted_across_a_disabled_wrapper_leaves_no_stray(
    before: str, tmp_path: Path
) -> None:
    """Main adopted the bare ``Catch`` onto the ``Try`` before it, so the steps after it stayed in
    the loop's body, dead. Left bare with no construct, the marker opened a branch of the loop
    instead, a stray the render inlines live after the loop, for every message. A live ``Try``
    adopts it still. A switched-off one cannot, so the marker fails closed and opens nothing: an
    orphan, counted unmapped. Code review of this change, rounds 6 and 7."""
    body = _LOOP.replace("{x}", before + '<Line Data="Catch"/>' + _AFTER_THE_WRAPPER)
    src = _handler_source(body)
    handler = _handler_body(src)
    assert _enclosing(handler, "OB_FLAT").startswith(_FOR)
    assert _enclosing(handler, "PID-19").startswith(_FOR)
    assert "cannot continue a Corepoint ForEach" not in handler
    assert not _send_lines(handler, 1)
    closed = before.startswith("<List")
    assert (f"Corepoint Catch {_ORPHAN}" in handler) is closed
    assert ("Catch" in _count_steps(_handler_steps(body), in_loop=False)[1]) is closed
    assert _run_handler(tmp_path, body) == []
    ast.parse(src)


@pytest.mark.parametrize(
    "chain",
    [
        pytest.param('<Line Data="Catch"/><Line Data="Catch"/>', id="two-bare"),
        pytest.param(
            '<Line Data="Catch"/><List Data="MsgLog %ADT"/><Line Data="Catch"/><Line Data="Catch"/>',
            id="three-bare-a-label-between",
        ),
        pytest.param(
            '<Line Data="Catch"><List><Line Data="ItemClear %ADT/PID-4"/></List></Line>'
            '<List Disabled="1"/><Line Data="Catch"/>',
            id="one-with-a-body-then-bare",
        ),
    ],
)
@pytest.mark.parametrize(
    "template",
    [
        pytest.param(_LOOP, id="in-a-loop"),
        pytest.param(
            '<Line Data="If (a)"><List/></Line><Line Data="Else"><List>{x}</List></Line>',
            id="in-an-adopted-else",
        ),
    ],
)
def test_every_sibling_main_adopted_onto_a_switched_off_construct_opens_nothing(
    template: str, chain: str, tmp_path: Path
) -> None:
    """Main adopted every sibling of the chain onto the ``Try`` it flattened out of the wrapper,
    so the steps after the last one stayed in the list around: dead in the loop, under the
    ``Else``'s dead arm. Each sibling closes against the one before it, so none opens a branch:
    not a stray after the loop, and not a branch of the ``Else`` whose send main's closing
    ``return`` would make for every message. Code review of this change, round 8."""
    before = '<List Disabled="1"><Try><List/></Try></List>'
    body = template.replace("{x}", before + chain + _AFTER_THE_WRAPPER)
    src = _handler_source(body)
    handler = _handler_body(src)
    assert "return Send(" not in handler
    assert not _send_lines(handler, 1)
    assert "cannot continue" not in handler
    assert handler.count(f"Corepoint Catch {_ORPHAN}") == chain.count('Data="Catch"')
    assert _run_handler(tmp_path, body) == []
    ast.parse(src)


def test_a_marker_closed_by_a_switched_off_construct_keeps_its_counted_todos() -> None:
    """The orphan is a live element, so it and the statement on its label are counted unmapped,
    not folded into the wrapper's one disabled count. Code review of this change, round 7."""
    body = _LOOP.replace(
        "{x}",
        '<List Disabled="1"><Try><List/></Try></List><Line Data="Catch">'
        '<List Data="MsgLog %ADT"/></Line>' + _CLEAR,
    )
    handler = _handler_body(_handler_source(body))
    assert _count_steps(_handler_steps(body), in_loop=False) == (2, ["Catch", "MsgLog"], 1)
    assert f"Corepoint Catch {_ORPHAN}" in _enclosing(handler, "TODO: Corepoint MsgLog")


@pytest.mark.parametrize(
    "template",
    [
        pytest.param(_LOOP, id="in-a-loop"),
        pytest.param("<Try><List>{x}</List></Try>", id="in-a-try"),
        pytest.param('<Line Data="If (a)"><List>{x}</List></Line>', id="in-an-if"),
    ],
)
def test_a_marker_switched_off_in_a_branch_markers_own_list_fails_closed(template: str) -> None:
    """In a branch marker's own list, main split the steps after a switched-off bare marker off
    into a branch of that branch, which no render emits. Left in the marker's body, they would
    run wherever the marker's branch runs: after a loop or a ``try``, as a stray, for every
    message. They fail closed, under that marker's orphan. Code review of this change, round 7."""
    branch = (
        '<Line Data="Else"><List Disabled="1"><Line Data="ElseIf (b)"/></List>'
        '<Line Data="ItemClear %ADT/PID-5"/></Line>'
    )
    body = template.replace("{x}", '<Line Data="ItemClear %ADT/PID-3"/>' + branch + _CLEAR)
    src = _handler_source(body)
    handler = _handler_body(src)
    assert f"Corepoint ElseIf {_ORPHAN}" in _enclosing(handler, "PID-5")
    ast.parse(src)


def test_a_sibling_branchs_own_switched_off_marker_fails_closed() -> None:
    """The same in the list of a branch written beside its construct: the steps after the
    switched-off marker no longer run in the ``except``. Code review of this change, round 7."""
    body = (
        '<Try><List><Line Data="ItemClear %ADT/PID-3"/></List></Try><Line Data="Catch"><List>'
        '<Line Data="ItemClear %ADT/PID-4"/></List><List Disabled="1"><Line Data="Else"/></List>'
        '<Line Data="ItemClear %ADT/PID-5"/></Line>'
    )
    handler = _handler_body(_handler_source(body))
    assert _enclosing(handler, "PID-4").startswith("    except Exception:")
    assert f"Corepoint Else {_ORPHAN}" in _enclosing(handler, "PID-5")


@pytest.mark.parametrize(
    "before",
    [
        pytest.param(
            '<Try><List/></Try><List Disabled="1"><Line Data="ItemClear %ADT/PID-4"/></List>',
            id="a-statement-wrapper-between",
        ),
        pytest.param(
            '<List Disabled="1"><Try><List/></Try><Line Data="ItemClear %ADT/PID-4"/></List>',
            id="a-statement-after-the-construct",
        ),
    ],
)
def test_a_bare_marker_main_left_an_orphan_stays_one(before: str) -> None:
    """The control for the test above: a wrapper holding a statement, or a construct followed by
    one, left a step between the ``Try`` and the ``Catch`` on main, so the ``Catch`` was an orphan
    there too, and its branch a stray of the loop. Neither changes that."""
    body = _LOOP.replace("{x}", before + '<Line Data="Catch"/>' + _AFTER_THE_WRAPPER)
    handler = _handler_body(_handler_source(body))
    assert "Catch cannot continue a Corepoint ForEach" in handler


def test_a_disabled_wrapper_makes_a_branch_group_as_main_did(tmp_path: Path) -> None:
    """A ``<Try>`` with no ``@Data`` holding a ``Try`` line is a branch-group wrapper, and main
    flattened that line out of a disabled wrapper too. So the ``Catch`` beside it fell to the
    ``ChooseFrom`` around, an arm under a dead condition. Built as a ``try`` here, its send would
    run whenever the write before it raised."""
    body = (
        '<Case Data="ChooseFrom (a)"><List><Try><List Disabled="1"><Line Data="Try"><List/>'
        '</Line></List><Line Data="ItemClear %ADT/PID-3"/><Line Data="Catch"/>'
        f"{_AFTER_THE_WRAPPER}</Try></List></Case>"
    )
    src = _handler_source(body)
    handler = _handler_body(src)
    assert _enclosing(handler, "OB_FLAT").startswith("    if False:  # TODO: Corepoint Catch")
    assert "    try:" not in handler
    assert _run_handler(tmp_path, body) == []
    ast.parse(src)


# --- a step between a construct and the branch written after it (BACKLOG #2685) ------------------
#
# A branch marker written after its construct as a sibling is adopted by it only when that
# construct is the step before it. Any other step in between used to leave the marker standing
# alone, and an orphan rendered its body live at the handler's own level: its send was then made
# for every message. A step that renders as a comment alone now leaves the adoption alone, and an
# orphan that remains renders its body under a dead placeholder. All fixtures are synthetic.

_INTERVENING = {
    "empty-line": ("<Line/>", "<Line> carries no statement to translate"),
    "comment-line": ('<Line Comment="checked by hand"/>', "# Corepoint Comment: checked by hand"),
    "flat-log": ('<Line Data="MsgLog %ADT"/>', "# TODO: Corepoint MsgLog"),
    "role-log": (
        _role_line(_span("keyword", "MsgLog") + " " + _span("input-handle", "%ADT")),
        "# TODO: Corepoint MsgLog",
    ),
    "disabled-elseif": ('<Line Disabled="1" Data="ElseIf (y)"/>', "ElseIf: ElseIf (y)"),
    "disabled-wrapper": (
        '<List Disabled="1"><Line Data="ItemClear %ADT/PID-20"/></List>',
        "List: List",
    ),
    "block-label": ('<Block Data="Section"/>', "# Corepoint Block: Section"),
    # A label carrying a statement holds only its marker, which is no statement position.
    "block-statement-label": ('<Block Data="MsgLog %ADT"/>', "# Corepoint Block: MsgLog %ADT"),
    "one-of-each": (
        '<Line/><Line Comment="checked by hand"/><Line Data="MsgLog %ADT"/>'
        '<Line Disabled="1" Data="ElseIf (y)"/>',
        "ElseIf: ElseIf (y)",
    ),
}
_SIBLING_SHAPES = {
    "sibling": "{construct}{between}{arm}",
    "wrapper-between": "{construct}<List>{between}</List>{arm}",
}


def _send_lines(src: str, indent: int) -> list[str]:
    """The ``sends.append`` lines of a rendered handler at exactly ``indent`` levels."""
    pad = "    " * indent
    return [line for line in src.splitlines() if line.startswith(pad + "sends.append")]


@pytest.mark.parametrize("shape", _SIBLING_SHAPES)
@pytest.mark.parametrize("kind", [*_INTERVENING, "nothing"])
@pytest.mark.parametrize("pair", _SIBLING_BRANCHES)
def test_a_step_that_renders_as_a_comment_never_orphans_a_sibling_branch(
    pair: str, kind: str, shape: str
) -> None:
    """Each kind the row names, between each construct and its branch. The branch is adopted,
    so its send stays under a dead condition, and the step is still rendered. ``nothing`` is the
    plain construct-then-branch control. A ``Catch`` across a step is not adopted: it would give
    the ``Try`` a handler main's did not have (code review of the re-cut, round 1). It stays an
    orphan, its send dead under the placeholder and its marker counted unmapped."""
    construct, branch = _SIBLING_BRANCHES[pair]
    between, rendered = _INTERVENING.get(kind, ("", ""))
    body = (
        _SIBLING_SHAPES[shape]
        .replace("{construct}", construct)
        .replace("{between}", between)
        .replace("{arm}", _sibling_arm(branch))
    )
    src = _handler_source(body)
    handler = _handler_body(src)
    closed = pair == "try-catch" and kind != "nothing"
    assert (_ORPHAN in handler) is closed
    assert len(_send_lines(handler, 2)) == 1 and not _send_lines(handler, 1)
    assert not [line for line in handler.splitlines() if line.startswith("    set_field")]
    assert rendered in handler
    # Main orphaned the branch across any of these and counted it unmapped. Adopted, it still
    # counts unmapped, and its arm says a step stands between it and its construct.
    unmapped = _count_steps(_handler_steps(body), in_loop=False)[1]
    assert (branch.split()[0] in unmapped) is (kind != "nothing")
    assert ("a step stands between it and its" in handler) is (kind != "nothing" and not closed)
    ast.parse(src)


@pytest.mark.parametrize(
    "between",
    ['<Line Data="MsgLog %ADT"/>', '<Line Disabled="1" Data="ItemClear %ADT/PID-3"/>', "<Line/>"],
)
def test_a_catch_across_a_step_leaves_the_try_re_raising(between: str, tmp_path: Path) -> None:
    """Main orphaned a ``Catch`` written after a step, so its ``Try`` re-raised and the message
    went to ERROR. Adopted, the ``Catch`` would catch the raise and the send after the ``try``
    would run. The ``Try`` still re-raises, and the ``Catch`` is a dead orphan. The write in the
    ``try`` raises on the test message, which holds no OBX segment. Code review of the re-cut,
    round 1."""
    body = (
        '<Try><List><Line Data="ItemClear %ADT/OBX-5"/></List></Try>'
        + between
        + '<Line Data="Catch"><List><Line Data="ItemClear %ADT/PID-4"/></List></Line>'
        + '<Line Data="MsgSend %ADT [OB_AFTER]"/>'
    )
    handler = _handler_body(_handler_source(body))
    assert "    except Exception:  # TODO: Corepoint Try with no Catch" in handler
    assert f"Corepoint Catch {_ORPHAN}" in _enclosing(handler, "PID-4")
    with pytest.raises(Exception):  # noqa: B017 -- the write's own error, whatever its type
        _run_handler(tmp_path, body)


@pytest.mark.parametrize(
    ("outer", "inner", "bare"),
    [
        pytest.param(
            '<Case Data="ChooseFrom (a)">',
            '<Case Data="ChooseFrom (b)"><List/></Case>',
            '<Line Data="Matching &quot;M&quot;"/>',
            id="case",
        ),
        pytest.param(
            '<Try Data="Try">', '<Try Data="Try"><List/></Try>', '<Line Data="Catch"/>', id="try"
        ),
    ],
)
@pytest.mark.parametrize(
    "between",
    ['<Line Data="MsgLog %ADT"/>', "<Line/>", '<Line Disabled="1" Data="ItemClear %ADT/PID-3"/>'],
)
def test_a_bare_branch_marker_keeps_the_steps_after_it(
    outer: str, inner: str, bare: str, between: str
) -> None:
    """A branch marker holding no statement, in its construct's own list, takes the steps after
    it as its branch. A step that runs nothing between a nested construct and that marker must
    not hand the marker to the nested construct: the send after it would land in the outer
    construct's own body, where it runs. Code review of this change, round 1."""
    tag = outer.split()[0][1:]
    body = f"{outer}<List>{inner}{between}{bare}{_SEND_INPUT}</List></{tag}>"
    (construct,) = (s for s in _handler_steps(body) if isinstance(s, Control))
    assert len(construct.branches) == 1
    assert [s.kind for s in construct.branches[0].body if isinstance(s, Control)] == ["send"]
    assert not any(isinstance(s, Control) and s.kind == "send" for s in construct.body)


def test_a_disabled_construct_keeps_the_branch_written_after_it() -> None:
    """A disabled ``If`` between an ``If`` and an ``Else`` may own that ``Else``, so the ``Else``
    does not pass to the ``If`` before it. It stays an orphan and fails closed, counted unmapped.
    The control: a disabled ``ElseIf`` in the same place continues the chain."""
    first, arm = '<Line Data="If (a)"><List/></Line>', _sibling_arm("Else")
    owned = first + '<Line Disabled="1" Data="If (b)"/>' + arm
    handler = _handler_body(_handler_source(owned))
    assert f"    if False:  # TODO: Corepoint Else {_ORPHAN}" in handler
    assert "Else" in _count_steps(_handler_steps(owned), in_loop=False)[1]
    continued = first + '<Line Disabled="1" Data="ElseIf (b)"/>' + arm
    assert _ORPHAN not in _handler_body(_handler_source(continued))


@pytest.mark.parametrize(
    "between",
    [
        pytest.param('<If Disabled="1" Data="Else"><List/></If>', id="disabled-if-tag-else-data"),
        # A Call whose @Data is a statement is a label demoted from a call, and keeps its shape.
        pytest.param('<Call Data="ItemCopy %ADT/PID-3 to %ADT/PID-4"/>', id="demoted-call"),
    ],
)
def test_a_step_that_keeps_its_construct_kind_still_orphans_the_branch(between: str) -> None:
    """A disabled ``<If>`` is read as the ``If`` it would have rendered, not as the verb its
    ``@Data`` leads with, and a demoted call is read as the call it was. Each stands between an
    ``If`` and an ``Else``, so the ``Else`` stays an orphan and fails closed. Code review of this
    change, round 2."""
    handler = _handler_body(
        _handler_source('<Line Data="If (a)"><List/></Line>' + between + _sibling_arm("Else"))
    )
    assert f"    if False:  # TODO: Corepoint Else {_ORPHAN}" in handler
    assert not _send_lines(handler, 1)


def test_an_orphans_own_branches_stay_dead() -> None:
    """A marker in an orphan's own list splits off a branch the orphan cannot continue. It
    renders inside the orphan's dead placeholder, never at the handler's own level. Code review
    of this change, round 2."""
    second = '<Line Data="MsgSend %ADT [OB_TWO]"/>'
    body = f'<Line Data="Else"><List>{_SEND_INPUT}<Line Data="Catch"/>{second}</List></Line>'
    src = _handler_source(body)
    handler = _handler_body(src)
    assert '        sends.append(Send("OB_TWO", msg.copy()))' in handler
    assert not _send_lines(handler, 1)
    assert "Catch" in _count_steps(_handler_steps(body), in_loop=False)[1]
    ast.parse(src)


def test_a_branch_with_branches_of_its_own_is_never_adopted_across_a_step() -> None:
    """No chain renders a branch's own branches, so adopting one across a step that runs
    nothing would drop them uncounted. It stays an orphan, whose branches render dead and count.
    The control is the same branch with no step between, which main already adopts. Code review
    of this change, round 2."""
    arm = (
        f'<Line Data="Else"><List>{_SEND_INPUT}<Line Data="ElseIf (q)"/>'
        '<Line Data="MsgSend %ADT [OB_TWO]"/></List></Line>'
    )
    body = '<Line Data="If (a)"><List/></Line><Line Data="MsgLog %ADT"/>' + arm
    handler = _handler_body(_handler_source(body))
    assert '        sends.append(Send("OB_TWO", msg.copy()))' in handler
    assert not _send_lines(handler, 1)
    assert {"Else", "ElseIf"} <= set(_count_steps(_handler_steps(body), in_loop=False)[1])


def test_the_filed_repro_keeps_its_send_conditional(tmp_path: Path) -> None:
    """The row's own repro: a branch-group ``<If>``, a disabled ``ElseIf``, then an ``Else``
    holding a role-marked send of the input. It used to send for every message."""
    body = (
        '<If><Line Data="If $X = &quot;1&quot;"><List/></Line>'
        '<Line Disabled="1" Data="ElseIf $X = &quot;2&quot;"/>'
        f'<Line Data="Else"><List>{_SEND_INPUT}</List></Line></If>'
    )
    handler = _handler_body(_handler_source(body))
    assert _ORPHAN not in handler
    assert '        sends.append(Send("OB_IN", msg.copy()))' in handler
    assert not _send_lines(handler, 1)
    assert "    elif False:  # TODO: Corepoint Else" in handler
    assert _run_handler(tmp_path, body) == []


@pytest.mark.parametrize("pair", _SIBLING_BRANCHES)
def test_a_branch_left_with_no_construct_runs_nothing(pair: str) -> None:
    """A live statement between a construct and its branch still leaves the branch an orphan,
    because it has no place in a Python ``if`` chain. The orphan fails closed: a marker counted
    unmapped, and its body under a dead placeholder rather than at the handler's own level."""
    construct, branch = _SIBLING_BRANCHES[pair]
    body = construct + _CLEAR + _sibling_arm(branch)
    handler = _handler_body(_handler_source(body))
    verb = branch.split()[0]
    assert f"    if False:  # TODO: Corepoint {verb} {_ORPHAN}" in handler
    assert len(_send_lines(handler, 2)) == 1 and not _send_lines(handler, 1)
    # The live step stays where it was, and the branch's copy of it is dead with the branch.
    assert '\n    set_field(msg, "PID-19", "")' in handler
    assert '\n        set_field(msg, "PID-19", "")' in handler
    assert verb in _count_steps(_handler_steps(body), in_loop=False)[1]


def test_an_orphan_branch_with_no_construct_at_all_sends_nothing(tmp_path: Path) -> None:
    """The runtime check: the handler loads, runs, and returns no ``Send``. The control is the same
    send on a plain ``<Line>``, which is delivered."""
    orphan = f'<Line Data="Else"><List>{_SEND_INPUT}</List></Line>'
    (tmp_path / "orphan").mkdir()
    (tmp_path / "control").mkdir()
    assert _run_handler(tmp_path / "orphan", orphan) == []
    sent = _run_handler(tmp_path / "control", _SEND_INPUT)
    assert isinstance(sent, list) and len(sent) == 1


# --- code review of the re-cut, round 1 (BACKLOG #2526) -------------------------------------------


def test_a_live_branch_under_a_switched_off_branch_is_not_commented_out() -> None:
    """A switched-off bare ``Else`` takes the steps after it as its branch: here a switched-off
    ``If`` that adopted a live ``Else``. That live ``Else`` is not the operator's to switch off.
    It fails closed as an orphan, its write and send dead and counted, not folded into the
    wrapper's disabled count."""
    body = (
        '<Line Data="If (a)"><List><List Disabled="1"><Line Data="Else"/><Line Data="If (b)"/>'
        '</List><Line Data="Else"><List><Line Data="ItemClear %ADT/PID-7"/>'
        '<Line Data="MsgSend %ADT [OB_LIVE]"/></List></Line></List></Line>'
    )
    src = _handler_source(body)
    handler = _handler_body(src)
    assert "its If is in a @Disabled List" in _enclosing(handler, "OB_LIVE")
    assert _enclosing(handler, "OB_LIVE").lstrip().startswith("if False:")
    assert 'outbound("OB_LIVE"' in src
    mapped, unmapped, _ = _count_steps(_handler_steps(body), in_loop=False)
    assert "Else" in unmapped and mapped >= 2
    ast.parse(src)


def test_a_loop_exit_lifted_out_of_its_loop_names_no_loop_around_it() -> None:
    """A branch of an inner loop closed by a switched-off marker renders after that loop, inside
    the outer one. A ``LoopExit`` in it named the inner loop, so it is a marked TODO, counted
    unmapped, as main marks a stray's, never a ``break`` of the outer loop."""
    inner = (
        '<Line Data="ForEach %ADT/OBX $i"><List><Line Data="ItemClear %ADT/PID-3"/>'
        '<List Disabled="1"><Line Data="Else"/></List><Line Data="LoopExit"/></List></Line>'
    )
    body = f'<Line Data="ForEach %ADT/OBX $o"><List>{inner}</List></Line>'
    handler = _handler_body(_handler_source(body))
    assert "break" not in [line.split("#")[0].strip() for line in handler.splitlines()]
    assert "TODO: Corepoint LoopExit outside a loop" in handler
    assert "LoopExit" in _count_steps(_handler_steps(body), in_loop=False)[1]


def test_two_disabled_wrappers_that_read_alike_are_two_disabled_steps() -> None:
    """Each wrapper is its own disabled element in the count-and-log summary, however alike their
    tags and labels read."""
    one = '<List Disabled="1"><Line Data="ItemClear %ADT/PID-3"/></List>'
    two = one + one.replace("PID-3", "PID-4")
    assert _count_steps(_handler_steps(one), in_loop=False)[2] == 1
    assert _count_steps(_handler_steps(two), in_loop=False)[2] == 2


# --- review round 3 of the re-cut: the nested Try and the branch-of-a-branch closing return --------


def _nested_try(inner_catch: str) -> str:
    """An outer Try around an inner Try whose body raises on the test message (it holds no OBX
    segment), then ``inner_catch``, then a send main placed in the inner Catch. The outer Catch
    sends elsewhere."""
    return (
        '<Line Data="Try"><List><Line Data="Try"><List>'
        '<Line Data="ItemClear %ADT/OBX-5"/>'
        + inner_catch
        + '<Line Data="MsgSend %ADT [OB_IN]"/></List></Line></List></Line>'
        '<Line Data="Catch"><List><Line Data="MsgSend %ADT [OB_OUTER]"/></List></Line>'
    )


def test_a_switched_off_catch_never_hands_its_raise_to_a_catch_around_it(tmp_path: Path) -> None:
    """Main's inner Catch caught the raise, so the outer Catch never ran on that path. With the
    inner Catch switched off, a plain re-raise reached the outer Catch, which sent. The inner
    ``try`` now raises a refusal, which the outer ``try`` re-raises past its Catch, as it does a
    refused send: the message goes to ERROR, and nothing is sent. The control is the inner Catch
    live, which delivers where main delivered."""
    off = _nested_try('<List Disabled="1"><Line Data="Catch"/></List>')
    handler = _handler_body(_handler_source(off))
    assert "its Catch is in a @Disabled List, so a raise here is refused" in handler
    assert "except NotImplementedError:  # a refused Catch above" in handler
    (tmp_path / "off").mkdir()
    with pytest.raises(NotImplementedError, match="its Catch is in a @Disabled List"):
        _run_handler(tmp_path / "off", off)
    (tmp_path / "live").mkdir()
    sent = _run_handler(tmp_path / "live", _nested_try('<Line Data="Catch"/>'))
    assert [send.to for send in sent] == ["OB_IN"]  # type: ignore[attr-defined]


def test_a_live_catch_before_a_switched_off_one_still_catches(tmp_path: Path) -> None:
    """With a live Catch left ahead of the switched-off one, that Catch caught every raise on main
    too: no refusal, and no guard on the outer ``try``. Run, the live Catch takes the inner
    body's raise, so the outer Catch never sends, as on main."""
    body = _nested_try('<Line Data="Catch"/><List Disabled="1"><Line Data="Catch"/></List>')
    handler = _handler_body(_handler_source(body))
    assert "a raise here is refused" not in handler
    assert "except NotImplementedError" not in handler
    assert "        except Exception:  # TODO: Corepoint Catch" in handler
    assert _run_handler(tmp_path, body) == []


def test_a_branch_of_a_branch_in_a_disabled_subtree_stays_in_its_preview() -> None:
    """A switched-off subtree renders as a commented-out preview of its branches' bodies. A
    branch of a branch is lifted there too, so its send stays in the preview, and never runs."""
    chain = '<Line Data="If (x)"><List/></Line>' + _BRANCH_OF_A_BRANCH
    # In a wrapper, and in the list of a statement switched off on its own line.
    for body in (
        f'<List Disabled="1">{chain}</List>',
        f'<Line Data="ForEach %ADT/OBX $o" Disabled="1"><List>{chain}</List></Line>',
    ):
        handler = _handler_body(_handler_source(body))
        assert "MsgSend %ADT [OB_B]" in handler and 'Send("OB_B"' not in handler


# A branch of a branch: an ``Else`` written bare in an ``Else`` branch's own list. Main rendered
# it nowhere, but named its send as the handler's closing ``return Send(...)``.
_BRANCH_OF_A_BRANCH = (
    '<Line Data="Else"><List><Line Data="ItemClear %ADT/PID-3"/><Line Data="Else"/>'
    '<Line Data="MsgSend %ADT [OB_B]"/></List></Line>'
)
_IF_HOLDING = {
    "no-wrapper": '<Line Data="ItemClear %ADT/PID-4"/>',
    "disabled-wrapper": '<List Disabled="1"><Line Data="MsgSend %ADT [OB_B]"/></List>',
    "disabled-line": '<Line Data="MsgSend %ADT [OB_B]" Disabled="1"/>',
    "nothing": "",
}


@pytest.mark.parametrize("held", _IF_HOLDING)
def test_a_branch_of_a_branch_renders_dead_and_never_selects_the_closing_return(
    held: str, tmp_path: Path
) -> None:
    """The branch-of-a-branch closing return. The send in a branch of a branch renders under the
    orphan's dead placeholder, counted unmapped, and the handler ends on its ``sends`` list, so
    nothing is sent. Main ended this handler on ``return Send("OB_B", msg)`` wherever it had no
    inline send: a delivery for every message, with the If's send on its own ``@Disabled`` line
    too. With that send in a disabled wrapper instead, main delivered nothing, and the re-cut
    delivered for every message."""
    body = f'<Line Data="If (x)"><List>{_IF_HOLDING[held]}</List></Line>{_BRANCH_OF_A_BRANCH}'
    src = _handler_source(body)
    handler = _handler_body(src)
    assert "return Send(" not in handler and "    return sends" in handler
    opener = _enclosing(handler, 'Send("OB_B"')
    assert opener.startswith(f"        if False:  # TODO: Corepoint Else {_ORPHAN}")
    assert "a branch of the Else it is written in, which no construct continues" in opener
    assert "Else" in _count_steps(_handler_steps(body), in_loop=False)[1]
    assert _run_handler(tmp_path, body) == []
    ast.parse(src)


def test_a_branch_of_a_branch_counts_its_steps() -> None:
    """Main counted no step of a branch of a branch, though the summary must name every element.
    Its marker counts unmapped and its write mapped, as an orphan's do."""
    body = (
        '<Line Data="If (x)"><List/></Line><Line Data="Else"><List><Line Data="Else"/>'
        '<Line Data="ItemClear %ADT/PID-9"/></List></Line>'
    )
    mapped, unmapped, disabled = _count_steps(_handler_steps(body), in_loop=False)
    assert (mapped, sorted(unmapped), disabled) == (3, ["Else"], 0)
    assert 'set_field(msg, "PID-9", "")' in _handler_body(_handler_source(body))


def test_a_branch_adopted_across_a_msglog_is_dead_and_counted_unmapped() -> None:
    """Main orphaned an ``Else`` written after a ``MsgLog`` and counted it unmapped. The re-cut
    adopts it as a dead arm; the count still names it, and the arm says a step stands between
    it and its If."""
    body = (
        '<Line Data="If (x)"><List><Line Data="ItemClear %ADT/PID-4"/></List></Line>'
        '<Line Data="MsgLog %ADT"/>'
        '<Line Data="Else"><List><Line Data="MsgSend %ADT [OB_E]"/></List></Line>'
    )
    handler = _handler_body(_handler_source(body))
    assert _enclosing(handler, "OB_E").lstrip().startswith("elif False:")
    assert "a step stands between it and its If" in _enclosing(handler, "OB_E")
    assert sorted(_count_steps(_handler_steps(body), in_loop=False)[1]) == ["Else", "MsgLog"]


def _line_arm(data: str, body: str) -> str:
    """A branch ``<Line>`` carrying its own body in a ``<List>``."""
    return f'<Line Data="{data.replace(chr(34), "&quot;")}"><List>{body}</List></Line>'


# --- a dead branch keeps a refusal main raised (owner ruling 2026-11-01) --------------------------
#
# Main ran an orphan's body live, and a branch adopted across a step was an orphan on main. A send
# refused there raised, so the message went to ERROR. Dead, neither raises: the handler's other
# sends would deliver. The refusal stays, at the branch's own position.

_KEPT = "never runs, but its"
_DEAD_ORPHANS = {
    "else": _line_arm("Else", _SEND_OUT),
    "elseif": _line_arm("ElseIf (y)", _SEND_OUT),
    "catch": _line_arm("Catch", _SEND_OUT),
    "matching": _line_arm('Matching "M"', _SEND_OUT),
    "in-a-block": _line_arm("Else", f'<Block Data="Section"><List>{_SEND_OUT}</List></Block>'),
    "in-a-try": _line_arm("Else", f"<Try><List>{_SEND_OUT}</List></Try>"),
    "in-a-choosefrom": _line_arm(
        "Else", f'<Case Data="ChooseFrom (a)"><List>{_SEND_OUT}</List></Case>'
    ),
    "in-an-orphan": _line_arm("Else", _CLEAR + _line_arm("Catch", _SEND_OUT)),
    "after-a-write": _line_arm("Else", _CLEAR + _SEND_OUT),
    "in-a-call": _line_arm(
        "Else", f'<Call Data="ActionListCall &quot;Sub&quot;"><List>{_SEND_OUT}</List></Call>'
    ),
    "in-an-unmodelled-element": _line_arm("Else", f"<Switch><List>{_SEND_OUT}</List></Switch>"),
    # An orphan's own branches were strays main inlined, with a live marker or a switched-off one.
    "in-its-own-branch": _line_arm("Catch", '<Line Data="Else"/>' + _SEND_OUT),
    "in-its-own-switched-off-branch": _line_arm(
        "Catch", f'<List Disabled="1"><Line Data="Else"/></List>{_SEND_OUT}'
    ),
}
_ACROSS = {
    "msglog": '<Line Data="MsgLog %ADT"/>',
    "empty-line": "<Line/>",
    "disabled-statement": '<Line Data="ItemClear %ADT/PID-4" Disabled="1"/>',
    "disabled-wrapper": f'<List Disabled="1">{_CLEAR}</List>',
}
_ADOPTED_PAIRS = {
    "if-else": ('<Line Data="If (x)"><List/></Line>', "Else"),
    "if-elseif": ('<Line Data="If (x)"><List/></Line>', "ElseIf (y)"),
    "case-matching": ('<Case Data="ChooseFrom (x)"><List/></Case>', 'Matching "M"'),
}


@pytest.mark.parametrize("shape", _DEAD_ORPHANS)
def test_a_dead_orphan_that_refused_a_send_on_main_goes_to_error(
    shape: str, tmp_path: Path
) -> None:
    """The handler raises, so nothing delivers: not the send before the orphan, nor the one after.
    The send's own refusal stays under the placeholder too, for the hand-finish."""
    body = _SEND_INPUT + _DEAD_ORPHANS[shape] + _SEND_INPUT
    handler = _handler_body(_handler_source(body))
    assert _KEPT in handler
    raised = [line for line in handler.splitlines() if line.startswith("    raise Not")]
    assert len(raised) == 1 and "MsgSend to OB_R" in raised[0]
    with pytest.raises(NotImplementedError, match="MsgSend to OB_R"):
        _run_handler(tmp_path, body)


@pytest.mark.parametrize("across", _ACROSS)
@pytest.mark.parametrize("pair", _ADOPTED_PAIRS)
def test_a_branch_adopted_across_a_step_that_refused_a_send_on_main_goes_to_error(
    pair: str, across: str, tmp_path: Path
) -> None:
    """The arm stays dead and the refusal follows its chain, since a chain has no line between its
    arms. The steps before it and after it do not deliver."""
    construct, branch = _ADOPTED_PAIRS[pair]
    arm = _line_arm(branch, _SEND_OUT)
    body = _SEND_INPUT + construct + _ACROSS[across] + arm + _SEND_INPUT
    handler = _handler_body(_handler_source(body))
    assert "a step stands between it and its" in handler
    # The send's own refusal, dead in its arm, and the one the arm keeps, at the chain's level.
    raises = [line for line in handler.splitlines() if "raise NotImplementedError(" in line]
    assert [len(line) - len(line.lstrip()) for line in raises] == [8, 4]
    with pytest.raises(NotImplementedError, match="MsgSend to OB_R"):
        _run_handler(tmp_path, body)


@pytest.mark.parametrize(
    "dead",
    [
        _line_arm("Else", _SEND_OUT),
        '<Line Data="If (x)"><List/></Line><Line Data="MsgLog %ADT"/>'
        + _line_arm("Else", _SEND_OUT),
    ],
    ids=["orphan", "adopted-across"],
)
def test_no_catch_takes_the_refusal_a_dead_branch_keeps(dead: str, tmp_path: Path) -> None:
    """A Catch around it would run its body in place of the ERROR, as it would for the send's own
    refusal on main: every ``try`` re-raises it past its handlers."""
    body = f"<Try><List>{dead}</List></Try>" + _line_arm("Catch", _SEND_INPUT)
    with pytest.raises(NotImplementedError, match="MsgSend to OB_R"):
        _run_handler(tmp_path, body)


def test_a_dead_branch_keeps_each_refusal_its_body_made_on_main() -> None:
    """Main held one ``raise`` per refused send, so a hand-finish that deletes one meets the next."""
    other = _role_send("other-handle", "%OUT", "OB_S")
    handler = _handler_body(_handler_source(_line_arm("Else", _SEND_OUT + other)))
    raised = [line for line in handler.splitlines() if line.startswith("    raise Not")]
    assert ["OB_R" in raised[0], "OB_S" in raised[1], len(raised)] == [True, True, 2]


def test_an_adopted_across_branch_of_a_switched_off_construct_keeps_its_refusal(
    tmp_path: Path,
) -> None:
    """Closed for its switched-off construct, it is an orphan here. Main orphaned it for the step
    between them and ran its body, so it refused there, and still does."""
    body = (
        '<List Disabled="1"><Line Data="If (x)"><List/></Line></List>'
        '<Line Data="MsgLog %ADT"/>' + _line_arm("Else", _SEND_OUT)
    )
    with pytest.raises(NotImplementedError, match="MsgSend to OB_R"):
        _run_handler(tmp_path, body)


_NOT_RAISED_ON_MAIN = {
    # Dead on main: under a condition or a loop in the body, or in a Catch no raise reached.
    "under-an-if": _line_arm("Else", f'<Line Data="If (a)"><List>{_SEND_OUT}</List></Line>'),
    "under-a-loop": _line_arm(
        "Else", f'<Line Data="ForEach %ADT/OBX $o"><List>{_SEND_OUT}</List></Line>'
    ),
    "in-a-catch": _line_arm("Else", "<Try><List/></Try>" + _line_arm("Catch", _SEND_OUT)),
    # An arm main adopted, so a dead arm there.
    "adopted-with-nothing-between": '<Line Data="If (x)"><List/></Line>'
    + _line_arm("Else", _SEND_OUT),
    # An orphan standing where nothing runs.
    "in-an-if": '<Line Data="If (x)"><List>' + _line_arm("Else", _SEND_OUT) + "</List></Line>",
    "in-a-loop": '<Line Data="ForEach %ADT/OBX $o"><List>'
    + _line_arm("Else", _SEND_OUT)
    + "</List></Line>",
    # A branch of a branch, which no render emitted.
    "branch-of-a-branch": '<Line Data="If (x)"><List/></Line><Line Data="Else"><List>'
    '<Line Data="Else"/>' + _SEND_OUT + "</List></Line>",
    "branch-of-an-orphans-own-branch": _line_arm(
        "Else", _line_arm("Else", '<Line Data="Else"/>' + _SEND_OUT)
    ),
    # A dead arm on main, closed here by its switched-off marker or construct.
    "marker-switched-off": '<Line Data="If (x)"><List>'
    f'<List Disabled="1"><Line Data="Else"/></List>{_SEND_OUT}</List></Line>',
    "construct-switched-off": '<List Disabled="1"><Line Data="If (x)"><List/></Line></List>'
    + _line_arm("Else", _SEND_OUT),
    # A branch of a branch under a stray a switched-off Catch closes, and a switched-off marker
    # in an adopted arm's own list: no render emitted what either held.
    "branch-of-a-stray-a-catch-closes": '<Try><List><List Disabled="1"><Line Data="Catch"/></List>'
    + _line_arm("Else", '<Line Data="Else"/>' + _SEND_OUT)
    + "</List></Try>",
    "marker-switched-off-in-an-adopted-arm": '<Line Data="If (x)"><List/></Line>'
    + _line_arm("Else", f'<List Disabled="1"><Line Data="Else"/></List>{_SEND_OUT}'),
    # Switched off by the operator in the dead body.
    "disabled-statement": _line_arm(
        "Else", _SEND_OUT.replace('<Line Data="', '<Line Disabled="1" Data="')
    ),
    "disabled-wrapper": _line_arm("Else", f'<List Disabled="1">{_SEND_OUT}</List>'),
}


@pytest.mark.parametrize("shape", _NOT_RAISED_ON_MAIN)
def test_a_dead_branch_whose_body_raised_nothing_on_main_keeps_no_refusal(
    shape: str, tmp_path: Path
) -> None:
    """The control: the refusal stands in for a raise main made, and for nothing else. No message
    goes to ERROR for a branch main did not run, and the send after it delivers. A refused send
    a Catch holds ran only if the ``Try`` raised, which is the message's doing. An orphan under a
    dead construct may keep its refusal, which is dead with it, as main's was."""
    body = _NOT_RAISED_ON_MAIN[shape] + _SEND_INPUT
    handler = _handler_body(_handler_source(body))
    assert not [line for line in handler.splitlines() if line.startswith("    raise ")]
    sent = _run_handler(tmp_path, body)
    assert isinstance(sent, list) and [send.to for send in sent] == ["OB_IN"]


def test_a_write_that_raises_only_on_some_messages_is_a_limit_of_the_kept_refusal(
    tmp_path: Path,
) -> None:
    """Pins the limit ADR 0086 (c.2) names. Whether a write in a dead body would have raised depends
    on the message, so no refusal is kept for it: the send after it delivers where main's raise
    sent this message to ERROR. If this starts failing, that limit moved: update the ADR."""
    body = _line_arm("Else", '<Line Data="ItemClear %ADT/ZZZ-1"/>') + _SEND_INPUT
    assert _KEPT not in _handler_source(body)
    sent = _run_handler(tmp_path, body)
    assert isinstance(sent, list) and [send.to for send in sent] == ["OB_IN"]
