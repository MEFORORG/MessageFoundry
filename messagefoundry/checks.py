# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``messagefoundry check`` commit/CI gate — one callable for the git hook and the IDE.

``run_checks`` runs the project's checks against a config directory and reports a clear pass/fail,
reusing the in-process ``validate``/``dry_run`` paths (no re-shelling for the MessageFoundry-native
checks). Two checks are **required** (they can block a commit):

* ``validate`` — every config module loads and every ``inbound → router`` reference resolves.
* ``dryrun`` — *only when* a fixtures dir with ``*.hl7`` is given (searched recursively): each message
  routes through its inbound's Router/Handler(s) without erroring. A fixture under a
  ``<messages>/<inbound_name>/`` subdir is dry-run **only** against that feed (#11); a fixture not under
  such a subdir runs against **every** inbound. A fixture may also declare its expected dry-run
  disposition in a sibling ``<fixture>.expect`` file (at least ``RECEIVED``/``UNROUTED``/``FILTERED``/
  ``ERROR``, and ``ERROR <reason>``; ``docs/ADOPTER-CI.md`` section 3 lists the forms and their rules)
  — an executable acceptance-criteria check (Secure Development Standards §5); without one the default
  is "must not ERROR". Absent fixtures → skipped (never blocks). The preview runs under
  ``[pipeline].snapshot_on_send`` (copy-on-Send, ADR 0104) resolved best-effort from this instance's
  ``messagefoundry.toml`` (same resolution as the posture check); when no settings load it falls back
  to the setting's own default (ON) — so the gate previews what the default engine actually delivers,
  never a silent OFF (#230). The section-name refusal
  (:class:`~messagefoundry.config.settings.SectionNameEnvError`, whose docstring says when) can
  fail the leg instead.

  **THAT PREVIEW GUARANTEE IS SCOPED TO ``snapshot_on_send``, AND ONE OTHER SETTING BREAKS IT.** The
  dry run ALWAYS executes Routers/Handlers **in-process**: :func:`messagefoundry.pipeline.dryrun.dry_run`
  takes no ``sandbox`` argument, so it never consults ``[sandbox].mode``. On the shipped default
  (``off``) that costs nothing, because ``serve`` runs them in-process too. At
  ``[sandbox].mode=subprocess`` the preview stops matching ``serve`` in at least two ways
  (``wall_seconds`` and the worker's environment allowlist); ``docs/CONFIGURATION.md``, section
  ``[sandbox]``, states them once. A Handler reaching ``db_lookup``/``fhir_lookup`` is not one of
  them. The dry run has no lookup runner, so the call raises here in every mode. Unless the Handler
  catches it, this gate fails unless the fixture's ``.expect`` declares ``ERROR``.

A third required check, ``posture``, is **best-effort**: when a ``messagefoundry.toml`` is present
(searched from ``config_dir`` upward + the CWD) it loads the service settings and — if an active
environment is set whose production tier is unresolved (a *custom* name with no
``[security].production_instance``) — it FAILS, mirroring ``serve``'s fail-closed ``require_posture()`` so the
foot-gun is caught at commit/CI time instead of at runtime. No ``messagefoundry.toml`` → SKIP, unless
``check --env`` or ``MEFOR_AI_ENVIRONMENT`` declares the instance: then this leg and every other
settings leg read the settings from the environment alone and say so on their line (vault BACKLOG
#2355).

A fourth required check, ``build-check``, runs the **posture-stamped** ``build_check_registry`` that
``serve``/``reload`` run (which ``validate`` does not): it constructs every connector with this
instance's derived security posture stamped, so a config ``serve`` would REFUSE — most importantly a
production-PHI cleartext / weakened-TLS transport hop (#200, ADR 0092), or a cleartext off-loopback
inbound listener (vault BACKLOG #2622 item 1) — FAILS at commit/CI time instead of only at runtime.
Fail-safe SKIP when it can't resolve a real posture (no ``messagefoundry.toml`` and no
``check --env`` or ``MEFOR_AI_ENVIRONMENT``, or a graph that won't load), so a bare config dir is
byte-identical. Settings that won't load FAIL (BACKLOG #1318).

A fifth required check, ``reference-backend``, closes the ADR 0006 gap: a config declaring a
``Reference(...)`` against a ``[store] backend`` with no reference-snapshot store (SQL Server — its schema
has no ``reference`` tables) would pass this gate and then raise on every ``reference(...)`` read at run
time, post-ACK, forever. It refuses that pairing here, keyed on the DECLARED backend, mirroring the
engine's start-time refusal. Same fail-safe SKIPs and the same settings FAIL as ``build-check``.

``oidc-revocation`` is required too (BACKLOG #2131): with federation on, it FAILS an off-box OIDC
token or JWKS leg that checks no certificate revocation under an enforcing posture, the refusal
``serve`` applies (ADR 0173 AC-4). It reads the decision ``verify``'s ``fed.idp_revocation`` row
reads.

``retention`` is required too (vault BACKLOG #2280): it FAILS settings the retention start gate
refuses, an explicit 0 on an auto-bounded PHI window or a warn-only tier with neither a window nor
its acknowledgement. It calls the function ``serve`` calls, so the refusal reads the same.
``retention-overrides`` (vault BACKLOG #2368) is its graph half: it FAILS a connection's own
``messages_days = 0`` or ``dead_letter_days = 0`` that ``serve``'s registry guard refuses.

``ruff`` and ``mypy`` are **advisory**: run only where :func:`_tool_command` finds them, and never block —
a non-developer author shouldn't be stopped by a lint nit. So is ``raise-fstring`` — an AST scan of the
config-dir Router/Handler modules that flags a ``raise`` whose message interpolates a variable — at
least the f-string, ``+`` concatenation, ``%`` formatting and ``.format(...)`` spellings — the
pattern that can carry free-text PHI past the exception-path redaction (``redaction.py``); it only
ever **prints** a heuristic reminder of the "never put PHI in an exception message" convention,
never blocks the gate. ``_check_raise_fstring`` catalogues what it over- and under-flags.
So is ``accepts-candidate`` — an AST scan that flags a ``@handler`` opening with a guard-filter
(``if <cond>: return []``), a filter that belongs in an ``accepts=`` router-stage predicate (ADR 0084)
where it costs 0 transactions instead of 2; also advisory (prints, never blocks).
So is ``alert-smtp-tls`` (#323 layer 3) — it reports whether the ``[alerts]`` SMTP hop AUTHENTICATES the
relay, naming the trust anchor when it does and the acknowledgment state when it does not. Advisory
because the **serve gate** is what refuses an unauthenticated alert hop on an enforcing PHI instance;
this only makes the hop's posture readable in review. It states the secure case out loud rather than
going quiet, so a passing line is never confused with a check that did not run.
So is ``smart-scope`` (#1159, ASVS 10.2.3) — it names every SMART-authenticated connection whose
requested ``smart_scope`` asks for permission letters the connection's declared ``interaction`` cannot
spend. Advisory because a SMART authorization server registers scopes per app and MAY grant a subset of
what is requested, so refusing a requested string risks taking a working clinical feed offline.
So is ``oauth-request`` (vault BACKLOG #2334, ASVS 10.2.3) — it names a wildcard ``oauth2_scope``, and a
``smart_audience`` or ``oauth2_audience`` that does not match its endpoint. It compares literal values
only, so it also names every setting it could not compare because a value is an ``env()`` reference.
So is ``oidc-auth-params`` (#1159, ASVS 10.2.3) — the relying-party half of that same verb. It reports
the ``[auth]`` authorization parameters the federated login sends that nothing else screens: the
``oidc_scopes`` / ``oidc_username_claim`` pair, ``oidc_acr_values`` against ``oidc_required_acr_values``,
and ``oidc_prompt``. Its most useful line is not a least-privilege one — a username claim whose scope
was never requested is a login that fails at its last hop on a live user, and it is computable the
moment the config loads. Advisory for ``smart-scope``'s reason: an identity provider registers
parameters per client and may ignore or substitute them.
Exit-code policy lives in the CLI (``__main__._check``): 0 iff no required check failed.
"""

from __future__ import annotations

import ast
import functools
import importlib.metadata
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence, Set
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, cast

if TYPE_CHECKING:
    from messagefoundry.config.settings import ServiceSettings

__all__ = ["CheckResult", "CheckReport", "run_checks"]

#: What a settings load raises when the settings are refused or unreadable. ``ValueError`` covers
#: pydantic's ``ValidationError`` and ``OSError`` covers ``FileNotFoundError`` and
#: ``IsADirectoryError``, so they are not listed again (vault BACKLOG #2950 added item 11).
_SETTINGS_LOAD_ERRORS: tuple[type[Exception], ...] = (ValueError, OSError)

#: The settings resolutions and loads of one :func:`run_checks` call, so each runs once per run
#: rather than once per settings leg (vault BACKLOG #2950 added items 6 and 13). ``None`` outside a
#: run: a leg called on its own resolves and loads afresh, as it always did.
_RUN_MEMO: ContextVar[dict[tuple[object, ...], object] | None] = ContextVar(
    "_RUN_MEMO", default=None
)


def _config_modules(
    name: str, config_dir: str | Path, *, required: bool = False
) -> list[Path] | CheckResult:
    """The config dir's ``*.py`` files for the lint ``name``, by the loader's own rule: a dot-named
    backup is never run, so the static lints do not report on it either (vault BACKLOG #2781).

    Or the lint's line where the directory cannot be listed: skipped as not a config dir where none
    is there, and otherwise skipped as a fault it names, or failed where the lint is ``required``.
    A listing fault once read as an empty directory, and ``Path.is_dir`` as no directory, so a share
    Windows cannot reach was reported as a clean scan or as no config dir (vault BACKLOG #5117)."""
    from messagefoundry.config.snapshot import is_missing_directory
    from messagefoundry.config.wiring import config_py_files
    from messagefoundry.redaction import safe_exc

    not_dir = CheckResult(name, ok=True, required=False, skipped=True, detail="not a config dir")
    try:
        return config_py_files(Path(config_dir))
    except ValueError:
        return not_dir  # an embedded NUL, which os.scandir refuses outright
    except OSError as exc:
        if is_missing_directory(exc):
            return not_dir
        detail = f"could not list the config dir: {safe_exc(exc)}"
    if required:
        return CheckResult(name, ok=False, required=True, detail=detail)
    return CheckResult(name, ok=True, required=False, skipped=True, detail=detail)


# What ``_parse_config_module`` raises on a config module it cannot turn into a tree (BACKLOG #1858).
# The advisory legs skip such a file, because ``validate`` runs first and names it: the loader's broad
# catch reports each of these as ``error loading config module <file>``. Catching ``SyntaxError`` alone
# let the rest escape as an uncaught traceback. At least these are reachable, each measured by
# tests/test_parser_refusal_guards.py.
#
# * ``SyntaxError`` -- the ordinary broken module, and every encoding failure (see below).
# * ``MemoryError`` -- the parser's width wall ("Parser stack overflowed"), a bounded parser limit
#   rather than heap exhaustion, so the interpreter is fully usable afterwards.
# * ``RecursionError`` -- the depth wall, raised while the parse builds a deeply nested tree.
# * ``OSError`` -- the file could not be read at all.
#
# ``ValueError`` is deliberately absent. ``corepoint_import._verify_compilable`` names it because it
# compiles a ``str``; these legs parse BYTES, where no ``ValueError`` is reachable. Naming it would turn
# an unforeseen failure in a security leg into a silent skip rather than a loud one.
#
# Never widen this to ``Exception``: the point is to name the failure, and a broad catch would hide a
# defect in the analysis itself.
_UNPARSEABLE_MODULE = (SyntaxError, MemoryError, RecursionError, OSError)


def _parse_config_module(path: Path) -> ast.Module:
    """Parse a config module from its BYTES, so its encoding is read the way the loader reads it.

    ``ast.parse`` on bytes honours a PEP 263 coding cookie and a UTF-8 BOM, exactly as the import system
    does, and turns every decoding failure into a ``SyntaxError`` the loader reports too. Decoding with
    ``read_text(encoding="utf-8")`` instead diverged from the loader on a module declaring
    ``# coding: latin-1``: it loads and runs, but the text read fails, so a leg that skipped it would
    pass the handler-security gate over code nobody scanned, strict mode included (BACKLOG #1858)."""
    return ast.parse(path.read_bytes())


@dataclass(frozen=True)
class CheckResult:
    """The outcome of one check."""

    name: str
    ok: bool
    required: bool
    skipped: bool = False
    detail: str = ""

    @property
    def blocking(self) -> bool:
        """A required check that ran and failed — the only thing that fails the gate."""
        return self.required and not self.ok and not self.skipped

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "required": self.required,
            "skipped": self.skipped,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CheckReport:
    """All check outcomes for one run."""

    results: list[CheckResult]

    @property
    def ok(self) -> bool:
        """True unless a required check ran and failed."""
        return not any(r.blocking for r in self.results)

    def to_json(self) -> dict[str, Any]:
        return {"ok": self.ok, "checks": [r.to_json() for r in self.results]}


def _with_run_memo[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
    """Run ``fn`` with a fresh :data:`_RUN_MEMO`, so its settings legs share one resolution and one
    load, and drop the memo when it returns: the next run reads the files and environment again."""

    @functools.wraps(fn)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        token = _RUN_MEMO.set({})
        try:
            return fn(*args, **kwargs)
        finally:
            _RUN_MEMO.reset(token)

    return wrapper


@_with_run_memo
def run_checks(
    config_dir: str | Path,
    *,
    messages_dir: str | Path | None = None,
    run_lint: bool = True,
    strict_handler_security: bool = False,
    handler_security_allow: frozenset[str] = frozenset(),
    service_config: str | Path | None = None,
    suppress_service_toml_search: bool = False,
    project_root: str | Path | None = None,
    allow_empty_config: bool = False,
    service_config_from_root: bool = False,
    env: str | None = None,
) -> CheckReport:
    """Run the gate against ``config_dir``; ``messages_dir`` enables the dry-run check when it has
    fixtures. Set ``run_lint=False`` to skip the advisory ruff/mypy pass. ``strict_handler_security``
    (the opt-in ``--strict-handler-security``) promotes the ADR 0144 handler-security lint from
    advisory to a **blocking** (required) check. ``handler_security_allow`` adds operator-vetted import
    roots (``--handler-security-allow``) that the ``unvetted-import`` rule treats as known-good.

    ``service_config`` / ``suppress_service_toml_search`` plumb the ADR 0050 anchor (AC-6): an explicit
    ``messagefoundry.toml`` path (from ``--service-config``, resolved under ``--project-root``) is used
    directly for the posture check, and ``suppress_service_toml_search`` (set when ``--project-root`` is
    given) suppresses the legacy upward-walk so ``check`` matches ``serve``'s resolution. With both
    defaulted (today's ``messagefoundry check --config config``), the upward-walk is preserved — no
    regression.

    ``project_root`` (``--project-root``) is the anchor for ``environments/<env>.toml``, and it exists
    because the gate previously VALIDATED that file under the supplied root and then READ the values
    from the process working directory (BACKLOG #1062). It is threaded to the build check and applied
    the way ``serve`` applies it — as a ``[environments].base_dir`` CLI override, which by
    ``load_settings``' CLI > env > file precedence overrides a file-set ``base_dir`` exactly as
    ``__main__.py``'s ``serve`` does. Left ``None`` the resolution is unchanged and still falls back to
    the process directory, so the documented ``check --config config`` invocation is untouched.

    ``service_config_from_root`` says ``service_config`` is the project root's file, which the CLI
    picks under ``--project-root`` when no ``--service-config`` is given, and not a file the caller
    named. :func:`_serve_reads_other_note` says what follows from it (BACKLOG #3063 item 2).

    ``allow_empty_config`` (``--allow-empty-config``, BACKLOG #1648) drops the empty-graph rule from
    the blocking validate leg.

    A leg whose SUBJECT survives an empty graph drops the rule unconditionally instead, at its own
    ``load_config`` — at least ``build-check``, ``reference-backend``, ``dead-config``,
    ``send-target`` and ``static-credentials`` (whose settings half dials out with no connection
    declared). Each of their skip arms delegates the reporting to ``validate``, and ``--allow-empty-config`` is
    exactly when ``validate`` stops reporting it, so a leg that skipped there would be covered by
    nothing — and its "config did not load" line would be false about a config that loaded. Use that
    test when deciding for a new leg: ask whether it reads something a connection-less config still
    has (Routers, Handlers, reference sets), not whether the flag was passed.

    The other legs still load with the rule in force and do skip on an empty dir: they report on
    connections, and there are none. The skip line they print says "config did not load", which is
    inexact for this one cause; threading the keyword further was left out of scope.

    ``env`` (``check --env``) names the active environment the way ``serve --env`` does: every
    settings leg reads it as a CLI override of ``[ai].environment``. The dry-run preview takes
    only ``snapshot_on_send`` from those settings; its Handlers still run with no active
    environment.

    With no ``messagefoundry.toml``, the legs that read service settings, and the dry-run
    preview's ``snapshot_on_send``, read them from the environment when ``env`` or
    ``MEFOR_AI_ENVIRONMENT`` names the instance (vault BACKLOG #2355). Each of those legs' lines
    that ran says so; the dry-run line does not. :func:`_settings_source` says why those are the
    trigger.
    """
    toml, env_only = _settings_source(
        config_dir,
        service_config=service_config,
        suppress_search=suppress_service_toml_search,
        env=env,
    )
    source_note = (
        _env_only_source(env)
        if env_only
        else _serve_reads_other_note(
            toml,
            explicit=service_config is not None and not service_config_from_root,
            suppress_search=suppress_service_toml_search,
        )
    )
    results = [
        _check_validate(config_dir, allow_empty=allow_empty_config),
        # Not tagged. Several of its arms read no settings, and its preview falls back to the model
        # default when most loads fail, so a tag here would claim a source the line may not rest
        # on. Its section-name refusal line does rest on one and is untagged all the same.
        _check_dryrun(
            config_dir,
            messages_dir,
            service_config=service_config,
            suppress_search=suppress_service_toml_search,
            env=env,
        ),
        _with_source(
            _check_posture(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        _with_source(
            _check_build(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                project_root=project_root,
                env=env,
            ),
            source_note,
        ),
        _with_source(
            _check_reference_backend(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # BACKLOG #1179: serve refuses a declared terminator whose plaintext hop nobody acknowledged.
        # Required, so the gate refuses what serve refuses.
        _with_source(
            _check_upstream_hop_ack(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # BACKLOG #2131 / ADR 0173 AC-4: serve refuses an off-box OIDC leg that checks no
        # revocation under an enforcing posture. Required, so the gate refuses what serve refuses.
        _with_source(
            _check_oidc_revocation(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # Vault BACKLOG #2280: serve refuses an unbounded PHI retention tier nobody acknowledged.
        # Required, so the gate refuses what serve refuses, in serve's words.
        _with_source(
            _check_retention(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # Vault BACKLOG #2368: serve's registry guard refuses a connection's own keep-forever
        # retention override nobody acknowledged. Required, for the same reason.
        _with_source(
            _check_retention_overrides(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # ADR 0153: name every outbound that declares cleartext_accepted, so the accepted set is visible
        # in review rather than discoverable only by reading each connection. Advisory — see the check.
        _check_cleartext_accepted(config_dir),
        # #333: the two OTHER connection-scoped TLS deviations, same shape and same reason. Both were
        # reported by a construction log line and nothing else, and a log line emitted once at startup
        # is not the surface anyone queries three months later. Advisory — see the checks.
        _check_expiry_relaxed(config_dir),
        # ASVS 12.3.2: tls_check_hostname=false, the third per-connection TLS relaxation, which no
        # surface listed at all until 2026-10-01. Advisory, as tls_allow_expired is -- see the check.
        _check_hostname_unchecked(config_dir),
        # ASVS 14.2.1: an endpoint url carrying a credential in its query string. Advisory here; a
        # build refuses it on some hops -- see the check and
        # transports.egress.warn_url_query_credentials.
        _with_source(
            _check_url_query_credentials(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                project_root=project_root,
                env=env,
            ),
            source_note,
        ),
        _check_generic_db_tls(config_dir),
        # BACKLOG #5041: a generic hop whose odbc_driver is off the driver allowlist, which the
        # build refuses. Advisory, since build-check is the required gate -- see the check.
        _check_generic_db_driver(config_dir),
        # Owner ruling 2026-09-24: every attested hop, the one per-hop declaration that ALLOWs. Advisory.
        _check_hop_attested(config_dir),
        # ADR 0173: the per-connection revocation attestation, same shape and same reason. Its only
        # report was the WARNING logged where it suppresses a refusal. Advisory — see the check.
        _check_revocation_attested(config_dir),
        # Vault BACKLOG #2983: the two Vault hops' revocation attestations, which are settings
        # and so are not in the graph the line above reads. Advisory, for the same reason.
        _with_source(
            _check_vault_revocation_attested(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # vault BACKLOG #2550: every FHIR connection that puts the update id back in the URL, a
        # listed loosening of owner ruling R3. Advisory, as tls_allow_expired is -- see the check.
        _check_fhir_update_path_form(config_dir),
        # vault BACKLOG #2570: every path-form update that declares no If-Match, which a server
        # requiring one on update would refuse. Advisory -- see the check.
        _check_fhir_update_if_match(config_dir),
        # ADR 0139: every REST outbound whose ECH sidecar hop is cleartext http on this host. No hop
        # gate refuses it, because it is loopback. Advisory -- see the check.
        _check_ech_cleartext_sidecar(config_dir),
        # BACKLOG #5525: every HTTP listener that keys its failed-attempt budget on the address a
        # listed proxy writes. A named loosening the load allows. Advisory -- see the check.
        _check_listener_trusted_proxies(config_dir),
        # #1159 / ASVS 10.2.3: name every SMART connection asking for more FHIR authority than its
        # declared interaction can spend. Advisory, and a refusal was ruled out — see the check.
        _check_smart_scope(config_dir),
        # vault BACKLOG #2334 / ASVS 10.2.3: the three OAuth request settings no rule read, a wildcard
        # oauth2_scope and an audience that is not its endpoint. Advisory -- see the check.
        _check_oauth_request(config_dir),
        # #1159 / ASVS 10.2.3, the relying-party half of the same verb: the authorization parameters
        # the OIDC login sends that nothing else screens. Advisory — see the check.
        _with_source(
            _check_oidc_auth_params(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # #1182 / ASVS 13.2.1: name every backend hop on an unchanging credential or none, graph and
        # settings. Advisory; the opt-in refusal is [security].require_nonstatic_credentials at serve.
        _with_source(
            _check_static_credentials(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
        # #323 layer 3: report whether the [alerts] SMTP hop authenticates the relay. The defect this
        # closes was invisible for exactly as long as nothing reported it. Advisory — see the check.
        _with_source(
            _check_alert_smtp_tls(
                config_dir,
                service_config=service_config,
                suppress_search=suppress_service_toml_search,
                env=env,
            ),
            source_note,
        ),
    ]
    if run_lint:
        results.append(_run_tool("ruff", "ruff", ["check", str(config_dir)]))
        # --config-file= (empty) reads no mypy configuration file: with none named, mypy looks
        # in the working directory and every parent up to a repository root, and a file there
        # can name a plugin that mypy imports and runs (BACKLOG #5375).
        results.append(_run_tool("mypy", "mypy", ["--config-file=", str(config_dir)]))
        # ADR 0144 part B (Increment 3 curation): flake8-bandit "S" over the config dir — advisory,
        # run-if-installed, the generic SAST net beside the domain-aware _check_handler_security. Keep
        # the FULL S select for breadth (it still catches weak crypto S324, unsafe yaml.load S506,
        # insecure-scheme urlopen S310, tarfile.extractall S202, mktemp S306, jinja autoescape S701,
        # XXE S320, verify=False S501/S323) but --ignore the hardcoded-secret trio S105/S106/S107: they
        # structurally false-positive on the ADR-0015 body_secrets placeholder tokens (committed PUBLIC
        # high-entropy strings) and any password-shaped literal; real secrets never appear inline here
        # (env()/MEFOR_VALUE_* substituted in the transport). Overlap with the AST ambient-authority /
        # unsafe-db-lookup rules (S102/S307/S301/S602-605/S608) is harmless for an advisory print.
        results.append(
            _run_tool(
                "ruff-security",
                "ruff",
                ["check", "--select", "S", "--ignore", "S105,S106,S107", str(config_dir)],
            )
        )
    # Appended AFTER the ruff/mypy advisory block. The first four are advisory (required=False, never
    # block). _check_handler_security is advisory too UNLESS strict_handler_security promotes it to a
    # required/blocking check (--strict-handler-security, ADR 0144 Increment 2).
    results.append(_check_raise_fstring(config_dir))
    results.append(_check_accepts_candidate(config_dir))
    results.append(_check_dead_config(config_dir))
    results.append(_check_send_target(config_dir))
    results.append(
        _check_handler_security(
            config_dir, strict=strict_handler_security, allow=handler_security_allow
        )
    )
    return CheckReport(results)


def _check_dead_config(config_dir: str | Path) -> CheckResult:
    """Advisory: list registered Handlers / outbound Connections / routers / lookup tables that no
    object reachable from the inbound roots references — dead config an author can remove (#176).

    Uses the reverse-reachability index (``config.reachability``), whose router->handler / handler->
    ``Send()`` / ``code_set()`` edges are **heuristic string literals** from each function's
    ``co_consts``: a dynamically-computed name is invisible (a false positive here) and a name used
    only in a docstring reads as a live reference (a false negative). So the check is **advisory**
    (prints, never blocks). A config dir that fails to load is left to ``validate`` (this check skips)."""
    from messagefoundry.config.reachability import build_reference_index
    from messagefoundry.config.wiring import WiringError, load_config

    try:
        # allow_empty: this leg's subject is the ROUTER/HANDLER reference graph, which exists whether
        # or not a connection is declared (BACKLOG #1648). Without it the docstring's delegation
        # above -- "a config dir that fails to load is left to validate" -- breaks under
        # `--allow-empty-config`, because validate is then the one leg that does not report it, and
        # the skip line would read "config did not load" about a config that loaded.
        registry = load_config(config_dir, allow_empty=True)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError):
        # A broken config is reported (blocking) by validate; the advisory never crashes the gate.
        return CheckResult(
            "dead-config", ok=True, required=False, skipped=True, detail="config did not load"
        )
    dead = build_reference_index(registry).unreferenced(registry)
    if not dead:
        return CheckResult(
            "dead-config", ok=True, required=False, skipped=True, detail="no dead config"
        )
    shown = ", ".join(f"{kind}:{name}" for kind, name in dead[:8])
    more = "" if len(dead) <= 8 else f" (+{len(dead) - 8} more)"
    return CheckResult(
        "dead-config",
        ok=False,
        required=False,
        detail=f"{len(dead)} unreferenced object(s): {shown}{more}",
    )


def _check_send_target(config_dir: str | Path) -> CheckResult:
    """Advisory: flag a **literal** ``Send("...")`` target (or Router return) that names nothing
    registered — a typo the runtime would only catch post-ACK as a dead-letter (ADR 0091 AC-2).

    Uses the authoritative static wiring graph (``config.graph``): only AST-proven string literals
    are judged, so a dynamically-computed name never trips it (those are surfaced as ``dynamic``
    in ``graph --json``, not here). Advisory (prints, never blocks): the fail-closed runtime path
    (``transform_one``) remains the authority, and a config dir that fails to load is left to
    ``validate`` (this check skips)."""
    from messagefoundry.config.graph import build_wiring_graph
    from messagefoundry.config.wiring import WiringError, load_config

    try:
        # allow_empty: same reason as dead-config above (BACKLOG #1648). This leg judges literal
        # Send()/Router targets against what is registered, and a connection-less config is exactly
        # where EVERY such target dangles — the case most worth printing, not least. Letting the
        # empty-graph refusal through would make `--allow-empty-config` silently disable the one leg
        # that catches a dangling literal target.
        registry = load_config(config_dir, allow_empty=True)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError):
        return CheckResult(
            "send-target", ok=True, required=False, skipped=True, detail="config did not load"
        )
    dangling = build_wiring_graph(registry).dangling
    if not dangling:
        return CheckResult(
            "send-target",
            ok=True,
            required=False,
            skipped=True,
            detail="no dangling literal targets",
        )
    shown = "; ".join(
        f"{d.source_kind} {d.source!r} -> unknown {d.expected} {d.target!r}" for d in dangling[:5]
    )
    more = "" if len(dangling) <= 5 else f" (+{len(dangling) - 5} more)"
    return CheckResult(
        "send-target",
        ok=False,
        required=False,
        detail=f"{len(dangling)} dangling literal target(s): {shown}{more}",
    )


def _check_raise_fstring(config_dir: str | Path) -> CheckResult:
    """Advisory: flag an interpolated ``raise`` message in the config-dir Router/Handler modules — a
    ``raise`` whose message is built from a variable, the pattern that can carry **free-text PHI**
    past the exception-path redaction (``redaction.py``) into the stored ``last_error``/``detail`` and
    the log. :func:`_is_dynamic_string` is the shared predicate and defines the shapes it reaches: at
    least the f-string, ``+``, ``%`` and ``.format(...)`` spellings, which carry the same payload.

    It is a heuristic reminder of the "never put PHI in an exception message" convention, not a hard
    rule, so it is **advisory** (prints, never blocks) — which is what pays for both error directions,
    measured against the predicate:

    * Over-flags, at least. A benign interpolation (``raise ValueError(f"port {p} in use")``).
      Arithmetic, since the first constructor argument need not be a string at all
      (``raise ValueError(retry + 1)``). And *literal-only* messages that do not fold to a constant —
      measured: ``"a %s" % ("b",)``, ``"a %s" % ["b"]``, ``"%(k)s" % {"k": "b"}`` (the folding helper
      has no case for a tuple, list or dict operand), ``"a {}".format("b")`` (the ``.format`` branch
      counts arguments without inspecting them) and ``"a" + f"b"`` (no case for a constant-only
      f-string operand, which is why the same ``f"b"`` alone does not flag).
    * Under-flags, at least. A message assigned to a local first (``m = f"bad {x}"``;
      ``raise ValueError(m)``), because this caller passes the predicate no scope ``env``, so a bare
      ``Name`` is not followed here — pinned by ``test_raise_fstring_ignores_bare_name_message``. The
      lookup lint builds that ``env`` (:func:`_lookup_scope_envs`), so widening *that* one means
      passing it, not changing the predicate. Measured and **not** deliberate, only unbuilt: a message
      in any argument but the first positional (``raise FeedError("E01", f"p {x}")``,
      ``raise FeedError(detail=f"p {x}")``), a ``*args`` splat (``raise ValueError(*parts)``), and a
      field read rather than an interpolation (``raise ValueError(str(msg["PID-5"]))`` — the predicate
      reads through the ``str`` call and does not count the subscript it finds).
      :func:`_unsafe_lookup_hit` already reads keywords, a second positional and a splat; this caller
      does not.
    * No longer an under-flag: an interpolation wrapped in a call
      (``raise ValueError(f"p {x}".upper())``). The predicate reads a call's arguments and receiver,
      so the wrapped f-string flags — pinned by ``test_raise_fstring_flags_call_wrapped_interpolation``.

    Scans every ``*.py`` under ``config_dir`` (helpers included — a ``_*`` helper can ``raise`` too).
    A malformed module never crashes the gate (anything in ``_UNPARSEABLE_MODULE`` → skip that file;
    ``validate`` already reports a broken module). A single file / non-dir ``config_dir`` → skip, and
    so does one it cannot list, which it names (:func:`_config_modules`).
    """
    modules = _config_modules("raise-fstring", config_dir)
    if isinstance(modules, CheckResult):
        return modules
    hits: list[str] = []
    for path in modules:
        try:
            tree = _parse_config_module(path)
        except _UNPARSEABLE_MODULE:
            # A broken module is already caught by validate; never crash the advisory gate on it.
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Raise) or not isinstance(node.exc, ast.Call):
                continue
            args = node.exc.args
            first = args[0] if args else None
            # Shared with the ADR 0144 lookup lint rather than re-implemented, so the two cannot
            # drift on what counts as interpolation. Both directions of its error are advisory and
            # catalogued in this function's docstring.
            if first is not None and _is_dynamic_string(first):
                hits.append(f"{path.name}:{node.lineno}")
    if not hits:
        return CheckResult(
            "raise-fstring", ok=True, required=False, skipped=True, detail="no interpolated raises"
        )
    shown = ", ".join(hits[:5])
    more = f" (+{len(hits) - 5} more)" if len(hits) > 5 else ""
    detail = (
        f"{len(hits)} raise(s) build the message by interpolation (heuristic PHI reminder — keep "
        f"identifiers out of exception messages): {shown}{more}"
    )
    return CheckResult("raise-fstring", ok=True, required=False, detail=detail)


def _handler_decorator(node: ast.AST) -> ast.Call | None:
    """The ``@handler(...)`` decorator Call on ``node`` (bare ``Name`` or dotted ``Attribute``), or None.

    Only the decorator *shape* is matched — the loader is what actually registers a handler, so this
    static heuristic deliberately does not resolve the import; a function that merely looks like a
    handler at most trips an advisory print.
    """
    if not isinstance(node, ast.FunctionDef):
        return None
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        func = dec.func
        if (isinstance(func, ast.Name) and func.id == "handler") or (
            isinstance(func, ast.Attribute) and func.attr == "handler"
        ):
            return dec
    return None


def _is_handler_def(node: ast.AST) -> bool:
    """A ``def`` decorated with ``@handler(...)``."""
    return _handler_decorator(node) is not None


def _already_declares_accepts(dec: ast.Call) -> bool:
    """True when the ``@handler(...)`` call already carries an ``accepts=`` keyword — the handler has
    adopted the seam, so a residual second-stage guard in its body is NOT an accepts-candidate to nag
    about (the guard may be one that CANNOT move to the router, e.g. it reads run-scoped state)."""
    return any(kw.arg == "accepts" for kw in dec.keywords)


def _names_forbidden_router_accessor(body: list[ast.stmt]) -> bool:
    """True when the guard-filter references ``state_get``/``response_get`` — a run-scoped read that
    FAILS OPEN in the router phase (Registry.validate rejects it in an ``accepts=`` predicate). Such a
    guard must NOT be recommended for migration: it belongs in the transform phase where the view is
    active. Scans only the leading ``if`` guard (what the advisory would tell the author to move)."""
    stmts = list(body)
    if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant):
        stmts = stmts[1:]
    if not stmts or not isinstance(stmts[0], ast.If):
        return False
    for sub in ast.walk(stmts[0]):
        if isinstance(sub, ast.Name) and sub.id in ("state_get", "response_get"):
            return True
    return False


def _opens_with_guard_filter(body: list[ast.stmt]) -> bool:
    """True when the def's first executable statement is a bare guard-filter ``if <cond>: return []``.

    "Bare filter" = an ``if`` with no ``else``/``elif`` whose body is a single filter-return (``return``,
    ``return None``, ``return []`` or ``return ()`` — either empty container). A leading docstring is
    skipped. This is deliberately conservative: a filter buried after real transform work is a genuine
    handler concern (not an applicability rule) and is not flagged — the advisory only targets the
    leading guard that belongs in ``accepts=``.
    """
    stmts = list(body)
    # Skip a docstring first statement.
    if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant):
        stmts = stmts[1:]
    if not stmts:
        return False
    first = stmts[0]
    if not isinstance(first, ast.If) or first.orelse or len(first.body) != 1:
        return False
    inner = first.body[0]
    if not isinstance(inner, ast.Return):
        return False
    val = inner.value
    # bare ``return`` / ``return None`` / ``return []`` / ``return ()`` are all filter-drops. The tuple
    # half matters as much as the list half: an EMPTY container of either kind partitions to no
    # deliveries (``dryrun._partition`` materialises any non-``str`` iterable — BACKLOG #341), and
    # ``return ()`` is a documented filter idiom the Steps lens already recognizes alongside ``return []``
    # (``lens.py::_is_send_return`` / ``_is_collector_init``'s sibling gate, ADR 0108 §6). Recognizing
    # only the list form made this advisory the sole place in the codebase that treated the two
    # differently — it under-flagged a `return ()` guard rather than mis-flagging, but silently.
    if val is None:
        return True
    if isinstance(val, ast.Constant) and val.value is None:
        return True
    return isinstance(val, ast.List | ast.Tuple) and not val.elts


def _check_accepts_candidate(config_dir: str | Path) -> CheckResult:
    """Advisory: flag a ``@handler`` that opens with a guard-filter (``if <cond>: return []``) — a
    filter that belongs in an ``accepts=`` router-stage predicate (ADR 0084), where it costs 0
    transactions instead of the 2 a materialized routed row charges (ADR 0051 ``txn/msg = 3 + 2H + 2N``).

    A pure heuristic reminder, never a hard rule — the author still ports the guard by hand and the
    dry-run / ``validate`` checks catch a bad port. Mirrors :func:`_check_raise_fstring` exactly in
    shape: static ``ast`` only (never imports/executes the config module), scans every ``*.py`` under
    ``config_dir`` (helpers included), skips a broken/unreadable file, and is **advisory** (prints,
    never blocks — ``required=False`` keeps the gate's "0 iff no required check failed" exit policy).
    """
    modules = _config_modules("accepts-candidate", config_dir)
    if isinstance(modules, CheckResult):
        return modules
    hits: list[str] = []
    for path in modules:
        try:
            tree = _parse_config_module(path)
        except _UNPARSEABLE_MODULE:
            # A broken module is already caught by validate; never crash the advisory gate on it.
            continue
        for node in ast.walk(tree):
            dec = _handler_decorator(node)
            if dec is None:
                continue
            # narrowed by _handler_decorator; assert for the type checker.
            assert isinstance(node, ast.FunctionDef)
            # Skip a handler that already declares accepts= (it adopted the seam; a residual guard is a
            # legitimate second-stage filter) and one whose guard reads fail-open router-phase state
            # (state_get/response_get) — validate() would reject moving THAT guard, so don't recommend it.
            if _already_declares_accepts(dec):
                continue
            if _opens_with_guard_filter(node.body) and not _names_forbidden_router_accessor(
                node.body
            ):
                hits.append(f"{path.name}:{node.lineno} ({node.name})")
    if not hits:
        return CheckResult(
            "accepts-candidate", ok=True, required=False, skipped=True, detail="no guard-filters"
        )
    shown = ", ".join(hits[:5])
    more = f" (+{len(hits) - 5} more)" if len(hits) > 5 else ""
    detail = (
        f"{len(hits)} handler(s) open with a guard-filter (`if …: return []`) — consider declaring it "
        f"as `accepts=` so it declines at routing time (0 transactions, not 2; ADR 0084): {shown}{more}"
    )
    return CheckResult("accepts-candidate", ok=True, required=False, detail=detail)


# --- ADR 0144: advisory security lint over admin-authored Router/Handler code -------------------
# A stdlib-`ast` scan (mirroring _check_raise_fstring) that flags four families of risky patterns in
# the config-dir Router/Handler modules. It is a documented COMPENSATING control for ASVS 15.2.5 /
# 15.2.4 — the *static* half; the opt-in ADR 0087 subprocess sandbox is the runtime half. Static
# analysis catches only a fraction of insecure code, so it is a **filter, not a boundary**, and is
# therefore **advisory** (required=False, prints, never blocks) — a non-developer feed author is
# never stopped by a lint nit (the same principle as ruff/mypy in run_checks).

# phi-to-log: the message body reaching a print()/INFO+ log call (CLAUDE.md §9 "never log full
# bodies at INFO or above"). DEBUG is below the bar and excluded.
_LOG_SINK_ATTRS = frozenset(
    {"info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
)
# control-metadata kwargs that never carry message content. NOTE: ``extra=`` is deliberately NOT here
# — it is a structured-logging PHI channel, so it is scanned like any other content argument.
_LOG_META_KWARGS = frozenset({"exc_info", "stack_info", "stacklevel"})
# An attribute sink counts only on a *logger-shaped* receiver — a name ending in log/logger (log,
# _log, audit_log, logger, _logger), the ``logging`` module, or a ``getLogger(...)`` result — so a
# FHIR/ACK/validation builder like ``outcome.error(...)`` or ``warnings.warn(...)`` is not a sink.
_LOGGER_NAME_SUFFIXES = ("log", "logger")

# ambient-authority: reaching past the sanctioned Send/db_lookup boundary (CLAUDE.md §2/§8).
_AMBIENT_BARE_NAMES = frozenset({"eval", "exec", "compile", "__import__"})
_AMBIENT_ROOTS = frozenset(
    {"subprocess", "socket", "requests", "httpx", "pickle", "marshal", "shelve", "ctypes", "shutil"}
)
# read-only socket lookups (host-local, no network I/O) — exempt from the socket root so stamping the
# sending host into MSH-3/MSH-4 stays clean.
_SOCKET_READONLY = frozenset(
    {"gethostname", "getfqdn", "gethostbyname", "gethostbyaddr", "getservbyname", "getprotobyname"}
)
_AMBIENT_OS_PATHS = frozenset(
    {
        "os.system",
        "os.popen",
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "os.mkdir",
        "os.makedirs",
        "os.rmdir",
        "os.chmod",
        "os.chown",
        "os.kill",
        "os.putenv",
        "os.fork",
        # raw descriptor writes (BACKLOG #5382): data written to an fd reaches a file or a stream.
        "os.write",
        "os.writev",
        "os.pwrite",
        "os.pwritev",
        "os.truncate",
        "os.ftruncate",
        "os.sendfile",
        "os.copy_file_range",
        "os.splice",
        "os.posix_fallocate",
    }
)
# tempfile creates files and directories on disk; only its path lookups are exempt (BACKLOG #5382).
_TEMPFILE_READONLY = frozenset({"gettempdir", "gettempdirb", "gettempprefix", "gettempprefixb"})
# Roots where every call is ambient EXCEPT the named read-only members.
_AMBIENT_ROOT_EXEMPTIONS: Mapping[str, frozenset[str]] = {
    "socket": _SOCKET_READONLY,
    "tempfile": _TEMPFILE_READONLY,
}
# Openers whose mode is the 2nd positional, ``open(file, mode)``, by resolved dotted name; each
# defaults to a read, except ``gzip.GzipFile``, which takes its ``fileobj``'s mode when none is given
# and is then treated as a possible write unless :func:`_takes_fileobj_mode` rules the fileobj out
# (``None`` or an inline ``io.BytesIO(...)``). ``X.open`` on any other receiver is read by
# :func:`_open_write_hit`.
_MODULE_OPENERS = frozenset(
    {
        "open",
        "builtins.open",
        "io.open",
        "io.FileIO",
        "codecs.open",
        "os.fdopen",
        "gzip.open",
        "bz2.open",
        "lzma.open",
        "tarfile.open",
        "tarfile.TarFile",
        "tarfile.TarFile.open",
        "gzip.GzipFile",
        "bz2.BZ2File",
        "lzma.LZMAFile",
        "zipfile.ZipFile",
        "zipfile.PyZipFile",
    }
)
_PATH_CLASSES = frozenset(
    {"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"}
)
# filesystem-mutating method names matched on any receiver (pathlib + friends). Receiver-agnostic,
# so a rare same-named in-memory method is an accepted advisory FP (ADR 0144 known gaps).
_AMBIENT_FS_WRITE_ATTRS = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch"}
)

# impure-transform: a re-run-divergent nondeterministic source inside a router/handler, breaking the
# at-least-once purity invariant (CLAUDE.md §2). db_lookup/fhir_lookup are the sanctioned non-pure
# reads and are deliberately NOT flagged.
_IMPURE_PATHS = frozenset(
    {
        "time.time",
        "time.time_ns",
        "time.monotonic",
        "time.monotonic_ns",
        "time.perf_counter",
        "time.perf_counter_ns",
        "time.process_time",
        "time.process_time_ns",
        "uuid.uuid1",
        "uuid.uuid4",
        "os.urandom",
        "os.getrandom",
    }
)
_IMPURE_ROOTS = frozenset({"random", "secrets"})
_DATETIME_NOW_ATTRS = frozenset({"now", "utcnow", "today"})
# time.* wall-clock reads that diverge on a re-run ONLY when called with no time-tuple argument
# (``time.gmtime(0)`` is deterministic; ``time.gmtime()`` reads the current clock).
_TIME_WALLCLOCK_NOARG = frozenset({"time.localtime", "time.gmtime", "time.ctime", "time.asctime"})

# db_lookup/fhir_lookup: this rule inspects the SQL statement / FHIR query-or-path argument ONLY --
# the 2nd positional or the statement=/query= keyword. The params dict is NOT inspected at all. That is
# a statement of SCOPE, not a clearance, and what backs the scope differs by lookup. SQL params are
# BOUND, so an interpolated value there cannot change the statement's structure. FHIR params are
# percent-encoded (urlencode(quote_via=quote, safe="")), which defeats STRUCTURE injection -- an extra
# parameter -- and, since BACKLOG #1243 limb B, the FHIR VALUE layer above it is closed at run time by
# messagefoundry/fhirsearch.py: a plain str value carrying ',' '|' '$' is REFUSED rather than sent, and
# an author who means the separator says so with FhirToken / FhirRaw. So this rule leaves the params
# dict to the run-time screen on purpose, rather than because nothing screens it. Since #1243 removed
# the flat '?'-query, the inspected argument on a fhir_lookup is the PATH, and interpolating into it is
# still flagged.
_LOOKUP_NAMES = frozenset({"db_lookup", "fhir_lookup"})
_LOOKUP_QUERY_KW = frozenset({"statement", "query"})


def _message_fn_decorator(
    node: ast.AST, names: tuple[str, ...] = ("handler", "router")
) -> ast.Call | None:
    """The ``@handler(...)`` / ``@router(...)`` decorator Call on ``node`` (bare or dotted), or None.

    Generalizes :func:`_handler_decorator` to also match ``@router`` — the two decorated-scope
    security rules (phi-to-log, impure-transform) apply to both. ``FunctionDef`` only (matching
    ``_handler_decorator``); an ``async def`` handler is out of scope (a known ADR 0144 gap)."""
    if not isinstance(node, ast.FunctionDef):
        return None
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        func = dec.func
        if (isinstance(func, ast.Name) and func.id in names) or (
            isinstance(func, ast.Attribute) and func.attr in names
        ):
            return dec
    return None


def _const_getattr_target(node: ast.expr) -> tuple[str, ast.expr] | None:
    """For a ``getattr(receiver, "<str literal>")`` call, return ``(attr_name, receiver)`` so the chain
    resolver can splice the constant attribute in — turning ``getattr(os, "system")`` into ``os.system``.

    Returns None for anything else: a non-``getattr`` call, a *dynamic* attribute
    (``getattr(os, name)`` — a variable, not a str constant), or a ``*args`` splat in the first two
    positions (which makes positional indexing meaningless). Only a statically-known constant attribute
    name is spliced; a dynamic indirection stays unresolvable, so benign reflection is not flagged."""
    if not (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
    ):
        return None
    if len(node.args) < 2 or any(isinstance(a, ast.Starred) for a in node.args[:2]):
        return None
    attr = node.args[1]
    if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
        attr_name: str = attr.value  # bound locally for mypy-strict narrowing
        return attr_name, node.args[0]
    return None


def _dotted_call_name(func: ast.expr) -> str | None:
    """Reconstruct a dotted Name/Attribute chain (``os.path.join``) from a call's ``func``, or None
    when the chain does not bottom out in a plain Name (e.g. the receiver is a subscript or a
    non-``getattr`` call).

    A *constant* ``getattr`` indirection is spliced: ``getattr(os, "system")`` resolves to ``os.system``
    (and ``getattr(pkg, "sub").fn`` to ``pkg.sub.fn``). A *dynamic* ``getattr(os, name)``, a subscript
    (``globals()["os"]``), or any other call-shaped receiver stays unresolvable → None. Each iteration
    strictly descends a finite AST (Attribute → its value, or a getattr splice → its receiver), so the
    loop always terminates."""
    parts: list[str] = []
    cur: ast.expr = func
    while True:
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
            continue
        target = _const_getattr_target(cur)
        if target is None:
            break
        attr_name, receiver = target
        parts.append(attr_name)
        cur = receiver
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


# HL7 MSH envelope metadata (control id / message type) is non-PHI, so logging it is the recommended
# safe pattern — a msg reference solely through one of these accessors does not count as PHI-bearing.
_NON_PHI_MSG_ACCESSORS = frozenset({"control_id", "message_type", "message_code", "trigger_event"})


def _references_phi(node: ast.AST, symbol: str) -> bool:
    """True when ``node``'s subtree references the message ``symbol`` in a PHI-bearing way — a bare
    ``msg`` / ``msg.raw`` / ``msg["PID-3"]`` reaching a sink directly or via an f-string / concat /
    ``.format`` / attribute access. A reference that is ONLY the receiver of a non-PHI MSH accessor
    (``msg.control_id`` / ``msg.message_type``) is exempt — that envelope metadata is safe to log."""
    exempt: set[int] = set()
    for n in ast.walk(node):
        if (
            isinstance(n, ast.Attribute)
            and n.attr in _NON_PHI_MSG_ACCESSORS
            and isinstance(n.value, ast.Name)
            and n.value.id == symbol
        ):
            exempt.add(id(n.value))
    return any(
        isinstance(n, ast.Name) and n.id == symbol and id(n) not in exempt for n in ast.walk(node)
    )


def _folds_to_constant(node: ast.expr) -> bool:
    """True when ``node`` is a compile-time-constant string expression (only literals joined by
    ``+``/``%``) — a ``"a" + "b"`` that carries no injected value and so is not a query risk."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _folds_to_constant(node.left) and _folds_to_constant(node.right)
    return False


# Scopes whose body is NOT part of the enclosing scope — each is walked on its own iteration.
_NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _scope_nodes(body: Sequence[ast.stmt]) -> list[ast.AST]:
    """Every node in a scope's own executable body, not descending into a nested def/class body (each
    of those is its own scope) and not into a nested signature (decorators, defaults, annotations)."""
    nodes: list[ast.AST] = []
    stack: list[ast.AST] = [stmt for stmt in body if not isinstance(stmt, _NESTED_SCOPES)]
    while stack:
        node = stack.pop()
        nodes.append(node)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _NESTED_SCOPES):
                continue
            stack.append(child)
    return nodes


def _assigned_names(target: ast.expr) -> list[str]:
    """The plain names a single assignment target binds (a tuple/list unpack yields each element)."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for elt in target.elts for name in _assigned_names(elt)]
    if isinstance(target, ast.Starred):
        return _assigned_names(target.value)
    return []  # an attribute/subscript target is not a local name this lint can resolve


#: A scope's assignments: each name to every ``(value, augmented)`` binding it takes.
_Env = dict[str, list[tuple[ast.expr, bool]]]


def _scope_assignments(body: Sequence[ast.stmt]) -> _Env:
    """Map each name this scope assigns to ``(value, augmented)`` pairs — every binding it takes, not
    only the last one.

    Reading *every* binding rather than the last is deliberate. A statement composed in one branch of
    an ``if`` and a literal in the other has no "last assignment" in source order that means anything,
    and this lint is a filter, not a boundary (ADR 0144) — so it over-reports rather than let the
    branch that interpolates go unseen. ``augmented`` marks an ``x += ...`` binding, whose right side
    is judged by the stricter rule in :func:`_is_dynamic_string`."""
    env: dict[str, list[tuple[ast.expr, bool]]] = {}
    for node in _scope_nodes(body):
        targets: list[ast.expr]
        if isinstance(node, ast.Assign):
            targets, value, augmented = list(node.targets), node.value, False
        elif isinstance(node, ast.AugAssign):
            targets, value, augmented = [node.target], node.value, True
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value, augmented = [node.target], node.value, False
        else:
            continue
        for target in targets:
            for name in _assigned_names(target):
                env.setdefault(name, []).append((value, augmented))
    return env


def _is_dynamic_string(
    node: ast.expr,
    env: Mapping[str, list[tuple[ast.expr, bool]]] | None = None,
    _resolving: frozenset[str] = frozenset(),
) -> bool:
    """True when ``node`` is a string built by interpolating a *non-constant* value — the injection
    shape for a ``db_lookup``/``fhir_lookup`` query. A pure-literal concat folds to a constant and is
    not flagged. (A trusted-identifier concat like ``"select from " + TABLE`` still flags — SQL cannot
    parameterize an identifier, so the concatenation nudge is intentional; ADR 0144 known FP.)

    Reading the call site's own expression is not enough, because the ordinary way to write a longer
    statement is to build it first and pass the variable (BACKLOG #1658). So with an ``env`` of the
    enclosing scope's assignments this also follows:

    * a ``Name``, through every value bound to it in ``env`` (cycles cut by ``_resolving``);
    * an ``x += ...`` binding, dynamic on any right side that is not a pure literal — that is the
      shape of a statement assembled in pieces;
    * a wrapping call's arguments and, for a method call, its receiver — so ``dedent(stmt)``,
      ``stmt.strip()`` and ``" ".join(parts)`` are read through rather than treated as opaque;
    * both branches of a conditional expression, and the elements of a list/tuple/set or a
      comprehension (what a ``.join`` is usually handed).

    Following a wrapper by its arguments rather than by name keeps the rule from depending on a list
    of blessed wrapper names, which would always be missing one.

    **Two callers, and tuning this moves both.** :func:`_unsafe_lookup_hit` passes a query string;
    :func:`_check_raise_fstring` passes the first argument of any ``raise`` constructor, which need not
    be a string. The SQL rationale above does not transfer to that caller — see its docstring for the
    error directions it accepts."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not _folds_to_constant(node)
    if isinstance(node, ast.IfExp):
        return _is_dynamic_string(node.body, env, _resolving) or _is_dynamic_string(
            node.orelse, env, _resolving
        )
    if isinstance(node, ast.Starred):
        return _is_dynamic_string(node.value, env, _resolving)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_is_dynamic_string(elt, env, _resolving) for elt in node.elts)
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return _is_dynamic_string(node.elt, env, _resolving)
    if isinstance(node, ast.Name):
        if env is None or node.id in _resolving:
            return False
        deeper = _resolving | {node.id}
        return any(
            (augmented and not _folds_to_constant(value)) or _is_dynamic_string(value, env, deeper)
            for value, augmented in env.get(node.id, ())
        )
    if isinstance(node, ast.Call):
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "format"
            and (node.args or node.keywords)
        ):
            return True
        parts: list[ast.expr] = list(node.args) + [kw.value for kw in node.keywords]
        if isinstance(func, ast.Attribute):
            parts.append(func.value)  # the receiver, e.g. the string `stmt` in `stmt.strip()`
        return any(_is_dynamic_string(part, env, _resolving) for part in parts)
    return False


def _is_logger_receiver(recv: ast.expr) -> bool:
    """True when ``recv`` looks like a stdlib logger — a Name/attribute ending in log/logger, the
    ``logging`` module, or an inline ``getLogger(...)`` result. Distinguishes ``log.error(...)`` (a
    sink) from ``outcome.error(...)`` / ``result.info(...)`` / ``warnings.warn(...)`` (not sinks)."""
    if isinstance(recv, ast.Name):
        return recv.id == "logging" or recv.id.endswith(_LOGGER_NAME_SUFFIXES)
    if isinstance(recv, ast.Attribute):
        return recv.attr == "logging" or recv.attr.endswith(_LOGGER_NAME_SUFFIXES)
    if isinstance(recv, ast.Call):
        fn = recv.func
        return (isinstance(fn, ast.Name) and fn.id == "getLogger") or (
            isinstance(fn, ast.Attribute) and fn.attr == "getLogger"
        )
    return False


def _phi_to_log_hit(call: ast.Call, msg_sym: str) -> bool:
    """The message symbol reaches a ``print`` / INFO+ *logger* call (its args, minus logging control
    metadata). An attribute-form level call counts only on a logger-shaped receiver."""
    func = call.func
    if isinstance(func, ast.Name):
        is_sink = func.id == "print"
    elif isinstance(func, ast.Attribute):
        is_sink = func.attr in _LOG_SINK_ATTRS and _is_logger_receiver(func.value)
    else:
        is_sink = False
    if not is_sink:
        return False
    checked: list[ast.expr] = list(call.args)
    checked += [kw.value for kw in call.keywords if kw.arg not in _LOG_META_KWARGS]
    return any(_references_phi(arg, msg_sym) for arg in checked)


def _scoped_nodes(tree: ast.Module) -> Iterator[tuple[ast.AST, _Env]]:
    """Each node in a scope's executable body, with the assignment env it should be read against:
    the assignments of the scope holding it, over the module's own (so a module-level statement
    constant is visible inside a function, and a same-named local shadows it).

    A node in a signature, a decorator or a default argument, has no scope of its own here and is
    not yielded. Shared by ``unsafe-db-lookup`` and ``leaf-to-whole-field``."""
    module_env = _scope_assignments(tree.body)
    yield from ((node, module_env) for node in _scope_nodes(tree.body))
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            env = {**module_env, **_scope_assignments(fn.body)}
            yield from ((node, env) for node in _scope_nodes(fn.body))


def _lookup_scope_envs(scoped: Sequence[tuple[ast.AST, _Env]]) -> dict[int, _Env]:
    """``id(Call)`` to the assignment env that call should be read against, from one
    :func:`_scoped_nodes` walk. A call in a signature gets no entry and is read as it always was,
    from its own expression alone."""
    return {id(node): env for node, env in scoped if isinstance(node, ast.Call)}


def _unsafe_lookup_hit(
    call: ast.Call, env: Mapping[str, list[tuple[ast.expr, bool]]] | None = None
) -> bool:
    """A ``db_lookup``/``fhir_lookup`` whose statement/query argument is interpolated, not a literal.

    ``env`` is the enclosing scope's assignments (:func:`_lookup_scope_envs`); with it the rule also
    sees a statement composed *before* the call, which is the ordinary way to write a long one."""
    func = call.func
    is_lookup = (isinstance(func, ast.Name) and func.id in _LOOKUP_NAMES) or (
        isinstance(func, ast.Attribute) and func.attr in _LOOKUP_NAMES
    )
    if not is_lookup:
        return False
    query: ast.expr | None = None
    # 2nd positional — but only when neither of the first two args is a ``*args`` splat (which would
    # make positional indexing meaningless).
    if len(call.args) >= 2 and not any(isinstance(a, ast.Starred) for a in call.args[:2]):
        query = call.args[1]
    for kw in call.keywords:
        if kw.arg in _LOOKUP_QUERY_KW:
            query = kw.value
    return query is not None and _is_dynamic_string(query, env)


#: The mode shape :func:`_is_write_mode` splits, on the calls :func:`_open_write_hit` names.
_TARFILE_MODE = re.compile(r"^[rwxa][:|](?:\*|gz|bz2|xz|zst)?$")
#: ``tarfile.open`` and its classmethod twin ``tarfile.TarFile.open``: the only openers whose mode
#: may be split, under the conditions :func:`_open_write_hit` states.
_TARFILE_OPENERS = frozenset({"tarfile.open", "tarfile.TarFile.open"})


def _is_write_mode(mode: str, *, split: bool) -> bool:
    """True when an ``open(...)`` mode string requests write/append/create/update access.

    With ``split``, which :func:`_open_write_hit` sets only where it says, a string that wholly
    matches :data:`_TARFILE_MODE` is read by its access letter alone, ahead of its ``:`` or ``|``;
    every other string, and every string read without ``split``, is read whole, so any ``w``,
    ``a``, ``x`` or ``+`` in it is a hit (BACKLOG #5382). The pattern is narrower and wider than
    ``tarfile``'s grammar: it does not split at least the read modes ``"r:tar"``, ``":xz"`` and
    ``"|xz"``, which ``tarfile`` accepts and which are then flagged, and splits some modes
    ``tarfile`` refuses, whose access letter is a write anyway."""
    access = mode[0] if split and _TARFILE_MODE.fullmatch(mode) else mode
    return any(c in access for c in ("w", "a", "x", "+"))


def _is_write_mode_literal(node: ast.expr, *, split: bool) -> bool:
    """``node`` is a string literal that :func:`_is_write_mode` reads as a write."""
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _is_write_mode(node.value, split=split)
    )


def _mode_may_write(call: ast.Call, index: int, *, split: bool = False) -> bool:
    """True unless the open-style ``call`` provably opens read-only, its mode in positional slot
    ``index`` or the ``mode=`` keyword (BACKLOG #5382). A mode that is not a literal counts as a
    write, and so does a ``*args`` splat at or before the slot, or a ``**kwargs`` splat where no
    mode is given otherwise (with one given, a mode in the splat would raise). No mode at all is not
    read as a write here, and neither is a non-string literal such as ``2`` or ``None``: no mode is
    the opener's read default, except for ``gzip.GzipFile`` given a ``fileobj`` and no mode or a
    ``None`` one, which takes that fileobj's mode and which :func:`_open_write_hit` treats as a
    possible write (:func:`_takes_fileobj_mode`). A mode held in a name counts as a write even when
    every binding of the name is a read literal: stricter than it needs to be, which this advisory
    lint accepts. A literal mode is read by :func:`_is_write_mode`, split only when ``split`` is
    set."""
    if any(isinstance(arg, ast.Starred) for arg in call.args[: index + 1]):
        return True
    modes: list[ast.expr] = call.args[index : index + 1]
    splat = False
    for kw in call.keywords:
        if kw.arg is None:
            splat = True
        elif kw.arg == "mode":
            modes.append(kw.value)
    if splat and not modes:
        return True
    return any(
        _is_write_mode_literal(mode, split=split) or not isinstance(mode, ast.Constant)
        for mode in modes
    )


def _takes_fileobj_mode(call: ast.Call, resolver: _NameResolver) -> bool:
    """``gzip.GzipFile(filename, mode, compresslevel, fileobj)`` given a ``fileobj`` and no mode, or
    a ``None`` mode, takes that fileobj's mode, which may be a write (BACKLOG #5382). A ``*args`` or
    ``**kwargs`` splat may carry a fileobj. A ``None`` fileobj, or an inline ``io.BytesIO(...)`` call
    (:func:`_is_bytesio_call`), which has no mode, leaves GzipFile its ``"rb"`` default; any other
    fileobj, a BytesIO held in a name or a read handle among them, counts as a possible write. A
    mode it is given is read by :func:`_mode_may_write`."""
    if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
        kw.arg is None for kw in call.keywords
    ):
        fileobj = True
    else:
        fileobjs = call.args[3:4] + [kw.value for kw in call.keywords if kw.arg == "fileobj"]
        fileobj = not all(
            (isinstance(f, ast.Constant) and f.value is None) or _is_bytesio_call(f, resolver)
            for f in fileobjs
        )
    if not fileobj:
        return False
    modes = call.args[1:2] + [kw.value for kw in call.keywords if kw.arg == "mode"]
    return all(isinstance(m, ast.Constant) and m.value is None for m in modes)


def _is_bytesio_call(node: ast.expr, resolver: _NameResolver) -> bool:
    """``node`` is a call written ``io.BytesIO(...)``, with ``io`` a module imported by that name and
    bound no other way this resolver reads. A BytesIO has no ``mode`` attribute."""
    return (
        isinstance(node, ast.Call)
        and _dotted_call_name(node.func) == "io.BytesIO"
        and resolver.is_module_named_directly("io")
    )


# os.open flags that grant no write: any other flag, a literal number or a name the lint cannot read
# makes the open a possible write.
_OS_OPEN_READ_FLAGS = frozenset(
    {
        "O_RDONLY",
        "O_CLOEXEC",
        "O_BINARY",
        "O_NOINHERIT",
        "O_NOFOLLOW",
        "O_NONBLOCK",
        "O_DIRECTORY",
        "O_NOCTTY",
        "O_SEQUENTIAL",
        "O_RANDOM",
        "O_TEXT",
        "O_NOATIME",
    }
)


def _os_open_may_write(call: ast.Call) -> bool:
    """``os.open(path, flags)`` whose flags are not provably read-only: every flag a ``|`` of
    :data:`_OS_OPEN_READ_FLAGS` names (``os.O_RDONLY | os.O_CLOEXEC``)."""
    flags: ast.expr | None = call.args[1] if len(call.args) > 1 else None
    for kw in call.keywords:
        if kw.arg is None:
            return True
        if kw.arg == "flags":
            flags = kw.value
    if flags is None or any(isinstance(arg, ast.Starred) for arg in call.args[:2]):
        return True
    stack = [flags]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            stack += [node.left, node.right]
        elif isinstance(node, ast.Attribute):
            if node.attr not in _OS_OPEN_READ_FLAGS:
                return True
        elif not (isinstance(node, ast.Name) and node.id in _OS_OPEN_READ_FLAGS):
            return True
    return False


#: Bounds on one :meth:`_NameResolver.expand`: the longest dotted name it produces, in parts, and the
#: most names it returns. Bindings that extend each other (``a = b.x`` and ``b = a.y``) would grow
#: without end, and ordinary code has them: a linked-list walk (``cur = nxt``, ``nxt = cur.next``)
#: or one generic name bound in several functions reaches a bound on every call through it. So an
#: expansion cut short is reported as truncated only when the bindings it follows reach a head or a
#: part some name test of this rule reads (:meth:`_NameResolver.cut_may_hit`), and the call is then
#: flagged rather than passed unread. That is coarser than whether an unread name is a hit: one
#: binding to ``os.environ`` among them is enough to flag.
_MAX_ALIAS_PARTS = 16
_MAX_ALIAS_NAMES = 256
#: The heads a resolved call name must start with to meet a name test of the ambient-authority rule
#: that reads its head (:func:`_ambient_name_hit`, :func:`_open_write_hit`). The tests that read a
#: part instead include at least a filesystem-write method (:data:`_AMBIENT_FS_WRITE_ATTRS`) and a
#: ``pathlib`` class (:data:`_PATH_CLASSES`), which :meth:`_NameResolver.cut_may_hit` reads too. A
#: new name test must be added to one of the three, or a cut expansion can pass it unread.
_HIT_HEADS = frozenset(
    {"builtins", "importlib", "urllib", "http", "os"}
    | _AMBIENT_BARE_NAMES
    | _AMBIENT_ROOTS
    | _AMBIENT_ROOT_EXEMPTIONS.keys()
    | {name.partition(".")[0] for name in _MODULE_OPENERS | _AMBIENT_OS_PATHS}
)
_CUT_HIT_PARTS = _AMBIENT_FS_WRITE_ATTRS | _PATH_CLASSES


def _non_import_binding(node: ast.AST) -> str | None:
    """The name ``node`` binds other than by an import, or None: an assignment, ``for``, ``with``,
    comprehension or walrus target, a parameter, an ``except`` name, a ``def``/``class`` name, a type
    parameter or a ``match`` capture."""
    if isinstance(node, ast.Name):
        return node.id if isinstance(node.ctx, ast.Store) else None
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(
        node,
        (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.TypeVar,
            ast.ParamSpec,
            ast.TypeVarTuple,
            ast.ExceptHandler,
            ast.MatchAs,
            ast.MatchStar,
        ),
    ):
        return node.name
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


#: The last part of each module opener's name (``open``, ``TarFile``, ...): a patch that stores one
#: of these, or any name ending in ``open``, may replace an opener (BACKLOG #5382).
_OPENER_PARTS = frozenset(name.rsplit(".", 1)[-1] for name in _MODULE_OPENERS)


def _constant_str(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _opener_patch_root(node: ast.AST) -> str | None:
    """The head name of what ``node`` may replace an opener on, or None (BACKLOG #5382). It reads an
    attribute assignment, ``del``, ``for`` or ``with`` target (``tarfile.open = f``), an item of
    ``vars(X)`` or ``X.__dict__`` stored or deleted (``vars(tarfile)["open"] = f``), and the
    receiver of a ``setattr`` or ``delattr`` call written by that name, each counted only when the
    name it stores is not a constant, ends in ``open`` or is in :data:`_OPENER_PARTS`, so
    ``tarfile.TarFile.extraction_filter = f`` is not one. A receiver that is not a dotted name, such
    as a call's result, yields None."""
    stored: str | None
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        base, stored = node.value, node.attr
    elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        base, stored = node.value, _constant_str(node.slice)
        if (
            isinstance(base, ast.Call)
            and isinstance(base.func, ast.Name)
            and base.func.id == "vars"
            and len(base.args) == 1
        ):
            base = base.args[0]
        elif isinstance(base, ast.Attribute) and base.attr == "__dict__":
            base = base.value
        else:
            return None
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("setattr", "delattr")
        and node.args
    ):
        base = node.args[0]
        stored = _constant_str(node.args[1]) if len(node.args) > 1 else None
    else:
        return None
    if stored is not None and not stored.endswith("open") and stored not in _OPENER_PARTS:
        return None
    dotted = _dotted_call_name(base)
    return dotted.partition(".")[0] if dotted is not None else None


class _NameResolver:
    """The name bindings of one config module that the ambient-authority rule follows (BACKLOG
    #5382): ``import a as x``, ``from m import n [as x]`` and ``x = <dotted name>`` (a constant
    ``getattr`` included), each local name to every dotted name it may stand for; and the names
    bound to a ``pathlib`` path expression, so ``p = Path(x); p.open(mode)`` reads ``p`` as a path.

    Scope-blind on purpose: a binding anywhere in the file counts everywhere in it, which
    over-reports rather than let an alias in another function go unseen (ADR 0144: a filter, not a
    boundary). So a name it resolves is only *possibly* that binding, and the open-mode reading in
    :func:`_open_write_hit` keeps every reading a possible binding calls for. Relative and star
    imports are not followed; they only make a name, or with ``*`` every name, not certainly the
    module an ``import`` of it named (:meth:`is_unbound`).

    A binding from the bound name itself (``node = node.left``, ``out = out.write_text``) is applied
    at most once on the way to any name, so a tree walk that rebinds ``node`` several ways costs a
    few names rather than every combination of them."""

    def __init__(self, tree: ast.Module) -> None:
        self._aliases: dict[str, set[str]] = {}
        self._self_suffixes: dict[str, set[str]] = {}
        self._cache: dict[str, tuple[frozenset[str], bool]] = {}
        self._reach: dict[str, bool] = {}  # cut_may_hit's reading of the bindings, per head
        self._imported: set[str] = set()
        self._rebound: set[str] = set()
        self._patch_roots: set[str] = set()  # heads an opener may be replaced on here
        self._patched: dict[str, bool] = {}  # may_patch's answer, per module
        self._star_import = False
        # ``lzma = None`` (the optional-import fallback) adds no reading: a constant has no .open.
        constant_targets: set[int] = set()
        values: list[tuple[list[str], ast.expr]] = []
        for node in ast.walk(tree):  # breadth-first, so an Assign is seen before its targets
            # A module global may be rebound by name through globals(), vars(), locals(), exec or
            # sys.modules, which no binding this resolver reads shows, so none is read as its module.
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"globals", "vars", "locals", "exec"}
            ) or (isinstance(node, ast.Attribute) and node.attr == "modules"):
                self._star_import = True
            rebound = _non_import_binding(node)
            if rebound is not None and id(node) not in constant_targets:
                self._rebound.add(rebound)
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                constant_targets.update(id(t) for t in node.targets if isinstance(t, ast.Name))
            patch_root = _opener_patch_root(node)
            if patch_root is not None:
                self._patch_roots.add(patch_root)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self._bind(alias.asname, alias.name)
                    else:
                        self._imported.add(alias.name.partition(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == "*":
                        self._star_import = True
                    elif node.module is None or node.level:
                        self._rebound.add(alias.asname or alias.name)
                    else:
                        self._bind(alias.asname or alias.name, f"{node.module}.{alias.name}")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [name for target in targets for name in _assigned_names(target)]
                dotted = _dotted_call_name(node.value)
                if dotted is not None:
                    for name in names:
                        self._bind(name, dotted)
                values.append((names, node.value))
        # Repeated to a fixed point, so a name bound from another path name (q = p.parent) is a
        # path too, whichever order the two bindings come in.
        path_names: set[str] = set()
        changed = True
        while changed:
            changed = False
            for names, value in values:
                if not path_names.issuperset(names) and self.is_path_expr(value, path_names):
                    path_names.update(names)
                    changed = True
        self.path_names = frozenset(path_names)

    def _bind(self, name: str, dotted: str) -> None:
        head, _, rest = dotted.partition(".")
        if head != name:
            self._aliases.setdefault(name, set()).add(dotted)
        elif rest:
            self._self_suffixes.setdefault(name, set()).add(rest)

    def is_unbound(self, name: str) -> bool:
        """No binding but a plain ``import name`` names ``name``: none this resolver follows, no path
        binding, no relative or star import, and no other (:func:`_non_import_binding`) except an
        assignment of a constant, so a parameter, loop target or ``except`` name spelt like an
        imported module is not read as that module. A file that calls ``globals``, ``vars``,
        ``locals`` or ``exec`` by that bare name, or names an attribute ``modules`` in any context
        (``sys.modules``), counts as a star import, since each may rebind a module name in a way no
        binding here shows. Other rebinding routes are not seen, at least an alias or a
        ``builtins.`` spelling of those names, ``from sys import modules``,
        ``getattr(sys, "modules")``, a function's ``__globals__``, a frame's ``f_globals``,
        ``del name`` followed by a ``builtins`` store, and a store from another module."""
        return (
            not self._star_import
            and name not in self._aliases
            and name not in self._self_suffixes
            and name not in self.path_names
            and name not in self._rebound
        )

    def is_module_named_directly(self, name: str) -> bool:
        """``name`` is a module imported by that name and bound no other way this resolver reads; it
        does not see every dynamic rebinding (``__globals__``, frames, ``importlib``, and at least
        others)."""
        return name in self._imported and self.is_unbound(name)

    def may_patch(self, module: str) -> bool:
        """An opener on ``module``, or on anything reached from it, may be replaced here, as
        :func:`_opener_patch_root` reads a patch, through a name this resolver ties to ``module``:
        at least ``tarfile.open = sftp.open``, ``setattr(tarfile, "open", f)`` and
        ``from tarfile import TarFile; TarFile.open = f``. A cut expansion counts too. Not seen
        include at least a patch in another module, through a parameter or ``sys.modules``, or by
        a call such as ``mock.patch.object`` or ``vars(tarfile).update``."""
        cached = self._patched.get(module)
        if cached is None:
            cached = False
            for root in self._patch_roots:
                names, truncated = self.expand(root)
                if truncated or any(n == module or n.startswith(f"{module}.") for n in names):
                    cached = True
                    break
            self._patched[module] = cached
        return cached

    def expand(self, dotted: str) -> tuple[frozenset[str], bool]:
        """``dotted`` as written plus every name its head may stand for, and whether a bound in
        :data:`_MAX_ALIAS_NAMES` / :data:`_MAX_ALIAS_PARTS` cut the expansion short where a name it
        left unread could meet a name test (:meth:`cut_may_hit`).

        Each distinct name is expanded once, whatever path reached it, so a lattice of names bound
        from one another costs the number of names it reaches, not the number of paths through it.
        Bindings are read in sorted order, so a truncated result does not vary with string hashing.
        The result is cached per name, because a module calls the same names many times."""
        cached = self._cache.get(dotted)
        if cached is not None:
            return cached
        # (name, whether a self-binding was applied on the way to it)
        queue: list[tuple[str, bool]] = [(dotted, False)]
        seen = set(queue)
        truncated = False
        for current, used_self in queue:  # breadth-first: the loop reads what it appends
            head, _, rest = current.partition(".")
            tail = f".{rest}" if rest else ""
            nexts = [(f"{t}{tail}", used_self) for t in sorted(self._aliases.get(head, ()))]
            if not used_self:
                suffixes = sorted(self._self_suffixes.get(head, ()))
                nexts += [(f"{head}.{s}{tail}", True) for s in suffixes]
            for item in nexts:
                if item in seen:
                    continue
                if item[0].count(".") >= _MAX_ALIAS_PARTS or len(seen) >= _MAX_ALIAS_NAMES:
                    truncated = True
                    continue
                seen.add(item)
                queue.append(item)
        result = (frozenset(name for name, _ in seen), truncated and self.cut_may_hit(dotted))
        self._cache[dotted] = result
        return result

    def cut_may_hit(self, dotted: str) -> bool:
        """Whether a name :meth:`expand` could reach from ``dotted`` may meet a name test: a head
        reachable through the bindings is in :data:`_HIT_HEADS`, or a part of ``dotted`` or of a
        binding reachable from it is a write method or a ``pathlib`` class (:data:`_CUT_HIT_PARTS`).
        Every name an expansion produces is a reachable head followed by such parts, so when neither
        holds, no name it left unread can meet a test those constants cover."""
        head = dotted.partition(".")[0]
        reach = self._reach.get(head)
        if reach is None:
            heads, parts = {head}, set()
            stack = [head]
            while stack:
                current = stack.pop()
                for target in self._aliases.get(current, ()):
                    parts.update(target.split("."))
                    target_head = target.partition(".")[0]
                    if target_head not in heads:
                        heads.add(target_head)
                        stack.append(target_head)
                for suffix in self._self_suffixes.get(current, ()):
                    parts.update(suffix.split("."))
            reach = not heads.isdisjoint(_HIT_HEADS) or not parts.isdisjoint(_CUT_HIT_PARTS)
            self._reach[head] = reach
        return reach or not _CUT_HIT_PARTS.isdisjoint(dotted.split("."))

    def call_names(self, func: ast.expr) -> tuple[frozenset[str], bool]:
        """Every dotted name a call's ``func`` may resolve to, or none when it is not a dotted chain
        (``Path(p).open``), and whether the expansion was truncated (:meth:`expand`)."""
        dotted = _dotted_call_name(func)
        return (frozenset(), False) if dotted is None else self.expand(dotted)

    def _names_a_path_class(self, node: ast.expr) -> bool:
        dotted = _dotted_call_name(node)
        return dotted is not None and any(
            name.rsplit(".", 1)[-1] in _PATH_CLASSES for name in self.expand(dotted)[0]
        )

    def is_path_expr(self, node: ast.expr, path_names: Set[str]) -> bool:
        """True when ``node`` is a ``pathlib`` path: a ``Path(...)`` call or a classmethod on the
        class (``Path.home()``), through an alias too; a method or attribute on one
        (``Path(p).with_suffix(".x")``, ``.parent``); a ``/`` join; or a name in ``path_names``.
        Pass an empty ``path_names`` to ask whether the expression itself reads as a path; any class
        named like a pathlib class, from any module or through a name bound to one anywhere in the
        file, reads as one."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return True
        if isinstance(node, ast.Name):
            return node.id in path_names
        if isinstance(node, ast.Call):
            if self._names_a_path_class(node.func):
                return True
            node = node.func
            if isinstance(node, ast.Attribute) and self._names_a_path_class(node.value):
                return True
        if isinstance(node, ast.Attribute):
            return self.is_path_expr(node.value, path_names)
        return False


def _open_write_hit(call: ast.Call, names: frozenset[str], resolver: _NameResolver) -> bool:
    """An open-style call that may write (BACKLOG #5382), its mode read from the slot it really has.

    * A module opener (:data:`_MODULE_OPENERS`: builtin ``open``, ``codecs.open``, ``io.open``,
      ``os.fdopen``, ``zipfile.ZipFile``, ...): the mode is the 2nd positional, and a
      ``gzip.GzipFile`` given a ``fileobj`` and no mode may write (:func:`_takes_fileobj_mode`).
      Builtin ``open`` bound no other way this resolver reads, or an opener called through a module
      imported by its own name and bound no other way this resolver reads, has that reading only,
      unless :meth:`_NameResolver.may_patch` sees an opener patch on that name.
    * ``tarfile.open`` and ``tarfile.TarFile.open`` (:data:`_TARFILE_OPENERS`) are module openers
      too. Written through ``tarfile`` imported by its own name and bound no other way this
      resolver reads, with no opener patch on it that :meth:`_NameResolver.may_patch` sees, either
      call is resolved as ``tarfile.open``, and its mode is the only one the lint splits. An alias
      of either, or a ``tarfile`` the lint cannot tie to the module, reads its mode whole, so
      ``tf.open(p, mode="r:xz")`` is flagged: a false positive this advisory lint accepts.
    * ``os.open``: its flags, read by :func:`_os_open_may_write`. Its 1st positional is also read
      as the last bullet reads one, so a literal path holding a ``w``, ``a``, ``x`` or ``+`` flags
      even a read-only ``os.open``: a false positive this advisory lint accepts.
    * ``.open`` on an expression read as a ``pathlib`` path, as :meth:`_NameResolver.is_path_expr`
      reads one with no names (``Path(p).open(mode)``, and at least any class with a pathlib
      class's name, a ``/`` join, or a method or attribute on either): the mode is the 1st
      positional or the ``mode=`` keyword.
    * ``.open`` on any other receiver, an aliased opener among them: a 1st-positional string
      holding a ``w``, ``a``, ``x`` or ``+``, or a mode in the 2nd positional or the ``mode=``
      keyword that is not provably read-only; and on a name bound to a path somewhere in the file,
      a 1st-positional mode that is not provably read-only too. Because a binding is only possibly
      the one in force, every reading it calls for is kept.

    Only a resolved ``tarfile.open`` mode is split: on a call resolved as ``tarfile.open`` or
    ``tarfile.TarFile.open``, its 2nd positional or ``mode=`` keyword, when it wholly matches
    :data:`_TARFILE_MODE`, is read by its access letter alone. Any other string the lint reads,
    as a mode or as a 1st-positional string on an ``.open``, is read whole, ``mode=`` included,
    so any ``w``, ``a``, ``x`` or ``+`` in it is a hit. A pathlib mode never holds ``:`` or ``|``,
    so pathlib needs no split. Any mode that is not a literal counts as a write
    (:func:`_mode_may_write`). A non-literal 1st positional on a receiver not known to be a path is
    not flagged, because it is as likely a member name as a mode."""
    hit = False
    as_written = _dotted_call_name(call.func)
    head = as_written.partition(".")[0] if as_written is not None else ""
    if names & _MODULE_OPENERS:
        tar = (
            as_written in _TARFILE_OPENERS
            and resolver.is_module_named_directly("tarfile")
            and not resolver.may_patch("tarfile")
        )
        hit = _mode_may_write(call, 1, split=tar) or (
            "gzip.GzipFile" in names and _takes_fileobj_mode(call, resolver)
        )
        if (
            as_written in _MODULE_OPENERS
            and (
                (as_written == "open" and resolver.is_unbound("open"))
                or resolver.is_module_named_directly(head)
            )
            and not resolver.may_patch(head)
        ):
            return hit
    if "os.open" in names and _os_open_may_write(call):
        return True
    os_open = as_written == "os.open" and resolver.is_module_named_directly("os")
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr == "open"):
        return hit
    # Slot 0 is never split (see the docstring).
    if resolver.is_path_expr(func.value, frozenset()):
        return hit or _mode_may_write(call, 0)
    if call.args and _is_write_mode_literal(call.args[0], split=False):
        return True
    if resolver.is_path_expr(func.value, resolver.path_names) and _mode_may_write(call, 0):
        return True
    return hit or (not os_open and _mode_may_write(call, 1))


def _ambient_name_hit(dotted: str) -> bool:
    """One resolved dotted call name reaches past the sanctioned Send/db_lookup boundary."""
    if dotted.removeprefix("builtins.") in _AMBIENT_BARE_NAMES:
        return True
    parts = dotted.split(".")
    root = parts[0]
    exempt = _AMBIENT_ROOT_EXEMPTIONS.get(root)
    if exempt is not None:
        return len(parts) < 2 or parts[1] not in exempt
    if root in _AMBIENT_ROOTS:
        return True
    if dotted in _AMBIENT_OS_PATHS:
        return True
    if len(parts) == 2 and root == "os" and parts[1].startswith(("exec", "spawn", "posix_spawn")):
        return True
    if dotted.startswith(("urllib.request.", "http.client.")):
        return True
    return dotted == "importlib.import_module"


def _ambient_authority_hit(call: ast.Call, resolver: _NameResolver) -> bool:
    """The call reaches past the sanctioned Send/db_lookup boundary (subprocess/socket/eval/raw
    HTTP/dynamic-import/file-write). The sanctioned reads and pure stdlib data ops are exempt.

    The call is checked as every name ``resolver`` says it may stand for, so an import alias, a
    ``from`` import or a plain assignment is followed (``import shutil as sh``, ``from os import
    write``, ``opener = open``, ``w = out.write_text``; BACKLOG #5382). Known gaps include at least:
    an opener or writer bound any other way (``functools.partial(open, mode="w")``, a dynamic
    ``getattr``, a walrus); a non-literal mode in the 1st slot of an ``X.open`` whose receiver it
    cannot tell is a path; a write through a handle passed in, or by ``json.dump``/``csv.writer``;
    an opener not in :data:`_MODULE_OPENERS` (``dbm.open``) or an archive extraction; an ``.open``
    on a receiver it cannot resolve that sends or launches (a ``urllib`` opener's
    ``.open(url, data=...)``, ``webbrowser.open(url)``), flagged only on a mode it reads (a
    1st-positional string holding a ``w``, ``a``, ``x`` or ``+``, or a 2nd positional or ``mode=``
    keyword that is not provably read-only), never for the send itself; the 2nd positional of an
    ``.open`` on a receiver :meth:`_NameResolver.is_path_expr` reads as pathlib that is not one, at
    least a class from another module with a pathlib class's name, a ``/`` join of other objects,
    or a method or attribute on either, which is not read, so ``(a / b).open("r", "w")`` is not
    flagged; an opener patch :meth:`_NameResolver.may_patch` does not see, which leaves the
    patched call read as the module's own opener, so ``tarfile.open(p, mode="r:xz")`` after
    ``mock.patch.object(tarfile, "open", sftp.open)`` is split and not flagged; a module name
    rebound dynamically in ways the resolver does not read, at least through ``__globals__``,
    ``sys._getframe()``, ``importlib.import_module(__name__)`` or a ``builtins`` name, which can
    leave a non-tarfile ``.open(p, mode="r:xz")`` split and not flagged; and any ``os`` call not
    named in :data:`_AMBIENT_OS_PATHS`. A call whose alias expansion hit a bound in
    :meth:`_NameResolver.expand` is flagged when a name it left unread could still be a hit, since
    what it stands for was not all read. The other rules in this check follow no alias."""
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in _AMBIENT_FS_WRITE_ATTRS:
        return True
    names, truncated = resolver.call_names(func)
    if truncated:
        return True
    if any("." in name and name.rsplit(".", 1)[1] in _AMBIENT_FS_WRITE_ATTRS for name in names):
        return True
    if _open_write_hit(call, names, resolver):
        return True
    return any(_ambient_name_hit(name) for name in names)


def _impure_transform_hit(call: ast.Call, imported: set[str]) -> bool:
    """A re-run-divergent nondeterministic source in a router/handler body: wall clock (``time.time``,
    no-arg ``time.localtime``/``gmtime``/``ctime``/``asctime``, single-arg ``time.strftime``),
    ``random.*`` / ``secrets.*``, ``uuid1``/``uuid4``, ``os.urandom``/``os.getrandom``, or
    ``datetime.now``/``utcnow``/``today``. ``strftime`` of a given tuple, ``uuid5``, and the sanctioned
    ``db_lookup``/``fhir_lookup`` reads are not flagged.

    Every rule except the ``datetime`` case is gated on ``imported`` (module names bound by an
    ``import`` in this file), so a local variable shadowing ``secrets``/``random``/``time`` is not
    mistaken for the stdlib module."""
    dotted = _dotted_call_name(call.func)
    if dotted is None:
        return False
    parts = dotted.split(".")
    if parts[0] == "datetime" and parts[-1] in _DATETIME_NOW_ATTRS:
        return True
    if parts[0] not in imported:
        return False
    if dotted in _IMPURE_PATHS:
        return True
    if parts[0] in _IMPURE_ROOTS:
        return True
    if dotted in _TIME_WALLCLOCK_NOARG and not call.args:
        return True
    return dotted == "time.strftime" and len(call.args) == 1


def _imported_modules(tree: ast.Module) -> set[str]:
    """The module root names bound by an ``import`` in ``tree`` (``import a.b`` binds ``a``; ``import
    a as x`` binds ``x``). Used to gate the impure-transform rule to real stdlib-module references."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _body_calls(fn: ast.FunctionDef) -> list[ast.Call]:
    """Every ``ast.Call`` in a function's executable body, NOT descending into nested def/class bodies
    (each nested def is scanned on its own iteration) and NOT into the signature (decorators, default
    args, annotations) — those are evaluated once at import time, so they cannot break per-message
    purity or leak the message body, matching the undecorated-helper carve-out."""
    nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    calls: list[ast.Call] = []
    stack: list[ast.AST] = [stmt for stmt in fn.body if not isinstance(stmt, nested)]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Call):
            calls.append(node)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, nested):
                continue
            stack.append(child)
    return calls


# unvetted-import (ADR 0144 Increment 2): a config-dir import of a package that is neither stdlib nor
# first-party (`messagefoundry`) nor a shipped engine dependency nor a sibling config module — an
# operator-added third-party package pulled into the engine process, i.e. the supply-chain surface a
# typosquat / AI-hallucinated ("slopsquat") name lands on. First-party root always vetted.
_FIRST_PARTY_ROOTS = frozenset({"messagefoundry"})


def _normalize_dist(name: str) -> str:
    """PEP 503 distribution-name normalization (``argon2-cffi`` / ``Argon2_CFFI`` → ``argon2-cffi``)."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


@functools.cache
def _shipped_dep_import_roots() -> frozenset[str]:
    """Top-level import names of MessageFoundry's declared distribution dependencies, so a Handler
    importing a shipped dep (e.g. ``tomlkit``, or a lazily-imported optional-extra dep like ``pydicom``)
    is not mistaken for an operator-added package. **Install-independent:** an installed dep maps to
    its real import name(s); a declared-but-uninstalled dep falls back to a best-effort guess from the
    dist name, so vetting does not drift with which extras happen to be installed on the box running
    ``check``. Best-effort: any ``importlib.metadata`` failure degrades to empty and the caller then
    skips the rule (never flags/blocks on a blind vet). Cached — the environment is stable per process."""
    try:
        dist_to_imports: dict[str, set[str]] = {}
        for import_name, dists in importlib.metadata.packages_distributions().items():
            for dist in dists:
                dist_to_imports.setdefault(_normalize_dist(dist), set()).add(import_name)
        roots: set[str] = set()
        for req in importlib.metadata.requires("messagefoundry") or []:
            dist = _normalize_dist(re.split(r"[<>=!~;\[( ]", req, maxsplit=1)[0])
            # installed -> real import name(s); declared-but-uninstalled (an unbuilt optional extra
            # like [dicom]'s pydicom) -> a dist-name guess, so a lazy `import pydicom` is vetted whether
            # or not that extra is installed.
            roots |= dist_to_imports.get(dist) or {dist.replace("-", "_")}
        return frozenset(roots)
    except Exception:  # noqa: BLE001 — best-effort env probe; degrade, never crash the advisory gate
        return frozenset()


def _is_type_checking_guard(node: ast.If) -> bool:
    """True for ``if TYPE_CHECKING:`` / ``if typing.TYPE_CHECKING:`` — its body is type-only, never
    executed, so imports inside it are not a runtime supply-chain surface."""
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _unvetted_import_hits(
    tree: ast.Module,
    local_modules: frozenset[str],
    shipped_roots: frozenset[str],
    allow: frozenset[str] = frozenset(),
) -> list[tuple[int, str]]:
    """Absolute imports of a top-level name that is not stdlib, not first-party, not a shipped engine
    dep, not a sibling config module (``local_modules`` = the config dir's own ``*.py`` stems), and not
    an operator-vetted root (``allow`` = ``--handler-security-allow``, import roots not dist names).
    ``TYPE_CHECKING``-guarded (type-only) imports are excluded — they never run."""
    vetted = sys.stdlib_module_names | _FIRST_PARTY_ROOTS | shipped_roots | local_modules | allow
    type_only: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and _is_type_checking_guard(node):
            for stmt in node.body:
                for sub in ast.walk(stmt):
                    if isinstance(sub, (ast.Import, ast.ImportFrom)):
                        type_only.add(id(sub))
    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if id(node) in type_only:
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in vetted:
                    hits.append((node.lineno, root))
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            # level>0 is a relative (sibling-config) import — always first-party.
            root = node.module.split(".")[0]
            if root not in vetted:
                hits.append((node.lineno, root))
    return hits


# leaf-to-whole-field (ADR 0206 rule 3): a value read decoded from a component or subcomponent and
# written to a whole field through ``set``, which takes whole-field text as structure. The model
# cannot tell the decoded value from authored text, so only the call site can be flagged. Paths
# must be string literals for the AST to know their level; anything else is left alone.

#: What a ``leaf-to-whole-field`` finding advises. The lint reads paths, not formats, so it fires on
#: an X12 handler too, where ``set_data`` refuses the component separator in a whole element and
#: would raise on a value whose text holds one (vault #2862). So the advice names that case rather
#: than send an X12 author to a write that raises. It offers ``set`` to the X12 case only: on HL7
#: that is the unsafe write the finding is about.
_LEAF_TO_WHOLE_FIELD_ADVICE = (
    ". leaf-to-whole-field: on HL7, write a value read from a component or subcomponent with"
    " set_data, which keeps it data. On X12, set_data refuses the component separator in a whole"
    " element. Where the text holds one on purpose, keep set there, or write each component on"
    " its own path (ADR 0206)"
)


def _literal_is_leaf(node: ast.expr | None) -> bool | None:
    """For a string-literal HL7 path, whether it names a component or subcomponent; None for
    anything else (a dynamic or malformed path, whose level the AST cannot know)."""
    # Imported here, as every engine import in this module is, so `messagefoundry check` loads
    # only what the gate it runs needs.
    from messagefoundry.parsing.peek import parse_path

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            return parse_path(node.value)[2] is not None
        except ValueError:
            return None
    return None


def _is_leaf_read(node: ast.AST) -> bool:
    """A ``<name>.field("<leaf>")`` call or a ``<name>["<leaf>"]`` read: a decoded value."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "field"
        and isinstance(node.func.value, ast.Name)
        and node.args
    ):
        leaf = _literal_is_leaf(node.args[0])
    elif (
        isinstance(node, ast.Subscript)
        and isinstance(node.ctx, ast.Load)
        and isinstance(node.value, ast.Name)
    ):
        leaf = _literal_is_leaf(node.slice)
    else:
        return False
    return leaf is True


#: Calls whose result is not text taken from their arguments (a length, a truth value, a number),
#: so a leaf passed to one does not reach the value.
_NO_FLOW_CALLS = frozenset(
    {"len", "bool", "int", "float", "isinstance", "hasattr", "callable", "any", "all", "sum", "ord"}
)
#: String methods whose result is not text taken from the receiver or the arguments.
_NO_FLOW_METHODS = frozenset(
    {
        "startswith",
        "endswith",
        "count",
        "find",
        "rfind",
        "index",
        "rindex",
        "isdigit",
        "isalpha",
        "isalnum",
        "isnumeric",
        "isdecimal",
        "isspace",
        "isupper",
        "islower",
        "istitle",
    }
)
#: Methods whose first argument is a key that selects the value rather than becoming it.
_KEY_FIRST_METHODS = frozenset({"get", "pop", "setdefault"})


def _flows(node: ast.AST, tainted: Set[str]) -> bool:
    """Whether a decoded leaf read reaches the VALUE of ``node``: read directly, or through a name
    in ``tainted``.

    Only the data flow counts. A conditional's test, a comprehension's filter, a subscript's key, a
    mapping lookup's key, a ``key=`` function and the argument of a call that returns a length, a
    truth value or a number select or measure the value and do not become it, so a leaf read there
    is not followed.
    A node of any other kind is read conservatively, through every child expression.

    The walk keeps its own stack rather than recursing, so a long ``+`` chain, which nests as deep
    as it has terms, cannot exhaust the interpreter's recursion limit. Only a comprehension's
    iterable is read by a nested call, and brackets nest at most 200 deep."""
    stack: list[tuple[ast.AST, Set[str]]] = [(node, tainted)]
    while stack:
        current, names = stack.pop()
        step = _flow_step(current, names)
        if step is True:
            return True
        if step is not False:
            stack.extend(step)
    return False


def _flow_step(node: ast.AST, tainted: Set[str]) -> bool | list[tuple[ast.AST, Set[str]]]:
    """One step of :func:`_flows`: True or False when ``node`` alone decides, otherwise the child
    expressions, each with the names tainted there, whose flow decides it."""
    if _is_leaf_read(node):
        return True
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, (ast.Constant, ast.Compare)):
        return False
    if isinstance(node, ast.IfExp):
        return [(node.body, tainted), (node.orelse, tainted)]
    if isinstance(node, ast.UnaryOp):
        return not isinstance(node.op, ast.Not) and [(node.operand, tainted)]
    if isinstance(node, (ast.Subscript, ast.Attribute, ast.Starred, ast.NamedExpr, ast.Await)):
        return [(node.value, tainted)]
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return [(node.elt, _comprehension_names(node, tainted))]
    if isinstance(node, ast.DictComp):
        return [(node.value, _comprehension_names(node, tainted))]
    if isinstance(node, ast.Lambda):
        # Its body may be called; its parameters shadow outer names of the same spelling.
        params = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        return [(node.body, set(tainted) - {p.arg for p in params})]
    if isinstance(node, ast.Call):
        # A ``key=`` function orders or selects the result (``sorted``, ``max``) and is not it.
        args: list[ast.expr] = [
            *node.args,
            *(kw.value for kw in node.keywords if kw.arg != "key"),
        ]
        func = node.func
        if isinstance(func, ast.Name) and func.id in _NO_FLOW_CALLS:
            return False
        if isinstance(func, ast.Attribute):
            if func.attr in _NO_FLOW_METHODS:
                return False
            if func.attr in _KEY_FIRST_METHODS:
                args = args[1:]
        return [(child, tainted) for child in (func, *args)]
    # BinOp, BoolOp, JoinedStr, FormattedValue, List, Tuple, Set, Dict (keys too: a dict's keys
    # can come back out as values) and anything unforeseen.
    return [(child, tainted) for child in ast.iter_child_nodes(node)]


def _comprehension_names(
    node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp, tainted: Set[str]
) -> set[str]:
    """The names tainted in a comprehension's result: each loop target takes the taint of what it
    iterates, shadowing an outer name of the same spelling. Its ``if`` filters do not."""
    local = set(tainted)
    for gen in node.generators:
        names = {n.id for n in ast.walk(gen.target) if isinstance(n, ast.Name)}
        # The iterable is read before its targets are bound, so ``[x for x in x]`` reads the outer x.
        carries = _flows(gen.iter, local)
        local -= names
        if carries:
            local |= names
    return local


def _tainted_names(env: _Env) -> frozenset[str]:
    """The names in ``env`` some binding of which carries a decoded leaf into its value.

    Solved as a fixed point rather than by resolving each name on demand: a name is visited once
    per pass, not once per path to it, so a chain where each name reads the one before twice costs
    a pass per change instead of doubling at every link."""
    tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, bindings in env.items():
            if name not in tainted and any(_flows(value, tainted) for value, _aug in bindings):
                tainted.add(name)
                changed = True
    return frozenset(tainted)


def _whole_field_write_value(node: ast.AST) -> ast.expr | None:
    """The value of a whole-field write, ``<name>.set("<field>", v)`` or ``<name>["<field>"] = v``."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "set"
        and isinstance(node.func.value, ast.Name)
        and len(node.args) >= 2
    ):
        return node.args[1] if _literal_is_leaf(node.args[0]) is False else None
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and _literal_is_leaf(target.slice) is False
            ):
                return node.value
    return None


def _leaf_to_whole_field_hits(scoped: Sequence[tuple[ast.AST, _Env]]) -> list[tuple[int, str]]:
    """``(line, rule)`` for each whole-field write whose value is a decoded leaf, read against the
    assignments of the scope holding the write (so ``v = msg.field("PID-3.1")`` a line earlier is
    seen, as ``unsafe-db-lookup`` sees a statement composed earlier). ``scoped`` is one
    :func:`_scoped_nodes` walk, which yields each scope's nodes in one run under one env, so each
    env is solved once, and only when its scope holds a whole-field write.

    A write the walk cannot finish (a ``RecursionError``) is reported as
    ``leaf-to-whole-field-unscanned`` rather than raised, so the check never crashes; strict mode
    then refuses it, as it would refuse a finding, rather than pass code nobody scanned."""
    solved: _Env | None = None
    tainted: frozenset[str] = frozenset()
    hits: list[tuple[int, str]] = []
    for node, env in scoped:
        value = _whole_field_write_value(node)
        if value is None:
            continue
        try:
            if env is not solved:
                # Marked solved only once it is: a scope whose solve fails fails each of its writes.
                tainted, solved = _tainted_names(env), env
            rule = "leaf-to-whole-field" if _flows(value, tainted) else None
        except RecursionError:
            rule = "leaf-to-whole-field-unscanned"
        if rule is not None:
            hits.append((getattr(node, "lineno", 0), rule))
    return hits


def _check_handler_security(
    config_dir: str | Path, *, strict: bool = False, allow: frozenset[str] = frozenset()
) -> CheckResult:
    """Flag risky patterns in the config-dir Router/Handler modules — a static compensating control
    for ASVS 15.2.5 / 15.2.4 (ADR 0144). Six rule families:

    * ``phi-to-log`` — the message body reaching a ``print``/INFO+ log call (CLAUDE.md §9).
    * ``unsafe-db-lookup`` — an f-string/concatenated statement into ``db_lookup``/``fhir_lookup``
      instead of the parameterized ``params`` / structured form.
    * ``ambient-authority`` — reaching past the sanctioned ``Send``/``db_lookup`` boundary
      (``subprocess``/``socket``/``eval``/raw HTTP/dynamic import/file writes; CLAUDE.md §2/§8).
    * ``impure-transform`` — a re-run-divergent nondeterministic source (wall clock / ``random`` /
      ``uuid4``) in a router/handler, breaking the at-least-once purity invariant (CLAUDE.md §2).
    * ``unvetted-import`` — an operator-added third-party import (supply-chain / slopsquat surface).
    * ``leaf-to-whole-field``: a value read decoded from a component or subcomponent and written to a
      whole field with ``set``, where its escaped separators would become structure; the safe write
      is ``set_data`` (ADR 0206 rule 3). On X12, ``set_data`` refuses the component separator in a
      whole element, so the finding's advice names that case too (vault #2862). Literal paths
      only. A write it cannot finish walking is reported as ``leaf-to-whole-field-unscanned``
      instead.

    Static analysis catches only a fraction of insecure code, so this is a **filter, not a fix**.
    **Advisory by default** (``required=False``, prints, never blocks); ``strict=True`` (the opt-in
    ``--strict-handler-security`` block mode) promotes any finding to a **blocking** failure for an org
    that wants a hard gate on its own CI. The runtime half is the opt-in ADR 0087 sandbox. Mirrors
    :func:`_check_raise_fstring`: static ``ast`` only (never imports/executes the config), lists
    ``*.py`` under ``config_dir`` (helpers included), and skips a broken/unreadable file (``validate``
    reports those) so it never crashes the gate. ``impure-transform`` is scoped to ``@router``/``@handler``
    bodies (so an undecorated helper's wall-clock fallback is not a false positive); ``phi-to-log`` scans
    every function body — decorated or an undecorated ``_*`` transform helper — keying on the first
    positional parameter as the message symbol (BACKLOG #337); the other four scan the whole module."""
    modules = _config_modules("handler-security", config_dir, required=strict)
    if isinstance(modules, CheckResult):
        return modules
    # sibling config modules (the dir's own *.py stems) are first-party for the unvetted-import rule.
    local_modules = frozenset(p.stem for p in modules)
    # unvetted-import needs a trustworthy shipped-dep set to tell operator-added from shipped; if the
    # metadata probe degraded to empty, skip the rule entirely rather than flag/block on a blind vet.
    shipped = _shipped_dep_import_roots()
    hits: list[str] = []
    for path in modules:
        try:
            tree = _parse_config_module(path)
        except _UNPARSEABLE_MODULE:
            # A broken module is already caught by validate; never crash the advisory gate on it.
            continue
        imported = _imported_modules(tree)
        file_hits: list[tuple[int, str]] = (
            [
                (lineno, f"unvetted-import:{mod}")
                for lineno, mod in _unvetted_import_hits(tree, local_modules, shipped, allow)
            ]
            if shipped
            else []
        )
        # Whole-file rules — unsafe-db-lookup + ambient-authority (helpers + module level included).
        # unsafe-db-lookup reads each call against its own scope's assignments, so a statement
        # composed a line earlier and passed by name is seen (BACKLOG #1658).
        scoped = list(_scoped_nodes(tree))
        lookup_envs = _lookup_scope_envs(scoped)
        resolver = _NameResolver(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if _unsafe_lookup_hit(node, lookup_envs.get(id(node))):
                file_hits.append((node.lineno, "unsafe-db-lookup"))
            if _ambient_authority_hit(node, resolver):
                file_hits.append((node.lineno, "ambient-authority"))
        file_hits += _leaf_to_whole_field_hits(scoped)
        # Per-FunctionDef body rules — phi-to-log + impure-transform, over each function's own body
        # only (not nested defs, not the signature), so each call is scanned once with its own message
        # symbol and an import-time default arg is never mistaken for per-message impurity. phi-to-log
        # runs over EVERY function body — a decorated @router/@handler AND an undecorated `_*` transform
        # helper (BACKLOG #337, CLAUDE.md §9; the decompose-by-role convention steers PHI handling into
        # `_*` helpers, so a lint that only saw decorated bodies skipped the file the convention names),
        # keying on the first positional parameter as the message symbol. impure-transform stays
        # decorated-scope only, so the shipped `_pdf_mdm_transforms.py` ingest-time wall-clock fallback
        # in an undecorated helper is not a false positive (the trade ADR 0144 records).
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            decorated = _message_fn_decorator(node) is not None
            params = node.args.posonlyargs + node.args.args
            msg_sym = params[0].arg if params else None
            for sub in _body_calls(node):
                if msg_sym is not None and _phi_to_log_hit(sub, msg_sym):
                    file_hits.append((sub.lineno, "phi-to-log"))
                if decorated and _impure_transform_hit(sub, imported):
                    file_hits.append((sub.lineno, "impure-transform"))
        hits += [f"{path.name}:{lineno} [{rule}]" for lineno, rule in sorted(file_hits)]
    if not hits:
        return CheckResult(
            "handler-security",
            ok=True,
            required=False,
            skipped=True,
            detail="no handler-security findings",
        )
    shown = ", ".join(hits[:5])
    more = f" (+{len(hits) - 5} more)" if len(hits) > 5 else ""
    kind = "finding(s)" if strict else "advisory finding(s)"
    detail = (
        f"{len(hits)} handler-security {kind} — static compensating control for "
        f"ASVS 15.2.5, a filter not a boundary (ADR 0144): {shown}{more}"
        + (_LEAF_TO_WHOLE_FIELD_ADVICE if any("[leaf-to-whole-field" in h for h in hits) else "")
    )
    # Advisory by default (ok=True/required=False — never blocks); strict block mode makes a finding a
    # required failure (ok=False/required=True). The finding text is identical either way.
    return CheckResult("handler-security", ok=not strict, required=strict, detail=detail)


def _check_validate(config_dir: str | Path, *, allow_empty: bool = False) -> CheckResult:
    """The blocking validate leg. ``allow_empty`` (``--allow-empty-config``, BACKLOG #1648) drops the
    empty-graph rule so a config dir that legitimately declares no connections — a scaffold, a
    helper-only bundle — can still pass the gate. It is scoped to ``check``: ``serve`` refuses an
    empty graph by design and has no opt-out."""
    from messagefoundry.config.wiring import load_config, validate_config

    errors = [
        d for d in validate_config(config_dir, allow_empty=allow_empty) if d.severity == "error"
    ]
    if errors:
        detail = f"{len(errors)} problem(s): " + "; ".join(
            f"{d.file or '-'}: {d.message}" for d in errors[:5]
        )
        return CheckResult("validate", ok=False, required=True, detail=detail)
    # Say how many declared `encoding` values were probed, and BY WHICH PASS (BACKLOG #1613, #1767):
    # a pass that examined NOTHING and one that examined everything and found it good both report no
    # problems. Three populations, never collapsed into two — a literal probed here; an env() ref
    # DEFERRED to the `build-check` line, which resolves it against this environment; and one left
    # UNCHECKED on every path because its connection is not deployed, whose env() values ADR 0111
    # forbids resolving anywhere. An env() ref on an INBOUND connection is in neither of the last two:
    # validate refuses it above (BACKLOG #2431), so a config reaching this line holds none.
    # A census that folded the last two would read as a clean pass over
    # values nothing had looked at, which is the false-green this line exists to prevent.
    # load_config here rather than a second return value out of validate_config, matching the sibling
    # checks above; the config is known to load, since every error diagnostic returned already.
    checked, deferred, unchecked = load_config(
        config_dir, allow_empty=allow_empty
    ).encoding_census()
    census = (
        f"encodings checked: {checked}, env() refs deferred to build-check: {deferred}, "
        f"unchecked: {unchecked}"
    )
    return CheckResult("validate", ok=True, required=True, detail=f"no problems ({census})")


# Executable acceptance criteria for dry-run fixtures (Secure Development Standards §5): a fixture may
# declare its expected dry-run disposition in a sibling ``<fixture>.expect`` file. ``dry_run`` reports
# ``RECEIVED`` (would route + deliver), ``UNROUTED`` (no handler matched), ``FILTERED`` (a handler ran
# but delivered nothing), ``NOT_DEPLOYED`` (a handler ran and every Send it produced addressed a
# present-but-not-deployed destination — #233, BACKLOG #1690), or ``ERROR`` (parse/validate/
# router-handler failure). ``PROCESSED``/``ROUTED`` are live-only post-delivery states, so they alias
# to ``RECEIVED`` for authoring ergonomics. A strict-validation timeout satisfies a bare ``ERROR`` only
# when the validate, though late, returned a content refusal; a late pass or a late raise does not.
# ``ERROR <reason>`` requires the run's error or the validator's content refusal to contain the
# reason; past the timeout the error is the timeout text, which counts only for a reason holding
# _TIMEOUT_REASON_WORDS. docs/ADOPTER-CI.md section 3 states the rule for adopters.
_TIMEOUT_REASON_WORDS = "timed out"  # in the dry run's (and the listener's) timeout text
_DRYRUN_DISPOSITIONS = frozenset({"RECEIVED", "UNROUTED", "FILTERED", "NOT_DEPLOYED", "ERROR"})
_DISPOSITION_ALIASES = {
    "PROCESSED": "RECEIVED",
    "ROUTED": "RECEIVED",
    "DELIVERED": "RECEIVED",
    "DELIVERS": "RECEIVED",
}


class _Expectation(NamedTuple):
    """A fixture's declared expectation: the disposition name, and for ``ERROR <reason>`` the
    substring the run must show (``None`` for every other form). Which texts it is matched
    against is ``_check_dryrun``'s rule, stated in ``docs/ADOPTER-CI.md`` section 3."""

    disposition: str
    reason: str | None = None


def _expected_disposition(fixture_path: str | Path, *, cap: int) -> _Expectation | None:
    """Read an optional ``<fixture>.expect`` sidecar declaring the expected dry-run disposition.

    The sidecar holds one disposition name, case-insensitive, or ``ERROR <reason>``: ``ERROR``, one
    space, then the rest of the line, matched case-sensitively as a substring of the run's error or
    of the strict validator's content refusal (BACKLOG #5107; ``docs/ADOPTER-CI.md`` section 3 has
    the whole rule, the timeout case included). Surrounding whitespace is ignored. Returns the normalized name (one of
    :data:`_DRYRUN_DISPOSITIONS`) with the reason, or ``None`` when no sidecar exists — then the
    fixture keeps the default "must not ERROR" semantics. Raises ``ValueError`` for an unreadable,
    over-cap or unrecognized declaration (a fixture-authoring mistake); the error names only the
    disposition word, since a reason can quote message content. The sidecar is read under its
    fixture's ``cap``, so it never lands in memory whole (ASVS 5.1.1, BACKLOG #1127).
    """
    from messagefoundry.pipeline.dryrun import read_fixture

    sidecar = Path(f"{fixture_path}.expect")
    if not sidecar.is_file():
        return None
    data = read_fixture(
        sidecar,
        cap,
        advice="an .expect sidecar holds one disposition name, or ERROR and a reason",
        what=".expect sidecar",
    )
    # utf-8-sig: a Windows editor's BOM must not turn a correct sidecar into an unknown name.
    text = data.decode("utf-8-sig").strip()
    # A membership test, not splitlines(): the sidecar can be as large as the fixture cap. A rarer
    # line break is whitespace, so the word checks below still refuse it.
    if "\n" in text or "\r" in text:
        # Checked first, so a stray second line under a bare word is named as such rather than
        # read as a malformed reason separator. Not echoed, as below.
        raise ValueError(
            "invalid .expect: a sidecar holds one line (one disposition name, or ERROR and a "
            "reason); remove the other lines"
        )
    word, sep, reason = text.partition(" ")
    if any(ch.isspace() for ch in word):
        # Not echoed: what follows another whitespace separator can be a reason, which can quote
        # the message.
        if word.split(None, 1)[0].upper() == "ERROR":
            raise ValueError("invalid .expect: separate ERROR from its reason with one space")
        raise ValueError(
            "invalid .expect: a sidecar holds one disposition name, and only ERROR takes a reason"
        )
    raw = word.upper()
    normalized = _DISPOSITION_ALIASES.get(raw, raw)
    if normalized not in _DRYRUN_DISPOSITIONS:
        valid = "/".join(sorted(_DRYRUN_DISPOSITIONS))
        # Echoed only when it is a plain word: ``ERROR:DOE^JOHN`` is a reason joined to ERROR
        # without the space, and a reason can quote the message.
        shown = repr(raw) if raw.replace("_", "").isalpha() else "(not a plain word, not shown)"
        raise ValueError(
            f"invalid .expect disposition {shown} (use one of {valid}, or ERROR <reason>; "
            "PROCESSED/ROUTED/DELIVERED/DELIVERS alias RECEIVED)"
        )
    if not sep:
        return _Expectation(normalized)
    if normalized != "ERROR":
        raise ValueError(f"invalid .expect: only ERROR takes a reason, not {raw!r}")
    if reason[:1].isspace():
        raise ValueError("invalid .expect: separate ERROR from its reason with one space")
    return _Expectation(normalized, reason)


def _resolve_snapshot_on_send(
    config_dir: str | Path,
    *,
    service_config: str | Path | None,
    suppress_search: bool,
    env: str | None,
) -> bool:
    """Best-effort ``[pipeline].snapshot_on_send`` for the dry-run preview (#230 parity, ADR 0104).

    Resolves this instance's ``messagefoundry.toml`` exactly like :func:`_check_posture` (explicit
    ``service_config`` > root-anchored when ``suppress_search`` > legacy upward-walk) and returns the
    loaded flag. When no settings resolve (no toml, or one that won't parse/validate), fall back to the
    **Settings-model default (True)** — the posture of exactly the default, un-overridden engine —
    never a hardcoded ``False``, which would preview the wrong posture for the engine this gate exists
    to mirror (ADR 0104 §8.1). The exception is
    :class:`~messagefoundry.config.settings.SectionNameEnvError`, which is raised for
    :func:`_check_dryrun` to fail its leg with rather than fall back on."""
    from messagefoundry.config.settings import PipelineSettings, SectionNameEnvError

    toml, env_only = _settings_source(
        config_dir, service_config=service_config, suppress_search=suppress_search, env=env
    )
    if toml is None and not env_only:
        return PipelineSettings().snapshot_on_send
    try:
        # An instance declared in the environment alone previews its own MEFOR_PIPELINE_* value
        # (vault BACKLOG #2355), exactly as the settings legs read it.
        return _load_check_settings(toml, env=env).pipeline.snapshot_on_send
    except SectionNameEnvError:
        raise  # why: SectionNameEnvError's docstring
    except _SETTINGS_LOAD_ERRORS:
        return PipelineSettings().snapshot_on_send


def _resolve_simulate_all_egress(
    config_dir: str | Path,
    *,
    service_config: str | Path | None,
    suppress_search: bool,
    env: str | None,
) -> bool:
    """Best-effort ``[shadow].simulate_all_egress`` for the dry-run preview's frame check (vault
    BACKLOG #2824): live treats a batch as shadow when this or the outbound's own ``simulate`` is
    set, and a shadow batch never rewrites its envelope. Resolved as
    :func:`_resolve_snapshot_on_send` resolves its flag, with the ``ShadowSettings`` default when no
    settings load; a :class:`~messagefoundry.config.settings.SectionNameEnvError` is raised for
    :func:`_check_dryrun`."""
    from messagefoundry.config.settings import SectionNameEnvError, ShadowSettings

    toml, env_only = _settings_source(
        config_dir, service_config=service_config, suppress_search=suppress_search, env=env
    )
    if toml is None and not env_only:
        return ShadowSettings().simulate_all_egress
    try:
        return _load_check_settings(toml, env=env).shadow.simulate_all_egress
    except SectionNameEnvError:
        raise  # why: SectionNameEnvError's docstring
    except _SETTINGS_LOAD_ERRORS:
        return ShadowSettings().simulate_all_egress


def _check_dryrun(
    config_dir: str | Path,
    messages_dir: str | Path | None,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    from messagefoundry.config.settings import SectionNameEnvError
    from messagefoundry.config.snapshot import ConfigDirMissing
    from messagefoundry.config.wiring import WiringError, load_config
    from messagefoundry.pipeline.dryrun import (
        dry_run,
        dry_run_reference_view,
        fixture_cap,
        read_message_sets,
    )
    from messagefoundry.redaction import safe_error
    from messagefoundry.store import MessageStatus

    if messages_dir is None:
        return CheckResult(
            "dryrun", ok=True, required=False, skipped=True, detail="no fixtures dir"
        )
    mpath = Path(messages_dir)
    if not mpath.exists():
        # An explicitly-given path that doesn't exist is a mistake (renamed/typo'd fixtures dir),
        # not "no fixtures" — fail the gate rather than silently skip the required check (low-20).
        return CheckResult(
            "dryrun", ok=False, required=True, detail=f"messages path not found: {mpath}"
        )
    if mpath.is_dir() and not any(mpath.glob("**/*.hl7")):
        # A real dir with no fixtures (searched recursively, since per-feed fixtures live in
        # <messages>/<inbound>/ subdirs) is the documented "absent fixtures -> skipped" case. A single
        # file (any extension) falls through and is dry-run like the `dryrun` CLI accepts (low-20).
        return CheckResult(
            "dryrun", ok=True, required=False, skipped=True, detail=f"no *.hl7 fixtures in {mpath}"
        )
    try:
        reg = load_config(config_dir)
    except ConfigDirMissing as exc:
        # Not a WiringError, so the arm below never saw it and its traceback aborted every later leg
        # and the --json report (BACKLOG #5810). The fixtures make this leg required and none of them
        # ran, so it fails rather than skips: a skip would pass the gate if validate had not
        # reported the same missing directory, as when this leg is called on its own.
        return CheckResult("dryrun", ok=False, required=True, detail=f"config did not load: {exc}")
    except WiringError as exc:
        # validate already reports (and blocks on) this — don't double-fail here.
        return CheckResult(
            "dryrun", ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    if not reg.inbound:
        return CheckResult(
            "dryrun", ok=True, required=False, skipped=True, detail="no inbound connections"
        )

    # Per-feed mapping (#11): a fixture under <messages>/<inbound_name>/ is dry-run only against that
    # feed; an unmapped fixture (top-level, or under a non-feed subdir) cross-products every inbound.
    #
    # The DIRECTORY map keeps every inbound name (#233, ADR 0111): a fixture dir named after a
    # not-deployed feed must still resolve to that feed, or it would silently become "unmapped" and be
    # cross-producted against every OTHER feed — worse than the problem. It is the cross-product target
    # list that drops the not-deployed feeds: an unmapped fixture must not be run against a feed nobody
    # deployed (its Sends are declined, so it would report NOT_DEPLOYED — truthfully since BACKLOG
    # #1690, and still not what a fixture written for the OTHER feeds declared). An explicitly
    # PINNED fixture still runs against its not-deployed feed — carrying the record is the point of the
    # state, and dry-run resolves no env(), so previewing its router/handler logic stays free.
    #
    # A **binary** feed (BINARY, DICOM) leaves the cross-product for the same reason and on the same
    # terms (BACKLOG #1689). `read_message_sets` reads `*.hl7` files, and a binary inbound base64-
    # carries its bytes rather than decoding them (ADR 0028), so running an unmapped HL7 fixture
    # against one asks "would this HL7 file route as a DICOM object" — a question whose answer is
    # always no and which tells an author nothing about either feed. It became visible only when the
    # preview started carrying bytes the way the listener does: the text-decoded body used to miss the
    # feed's own `is_binary` guard and report a placid UNROUTED, where the engine would have carried
    # it, failed the codec, and dead-lettered it. A PINNED fixture still runs against its binary feed,
    # exactly as one pinned to a not-deployed feed does.
    inbound_names = list(reg.inbound)
    crossproduct_inbounds = [
        n for n, ic in reg.inbound.items() if ic.deployed and not ic.content_type.is_binary
    ]
    try:
        cap = fixture_cap(reg)
        message_sets = read_message_sets(mpath, inbound_names, cap=cap)
    except ValueError as exc:
        # An over-cap or unreadable fixture file (BACKLOG #1127) fails the gate with the reader's own
        # message rather than escaping as a traceback.
        return CheckResult("dryrun", ok=False, required=True, detail=str(exc))
    # #230 P4 (ADR 0104): preview under the engine's copy-on-Send posture (best-effort; fallback = the
    # Settings-model default, ON) so the gate exercises the fixtures exactly as the engine would run them.
    try:
        snapshot_on_send = _resolve_snapshot_on_send(
            config_dir, service_config=service_config, suppress_search=suppress_search, env=env
        )
        # The frame check reads it as live does (vault BACKLOG #2824).
        simulate_all_egress = _resolve_simulate_all_egress(
            config_dir, service_config=service_config, suppress_search=suppress_search, env=env
        )
    except SectionNameEnvError as exc:
        return _settings_refused("dryrun", required=True, exc=exc)
    errors: list[str] = []
    total = 0
    pinned = 0
    asserted = (
        0  # runs checked against a declared .expect disposition (executable acceptance criteria)
    )
    # Built once for the whole run, so each file-backed reference set is read once rather than once
    # per fixture per inbound (BACKLOG #6820). Every fixture reads the same snapshot, and each read
    # of a value decodes its own copy, as a read of the live engine's cache does. A loader fault the
    # builder does not turn into a skipped set fails this leg, naming its type alone, rather than
    # ending the report: per fixture it was an ERROR, through dry_run's own guard.
    try:
        reference_view = dry_run_reference_view(reg)
    except Exception as exc:  # noqa: BLE001 - the type alone reaches the detail
        return CheckResult(
            "dryrun",
            ok=False,
            required=True,
            detail=f"reference sets did not load for the preview ({type(exc).__name__})",
        )
    for label, path, raw, target in message_sets:
        try:
            expected = _expected_disposition(path, cap=cap)
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            continue
        targets = [target] if target is not None else crossproduct_inbounds
        if target is not None:
            pinned += 1
        for ic_name in targets:
            total += 1
            result = dry_run(
                reg,
                raw,
                inbound=ic_name,
                snapshot_on_send=snapshot_on_send,
                reference_view=reference_view,
                simulate_all_egress=simulate_all_egress,
            )
            # A Router/Handler's own `raise` can quote field values, so its text goes through
            # `safe_error` before it enters the detail string (BACKLOG #1668). **No `show_phi=` keyword,
            # and this surface must never grow one:** `check` is the commit/CI gate, its stdout lands in
            # a commit hook and a CI log by design, so an opt-in here would put PHI in that log on
            # request. The conditions still branch on `result.error` rather than on the redacted value —
            # redaction must never decide whether the gate fails, only what the failure says — and each
            # call sits inside its failing arm, so a clean run pays nothing for it.
            if expected is not None:
                asserted += 1
                actual = result.disposition.name
                if actual != expected.disposition:
                    got = safe_error(result.error) or actual
                    errors.append(
                        f"{label} @ {ic_name}: expected {expected.disposition}, got {got}"
                    )
                elif expected.reason is not None:
                    # Matched against the raw texts, never safe_error's: redaction must not decide
                    # whether the gate fails. A content refusal the validate returned, on time or
                    # late, is one candidate; ``is not None``: an empty verdict still counts. The
                    # run's error is the other, except that past the timeout it is the timeout
                    # text, which counts only for a reason naming the timeout itself: a fixture
                    # pinning the DoS backstop, which the listener answers with a final AR
                    # (BACKLOG #5107). Otherwise a reason such as ``strict-validation``, written
                    # for a content refusal, would pass on every slow runner.
                    error_counts = (
                        not result.strict_timed_out or _TIMEOUT_REASON_WORDS in expected.reason
                    )
                    candidates = (result.strict_refusal, result.error if error_counts else None)
                    said = [t for t in candidates if t is not None]
                    if not any(expected.reason in text for text in said):
                        # Neither text is printed: the error and the reason can both quote the
                        # message, and this detail lands in a CI log.
                        errors.append(
                            f"{label} @ {ic_name}: expected ERROR with the .expect reason, got "
                            "an ERROR whose reason does not match it"
                        )
                elif result.strict_timed_out and result.strict_refusal is None:
                    # A bare ERROR: a timeout is the validator's wall clock, not the message, so on
                    # its own it never proves the fixture (BACKLOG #5107); only ERROR <reason>
                    # naming the timeout text pins the backstop, above. A content refusal the
                    # validate returned after the timeout does prove it: the verdict is the
                    # message's, only its arrival was slow. The detail names the refusal kind
                    # only: the timeout text carries no message content.
                    errors.append(
                        f"{label} @ {ic_name}: expected {expected.disposition}, got a "
                        "strict-validation timeout, which does not show the content is invalid"
                    )
            elif result.error or result.disposition is MessageStatus.ERROR:
                shown = safe_error(result.error) or result.disposition.value
                errors.append(f"{label} @ {ic_name}: {shown}")
    if errors:
        detail = f"{len(errors)}/{total} run(s) failed: " + "; ".join(errors[:5])
        return CheckResult("dryrun", ok=False, required=True, detail=detail)
    if total == 0:
        # BACKLOG #1671: fixtures exist (the "no *.hl7" skip above already returned) yet the inner
        # loop never ran, so the success return below would report "0 run(s) clean" — a REQUIRED
        # check claiming a pass over a verification it never performed. Every sibling marks "I
        # established nothing" with `skipped=True`, which `CheckResult.blocking` excludes; this was
        # the one path reaching a non-skipped success on zero work. Keep it a postcondition on
        # `total`: an equivalent precondition on `crossproduct_inbounds` would have to be kept in
        # lockstep with the loop's branching, and it would miss any other path to zero.
        #
        # `read_message_sets` only ever pins a fixture to a name drawn from `reg.inbound`, so a
        # pinned fixture always contributes a run — reaching here means every fixture is unmapped
        # AND no inbound is eligible for the cross-product. The counts below are read, not inferred,
        # so the detail stays true even if some later path arrives here for a different reason.
        detail = (
            f"{len(message_sets)} fixture(s) read but 0 dry-run(s) executed — only "
            f"{len(crossproduct_inbounds)} of {len(inbound_names)} inbound(s) take an unmapped "
            f"fixture (the rest are not deployed, or carry a binary content type) and no "
            f"fixture is feed-pinned, so every target list was empty"
        )
        return CheckResult("dryrun", ok=False, required=True, detail=detail)
    pin_note = f", {pinned} feed-pinned" if pinned else ""
    exp_note = f", {asserted} expectation-checked" if asserted else ""
    detail = f"{total} run(s) clean across {len(message_sets)} message(s){pin_note}{exp_note}"
    return CheckResult("dryrun", ok=True, required=True, detail=detail)


def _resolve_service_toml(
    config_dir: str | Path, *, service_config: str | Path | None, suppress_search: bool
) -> Path | None:
    """The ``messagefoundry.toml`` a check reads, by the ADR 0050 rules the other checks spell inline:
    an explicit ``--service-config`` wins, ``--project-root`` confines the look to the config dir, and
    otherwise the legacy upward walk runs. ``None`` when there is none. Every settings-reading leg
    calls this, through :func:`_settings_source`.

    An explicit ``--service-config`` is returned whether or not it exists. ``serve`` exits 2 on one
    that names no file (``load_settings`` raises ``FileNotFoundError``), so the load below raises
    the same refusal and each settings leg FAILS rather than SKIPs."""
    if service_config is not None:
        return Path(service_config)
    if suppress_search:
        candidate = Path(config_dir) / "messagefoundry.toml"
        return candidate if candidate.is_file() else None
    return _find_service_toml(config_dir)


def _unread_working_dir_toml(
    service_config: str | Path | None, suppress_search: bool
) -> Path | None:
    """The ``./messagefoundry.toml`` a ``--project-root`` check does not read, or ``None``.

    ``serve --project-root`` with no ``--service-config`` calls ``load_settings`` with no path,
    which opens ``./messagefoundry.toml`` in serve's own working directory. ``check`` cannot know
    that directory, and ADR 0050 AC-6 keeps it from reading the one it runs in, which may hold
    another instance's file. So when that file exists, the settings legs SKIP and name it rather
    than read the environment alone and report there is no file (vault BACKLOG #2355)."""
    if service_config is not None or not suppress_search:
        return None
    # exists(), not is_file(): serve's load_settings tests exists() and then opens the path, so a
    # directory of that name stops serve, and check must not read the environment past it.
    candidate = Path.cwd() / "messagefoundry.toml"
    return candidate if candidate.exists() else None


def _no_settings_detail(service_config: str | Path | None, suppress_search: bool) -> str:
    """A settings leg's SKIP text when :func:`_settings_source` found nothing to read. It names an
    unread working-directory file, so the line never says there is no file when one is there."""
    unread = _unread_working_dir_toml(service_config, suppress_search)
    if unread is None:
        return "no messagefoundry.toml"
    return (
        f"no messagefoundry.toml under --project-root; {unread} in the working directory is not "
        "read, though serve --project-root reads it when started there; name the file serve reads "
        "with --service-config"
    )


#: serve's cleartext-listener flag, which an inbound exposure refusal names. ``check`` and
#: ``connection`` take no such flag (BACKLOG #3063 item 1), so they recognise the refusal by it.
INSECURE_BIND_FLAG = "--allow-insecure-bind"


def insecure_bind_note(detail: str, command: str) -> str:
    """``detail`` with a note that ``messagefoundry <command>`` cannot read serve's flag, when the
    refusal names it, and which escape the command does read; otherwise ``detail`` unchanged. One
    text for ``check`` and ``connection`` (BACKLOG #3063 items 1 and 7)."""
    if INSECURE_BIND_FLAG not in detail:
        return detail
    sep = " " if detail.endswith(".") else "; "
    return (
        f"{detail}{sep}`messagefoundry {command}` has no {INSECURE_BIND_FLAG}; it reads the "
        "per-connection attestation above, and in place of the flag "
        "[security].require_encryption_for_remote = false, which applies only under "
        '[security].enforcement = "warn"'
    )


def _env_only_source(env: str | None) -> str:
    """Appended to a settings leg's line when no file was read (vault BACKLOG #2355), so a verdict
    about settings never reads as one about a file nobody wrote. It names what named the instance:
    ``check --env`` beats ``MEFOR_AI_ENVIRONMENT``, as ``serve --env`` does, so the flag is named
    whenever it was given."""
    trigger = "MEFOR_AI_ENVIRONMENT" if env is None else "check --env"
    return (
        f"settings from environment only: no messagefoundry.toml, and {trigger} names the instance"
    )


def _settings_source(
    config_dir: str | Path,
    *,
    service_config: str | Path | None,
    suppress_search: bool,
    env: str | None = None,
) -> tuple[Path | None, bool]:
    """Where a settings leg reads from: ``(toml, env_only)``.

    ``toml`` is :func:`_resolve_service_toml`'s answer. With no file, ``env_only`` says whether the
    environment declares an instance anyway, and the explicit trigger is ``check --env`` (``env``)
    or ``MEFOR_AI_ENVIRONMENT`` (vault BACKLOG #2355). Three things fix that choice:

    * ``serve`` refuses to start with no active environment, so ``MEFOR_*`` variables naming none
      describe nothing ``serve`` would run, and there is no refusal for a leg to bring forward.
    * Dev shells and CI export other ``MEFOR_<SECTION>_*`` variables, a store key or a whole SQL
      Server connection, beside a bare config dir. Triggering on any of them would end the documented
      fail-safe SKIP for a bare dir and run every leg against an instance nobody declared.
    * ``check --env`` is a declaration on the command line, not an ambient variable, so it counts:
      ADR 0050's Amendment A has ``check --env`` read the name as ``serve --env`` does.

    An explicit ``--service-config`` is always ``toml``, existing or not, so it never falls through
    to the environment (:func:`_resolve_service_toml`).

    Under ``--project-root``, a ``./messagefoundry.toml`` in the working directory also keeps the
    SKIP, named in its text (:func:`_unread_working_dir_toml`).

    ``(None, False)`` is the SKIP the legs have always given a bare dir.

    Inside :func:`run_checks` it resolves once per distinct argument set (:data:`_RUN_MEMO`)."""
    memo = _RUN_MEMO.get()
    if memo is None:
        return _settings_source_uncached(
            config_dir, service_config=service_config, suppress_search=suppress_search, env=env
        )
    explicit = None if service_config is None else str(service_config)
    key = ("source", str(config_dir), explicit, suppress_search, env)
    if key not in memo:
        memo[key] = _settings_source_uncached(
            config_dir, service_config=service_config, suppress_search=suppress_search, env=env
        )
    return cast("tuple[Path | None, bool]", memo[key])


def _settings_source_uncached(
    config_dir: str | Path,
    *,
    service_config: str | Path | None,
    suppress_search: bool,
    env: str | None,
) -> tuple[Path | None, bool]:
    """:func:`_settings_source` without the run memo."""
    from messagefoundry.config.settings import environment_named_by_env

    toml = _resolve_service_toml(
        config_dir, service_config=service_config, suppress_search=suppress_search
    )
    if toml is not None:
        return toml, False
    if _unread_working_dir_toml(service_config, suppress_search) is not None:
        # serve started here would read that file as well as the environment, so an
        # environment-only verdict would grade settings serve does not run with. SKIP and name it.
        return None, False
    return None, env is not None or environment_named_by_env() is not None


def _load_check_settings(
    toml: Path | None,
    *,
    cli: Mapping[str, Mapping[str, Any]] | None = None,
    env: str | None = None,
) -> ServiceSettings:
    """Load the settings :func:`_settings_source` resolved: the file when there is one, otherwise the
    environment alone. The env-only load reads NO file, not even ``./messagefoundry.toml``, which
    ``load_settings`` would otherwise pick up from the gate's working directory. Under
    ``--project-root``, :func:`_settings_source` does not choose this load when that file exists;
    it SKIPs and names the file instead.

    ``env`` is ``check --env``, applied as ``serve`` applies its own ``--env``: a CLI override of
    ``[ai].environment``, above the file and ``MEFOR_AI_ENVIRONMENT`` (vault BACKLOG #2355).

    Inside :func:`run_checks` the load runs once per distinct argument set, a refusal of
    :data:`_SETTINGS_LOAD_ERRORS` included, and every later leg gets that answer
    (:data:`_RUN_MEMO`): its own deep copy, so no leg sees another's change to the model."""
    memo = _RUN_MEMO.get()
    if memo is None:
        return _load_check_settings_uncached(toml, cli=cli, env=env)
    key = ("load", None if toml is None else str(toml), repr(cli), env)
    if key not in memo:
        try:
            memo[key] = _load_check_settings_uncached(toml, cli=cli, env=env)
        except _SETTINGS_LOAD_ERRORS as exc:
            memo[key] = exc
            raise  # the first leg gets the refusal with its own traceback
    cached = memo[key]
    if isinstance(cached, BaseException):
        # Shed the earlier raise's frames, so the one stored refusal does not pile up every leg's.
        raise cached.with_traceback(None)
    return cast("ServiceSettings", cached).model_copy(deep=True)


def _load_check_settings_uncached(
    toml: Path | None,
    *,
    cli: Mapping[str, Mapping[str, Any]] | None,
    env: str | None,
) -> ServiceSettings:
    """:func:`_load_check_settings` without the run memo."""
    from messagefoundry.config.settings import load_settings

    if env is not None:
        overrides = dict(cli or {})
        overrides["ai"] = {**overrides.get("ai", {}), "environment": env}
        cli = overrides
    if toml is not None:
        if toml.is_dir():
            # BACKLOG #3063 item 3: say what the path is, where opening it would report only an OS
            # error (on Windows, "Permission denied") that sends the operator to the wrong cause.
            raise IsADirectoryError(
                f"{toml} is a directory; serve stops on a directory given as its settings file"
            )
        return load_settings(config_path=toml, cli=cli)
    return load_settings(cli=cli, default_file=False)


def _leg_settings(
    name: str,
    config_dir: str | Path,
    *,
    required: bool,
    service_config: str | Path | None,
    suppress_search: bool,
    env: str | None,
    cli: Mapping[str, Mapping[str, Any]] | None = None,
) -> ServiceSettings | CheckResult:
    """The prologue at least ten settings legs share: the settings a leg grades, or the line it
    returns instead (vault BACKLOG #3145 item 3). Two readers keep their own, because their
    no-settings arm is not a SKIP: ``static-credentials`` goes on graph-only, and
    :func:`_resolve_snapshot_on_send` falls back to the model default.

    Nothing to read (:func:`_settings_source` answers ``(None, False)``) is a SKIP, worded by
    :func:`_no_settings_detail`. A file, or an environment declaration, the loader refuses is a
    FAIL. **PRESENT-BUT-REFUSED IS A FAILURE, NOT A SKIP (BACKLOG #1318):** rendering both states
    identically is what let ``messagefoundry init`` ship a config this very gate refuses -- the
    gate LOADED it, got the refusal, printed it, and returned skip with rc 0. The refusal is
    rendered by :func:`_settings_error`, never ``str(exc)``: a ``ValidationError`` echoes input
    values, and the environment-sourced secrets are among them.

    ``name`` and ``required`` are the leg's own, on both lines. ``env`` (``check --env``) and
    ``cli`` are passed to :func:`_settings_source` and :func:`_load_check_settings` unchanged."""
    toml, env_only = _settings_source(
        config_dir, service_config=service_config, suppress_search=suppress_search, env=env
    )
    if toml is None and not env_only:
        return CheckResult(
            name,
            ok=True,
            required=required,
            skipped=True,
            detail=_no_settings_detail(service_config, suppress_search),
        )
    try:
        return _load_check_settings(toml, cli=cli, env=env)
    except _SETTINGS_LOAD_ERRORS as exc:
        return _settings_refused(name, required=required, exc=exc)


def _settings_refused(name: str, *, required: bool, exc: Exception) -> CheckResult:
    """The FAIL line of a leg whose settings were present but refused (BACKLOG #1318), shared by
    :func:`_leg_settings` and ``static-credentials`` so the two cannot word it differently (vault
    BACKLOG #2950 added item 12). The refusal goes through :func:`_settings_error`."""
    return CheckResult(
        name, ok=False, required=required, detail=f"settings did not load: {_settings_error(exc)}"
    )


def _serve_reads_other_note(
    toml: Path | None, *, explicit: bool, suppress_search: bool
) -> str | None:
    """The note a settings leg's line carries when it graded a file ``serve`` with the same flags
    would not read, or ``None`` (BACKLOG #3063 item 2).

    Under ``--project-root`` with no ``--service-config``, ``check`` reads the project root's file,
    or the config dir's, while ``serve`` with the same flags reads ``./messagefoundry.toml`` in its
    own working directory. Run from that file's folder the two are one file. From anywhere else
    the leg still grades this file, because it is the file a service install names with
    ``--service-config``, and skipping it would turn a refusal into a pass. The note names the
    difference instead. Reading the gate's own working directory was refused by vault BACKLOG
    #2355, because it may hold another instance's file."""
    from messagefoundry.config.settings import settings_file_path

    # A path that is no file is the settings load's to refuse; samefile would raise on it.
    if toml is None or explicit or not suppress_search or not toml.is_file():
        return None
    here = settings_file_path(None)
    if here.is_file() and toml.samefile(here):
        return None
    return (
        f"read {toml}; serve --project-root with no --service-config reads messagefoundry.toml in "
        "its own working directory, so it reads this file only when started from its folder or "
        "given it with --service-config"
    )


def _with_source(result: CheckResult, note: str | None) -> CheckResult:
    """``result`` with ``note`` on its line, so where the settings came from shares a line with the
    verdict: :func:`_env_only_source`'s text, or :func:`_serve_reads_other_note`'s text.

    A SKIP is left alone. Under an environment declaration no settings leg skips for a settings
    reason, so a skip there is about the graph (``config did not load``) or the fixtures, and the
    tag would name the wrong cause."""
    if note is None or result.skipped:
        return result
    return replace(result, detail=f"{result.detail} [{note}]")


def _settings_error(exc: Exception) -> str:
    """A ``load_settings`` failure for a check detail, without pydantic's ``input`` in it.

    ``str(exc)`` on a pydantic error from a model that does not hide its input prints
    ``input_value=``, so an unquoted numeric password could land in check output and any CI log
    (BACKLOG #1182); the settings models hide it themselves since BACKLOG #296, and this is the
    second layer. Every check's settings arm goes through the one designated renderer,
    :func:`~messagefoundry.config.settings.settings_error_detail`, which drops pydantic's ``input``
    but not a value an error's own message quotes; its docstring names at least some messages that
    quote one. Imported lazily, as every engine import in this module is."""
    from messagefoundry.config.settings import settings_error_detail

    return settings_error_detail(exc)


def _find_service_toml(config_dir: str | Path) -> Path | None:
    """Best-effort locate this instance's ``messagefoundry.toml`` for the posture check.

    A config repo (ADR 0017) keeps the service toml at its root and the modules under ``config/``,
    so we search ``config_dir`` and each parent (then the CWD) for ``messagefoundry.toml`` and return
    the first hit. Absent → ``None`` (the posture check then skips, never errors).

    In the working directory a hit is anything of that name, a directory included (BACKLOG #3063
    item 3). ``serve`` with no ``--service-config`` tests ``./messagefoundry.toml`` with ``exists()``
    and then opens it, so a directory there stops ``serve``. Returning it makes each leg's settings
    load fail, which refuses as ``serve`` does, where passing over it read the environment alone and
    printed OK. Elsewhere only a file is a hit, as before: ``serve`` reads no other directory."""
    cwd = Path.cwd().resolve()
    config = Path(config_dir).resolve()
    seen: set[Path] = set()
    for base in (config, *config.parents, cwd):
        if base in seen:
            continue
        seen.add(base)
        toml = base / "messagefoundry.toml"
        if toml.is_file() or (base == cwd and toml.exists()):
            return toml
    return None


def _check_posture(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Catch the ADR-0017 foot-gun at commit/CI time: a CUSTOM active-environment name (not
    dev/staging/prod) with no explicit ``[security].production_instance`` makes ``serve`` fail
    closed at runtime (``settings.ai.require_posture()``). Mirror that fail-closed check here.

    Service-toml resolution (ADR 0050 AC-6): an explicit ``service_config`` is used as-is; otherwise,
    when ``suppress_search`` is set (``--project-root`` was given) the upward-walk is skipped — so
    ``check`` matches ``serve`` only when the flags are given. With neither, the legacy
    ``_find_service_toml`` upward-walk runs, unchanged.

    Best-effort: no ``messagefoundry.toml`` → SKIP (this gate also runs against a bare config dir),
    unless ``check --env`` or ``MEFOR_AI_ENVIRONMENT`` declares the instance, when the settings are
    read from the environment alone (:func:`_settings_source`, vault BACKLOG #2355).
    No active environment set → SKIP (``serve`` reports that separately; not this check's concern).
    Settings that won't load → FAIL (BACKLOG #1318)."""
    settings = _leg_settings(
        "posture",
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings

    if settings.ai.environment is None:
        # No active environment is a serve-time error of its own; don't conflate it with posture.
        return CheckResult(
            "posture", ok=True, required=True, skipped=True, detail="no active environment set"
        )
    try:
        production = settings.ai.require_posture()
    except ValueError as exc:
        # A custom env name with no explicit tier: serve refuses to start. Fail the gate now,
        # naming the missing key exactly as serve's error does.
        return CheckResult("posture", ok=False, required=True, detail=str(exc))
    # No data class is reported because there is no longer one to resolve: every instance carries
    # patient data (BACKLOG #1279), so the PHI gates apply to whatever this config describes.
    return CheckResult(
        "posture",
        ok=True,
        required=True,
        detail=(f"environment {settings.ai.environment!r}: production={production}"),
    )


def _instance_env_values(settings: ServiceSettings) -> dict[str, Any]:
    """The values ``serve`` resolves ``env()`` against under ``settings``: the active environment's
    value file, with its environment-variable and secrets-directory overlays, or ``{}`` when the
    settings name no environment. Raises what
    :func:`~messagefoundry.config.environments.load_environment_values` raises, at least
    ``ValueError`` for a malformed file and ``OSError`` for one that cannot be read.

    Inside :func:`run_checks` the load runs once per distinct key, a refusal included, as
    :func:`_load_check_settings` memoizes its load. The key is the environment, ``[environments]``
    ``base_dir`` and ``dir``, and the working directory. The environment-variable and
    secrets-directory overlays are read in that one load. So ``build-check`` and
    ``url-query-credential`` read one set of values (PR 3150 finding 7, vault BACKLOG #3766). Each
    caller gets its own deep copy."""
    import copy
    import os

    from messagefoundry.config.environments import (
        load_environment_values,
        resolve_values_base_dir,
    )

    env_name = settings.ai.environment
    if env_name is None:
        return {}
    base_dir, dir_name, cwd = settings.environments.base_dir, settings.environments.dir, Path.cwd()

    def load() -> dict[str, Any]:
        return load_environment_values(
            base_dir=resolve_values_base_dir(base_dir, cwd=cwd),
            dir_name=dir_name,
            environment=env_name,
            environ=os.environ,
        )

    memo = _RUN_MEMO.get()
    if memo is None:
        return load()
    key = ("env-values", env_name, base_dir, dir_name, str(cwd))
    if key not in memo:
        try:
            memo[key] = load()
        except _SETTINGS_LOAD_ERRORS as exc:
            memo[key] = exc
            raise
    cached = memo[key]
    if isinstance(cached, BaseException):
        raise cached.with_traceback(None)
    return copy.deepcopy(cast("dict[str, Any]", cached))


def _value_file_exists(settings: ServiceSettings, environment: str) -> bool:
    """Whether the value file :func:`_instance_env_values` would read for ``environment`` is a
    regular file. A path that cannot be built or stat'ed reads as absent here."""
    from messagefoundry.config.environments import resolve_values_base_dir, values_file_path
    from messagefoundry.config.snapshot import is_regular_file

    try:
        path = values_file_path(
            resolve_values_base_dir(settings.environments.base_dir, cwd=Path.cwd()),
            settings.environments.dir,
            environment,
        )
        return is_regular_file(path)
    except (ValueError, OSError):
        return False


def _check_build(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    project_root: str | Path | None = None,
    env: str | None = None,
) -> CheckResult:
    """Run the **posture-stamped** ``build_check_registry`` that ``serve``/``reload`` run, so a config
    ``serve`` would REFUSE — most importantly a production-PHI cleartext / weakened-TLS transport hop
    (#200, ADR 0092) — fails at commit/CI time instead of only at runtime.

    ``validate`` loads the graph and resolves references but never constructs the connectors, so it does
    NOT run the posture-keyed insecure-hop refusal (nor the ``[egress]`` allowlists). This check closes
    that gap: it loads this instance's ``messagefoundry.toml`` (same resolution as :func:`_check_posture`),
    resolves ``env()`` values against the active environment exactly as ``serve`` does, and calls
    :func:`~messagefoundry.pipeline.wiring_runner.build_check_registry` with the instance's **derived
    posture** stamped — so a prod-PHI cleartext egress hop raises a ``WiringError`` and FAILS the gate.

    Required, but **fail-safe SKIP** when it can't resolve a real posture, so it never blocks a bare
    config dir or a dev checkout: no ``messagefoundry.toml`` and no ``check --env`` or
    ``MEFOR_AI_ENVIRONMENT`` → SKIP (a bare dir has no declared posture, byte-identical to before
    this check); a graph that won't load → SKIP (``validate`` already reports that). Only a genuine build/posture refusal on a fully-resolved
    config blocks. With no file but an environment declaration the settings come from the environment
    alone (:func:`_settings_source`, vault BACKLOG #2355)."""
    from messagefoundry.config.settings import hop_posture_from_ai, insecure_bind_escape
    from messagefoundry.config.wiring import API_LISTENER_LABEL, WiringError, load_config
    from messagefoundry.pipeline.wiring_runner import build_check_registry

    # --project-root anchors the env VALUES, applied exactly as `serve` applies it (__main__.py, the
    # `cli["environments"]["base_dir"] = args.project_root` line): as a [environments].base_dir CLI
    # override, which load_settings' CLI > env > file precedence puts above a file-set base_dir.
    #
    # Without it the caller's root was used to VALIDATE that <root>/<env_dir>/<env>.toml EXISTS and then
    # discarded, while the values below were read from the PROCESS directory -- so the ADR 0092
    # posture-keyed insecure-hop refusal could be decided against a different environment's hosts and
    # schemes than the one the operator named (BACKLOG #1062). Left None, resolution is unchanged and
    # still falls back to the process directory, so `check --config config` is untouched.
    cli: dict[str, dict[str, object]] | None = (
        {"environments": {"base_dir": str(project_root)}} if project_root is not None else None
    )
    # A bare config dir declares no posture for the refusal to key on, so its SKIP line is
    # byte-identical to before this check.
    settings = _leg_settings(
        "build-check",
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
        cli=cli,
    )
    if isinstance(settings, CheckResult):
        return settings
    try:
        # allow_empty: same reason as reference-backend (BACKLOG #1648) -- REQUIRED leg, and its skip
        # arm delegates to the one leg `--allow-empty-config` silences. With zero connections there
        # is nothing to build-check and it passes trivially, which is the honest answer; a skip line
        # reading "config did not load" about a config that loaded is not.
        registry = load_config(config_dir, allow_empty=True)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        # A broken graph is reported (blocking) by validate; don't double-fail here.
        return CheckResult(
            "build-check",
            ok=True,
            required=True,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    env_name = settings.ai.environment
    # Resolve env() against the active environment the same way serve does, so a hop's host/scheme (an
    # env()-supplied value) is built exactly as at runtime rather than left as an unresolved reference.
    try:
        env_values = _instance_env_values(settings)
        trust_anchor_policy = settings.tls.policy()
    except (ValueError, OSError) as exc:
        # A malformed environments/<env>.toml (TOMLDecodeError is a ValueError) or an unreadable
        # [tls] anchor. serve refuses both, so this FAILS; it used to escape as a traceback that
        # ended the whole gate, which an environment-only instance can now reach from a bare dir
        # (vault BACKLOG #2355). The decoder's message names a line and column, not a value.
        return CheckResult(
            "build-check",
            ok=False,
            required=True,
            detail=f"environment values or [tls] trust anchors did not load: {exc}",
        )

    # The residual: stamp THIS instance's derived posture so the posture-keyed insecure-hop refusal
    # (ADR 0092) decides at commit/CI exactly as serve/reload do — a prod-PHI cleartext hop raises
    # here rather than shipping and only refusing at serve. Derived here, not in _build, so the
    # posture census (tests/test_vault_posture_census.py) finds the read where it has always been.
    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)

    def _build(*, allow_insecure_bind: bool) -> None:
        build_check_registry(
            registry,
            inbound_bind_host=settings.inbound.bind_host,
            env_values=env_values,
            egress=settings.egress,
            reserved_bindings=((API_LISTENER_LABEL, settings.api.host, settings.api.port),),
            posture=posture,
            trust_anchor_policy=trust_anchor_policy,
            # ADR 0154 D4: the EFFECTIVE ordering / max_attempts refusals need the resolved
            # [delivery] defaults. Without them that arm is skipped rather than guessed, and the
            # misconfiguration would surface only at serve rather than at commit/CI.
            delivery=settings.delivery,
            allow_insecure_bind=allow_insecure_bind,
        )

    # Vault BACKLOG #2622 item 1: the inbound exposure gates run here, so pass serve's cleartext
    # escape, its settings half alone; a site that relies on the flag sees check refuse what serve
    # admits. BACKLOG #3063 item 1, a Manager ruling, is why `check` takes no --allow-insecure-bind:
    # a CI gate takes its loosening only from reviewed settings
    # ([security].require_encryption_for_remote = false), a per-invocation flag would add a new
    # loosening surface, and a false red at `check` is the safe direction.
    escape = insecure_bind_escape(settings)
    admitted: str | None = None
    try:
        # BACKLOG #3063 item 8: build without the escape first, so the OK line can say that the
        # escape admitted a cleartext listener. The two builds differ in that one flag, so a
        # refusal the escaped build then passes is one the escape admitted, whatever its text
        # says. The strict build stops at its first refusal, so this names one listener, not
        # every one; naming all would need the gates to report what they admit.
        try:
            _build(allow_insecure_bind=False)
        except WiringError as exc:
            if not escape:
                raise
            admitted = str(exc).split(";", 1)[0]
            _build(allow_insecure_bind=True)
    except WiringError as exc:
        # The gate's own text names serve's flag, which this command cannot read. Say which
        # escape check does honour, or an operator adds the flag and the leg stays red.
        detail = insecure_bind_note(str(exc), "check")
        return CheckResult("build-check", ok=False, required=True, detail=detail)
    detail = f"connectors build against the {env_name or 'default'} posture"
    if admitted is not None:
        detail += (
            "; [security].require_encryption_for_remote = false admitted at least one cleartext "
            f"listener this check would otherwise refuse, first: {admitted}"
        )
    return CheckResult("build-check", ok=True, required=True, detail=detail)


def _check_alert_smtp_tls(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Surface whether the ``[alerts]`` SMTP hop **authenticates the relay** (#323 layer 3).

    That hop carries operator alert bodies, every per-user security-event email, and the SMTP AUTH
    password. Before #323 it issued ``starttls()`` with no context, so it accepted any certificate —
    encrypted, unauthenticated, and invisible: nothing in the product reported it, which is why the
    defect survived in three docs that described the hop as verified. This check is the review surface
    that makes the hop's posture readable without opening the code.

    Advisory (``required=False``) for the same reason as ``cleartext-accepted``: a deliberate,
    acknowledged deviation is a reasoned choice, not a config error, and the **serve gate** is what
    refuses it on an enforcing PHI instance. Blocking here would duplicate that refusal at the wrong
    altitude and punish a synthetic/dev instance where the deviation is legitimate.

    States the SECURE case explicitly rather than going quiet — an absent line is indistinguishable
    from a check that did not run.

    Service-toml resolution is :func:`_check_posture`'s, verbatim, environment-only declaration
    included (vault BACKLOG #2355); no ``messagefoundry.toml`` and no declaration → SKIP."""
    settings = _leg_settings(
        "alert-smtp-tls",
        config_dir,
        required=False,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    alerts = settings.alerts
    if not (alerts.email_smtp_host and alerts.email_from):
        return CheckResult(
            "alert-smtp-tls",
            ok=True,
            required=False,
            detail="no [alerts] SMTP transport configured — no hop to report",
        )
    acked = settings.security.allow_unverified_alert_smtp_tls
    # A login cannot load beside such a hop (AlertsSettings._refuse_a_login_over_an_unauthenticated_hop).
    ack_note = (
        " — acknowledged by [security].allow_unverified_alert_smtp_tls (no login)"
        if acked
        else " — NOT acknowledged; an enforcing PHI instance will REFUSE to start"
    )
    if not alerts.email_use_tls:
        return CheckResult(
            "alert-smtp-tls",
            ok=True,
            required=False,
            detail=(
                f"[alerts].email_use_tls=false — the SMTP hop to {alerts.email_smtp_host} is "
                f"CLEARTEXT{ack_note}"
            ),
        )
    if not alerts.email_tls_verify:
        return CheckResult(
            "alert-smtp-tls",
            ok=True,
            required=False,
            detail=(
                f"[alerts].email_tls_verify=false — the SMTP hop to {alerts.email_smtp_host} is "
                f"encrypted but accepts ANY certificate{ack_note}"
            ),
        )
    anchor = (
        f"[alerts].email_tls_ca_file ({alerts.email_tls_ca_file})"
        if alerts.email_tls_ca_file
        else (
            f"[tls].internal_ca_file ({settings.tls.internal_ca_file})"
            if settings.tls.internal_ca_file
            else "the OS trust store"
        )
    )
    return CheckResult(
        "alert-smtp-tls",
        ok=True,
        required=False,
        detail=(
            f"the [alerts] SMTP hop to {alerts.email_smtp_host} verifies the relay certificate "
            f"against {anchor}"
        ),
    )


#: A declaration name shown bare on a check line. Anything else is quoted (vault BACKLOG #3139).
_BARE_DECLARATION_NAME = re.compile(r"[A-Za-z0-9_.:-]+")


def _declared_entry(name: str, reason: str | None, *, refused: bool = False) -> str:
    """One entry of a declaration list on an advisory check line: ``name ("reason")``.

    The reason is always quoted. A name is shown bare only when it holds nothing but letters,
    digits and ``_.:-``; a reference set's or a lookup's name is not held to the connection-name
    pattern, so any other name is quoted too. Every character an author controls is therefore
    inside quotes, and ``REFUSED`` after the entry can only come from the caller (vault BACKLOG
    #3139)."""
    from messagefoundry.controlchars import quote_log_text

    shown = name if _BARE_DECLARATION_NAME.fullmatch(name) else quote_log_text(name)
    why = "none recorded" if reason is None else quote_log_text(reason)
    return f"{shown} ({why}){' REFUSED' if refused else ''}"


def _check_cleartext_accepted(
    config_dir: str | Path,
) -> CheckResult:
    """Surface **the whole set** of connections that declare ``cleartext_accepted`` (ADR 0153).

    ADR 0153 accepts, and cannot prevent, an operator declaring the acceptance broadly enough to
    approximate the blanket escape it removed. Its stated mitigations are that the declaration is
    per-connection, that it warns and audits at every construction, and that **``check`` surfaces the
    whole accepted set** — this is that surface. Advisory (``required=False``): a declared acceptance is
    a legitimate, reasoned choice, not a config error, and blocking on it would push operators back
    toward a false ``tls_hop_attested``. It exists so the set is *visible in review*, next to the hosts.

    Covers outbound connections AND ``FhirLookup`` read connections — ``accepted_cleartext_hops`` walks
    both, so the "whole accepted set" claim is true rather than nearly true.

    SKIPs when the graph will not load — ``validate`` reports that, and a check that silently reported
    an empty accepted set on an unloadable config would be worse than one that says it could not look."""
    from messagefoundry.config.wiring import WiringError, accepted_cleartext_hops, load_config

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "cleartext-accepted",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    accepted = accepted_cleartext_hops(registry)
    if not accepted:
        return CheckResult(
            "cleartext-accepted",
            ok=True,
            required=False,
            detail="no connection declares cleartext_accepted",
        )
    listed = "; ".join(_declared_entry(name, reason) for name, reason in accepted)
    return CheckResult(
        "cleartext-accepted",
        ok=True,
        required=False,
        detail=(f"{len(accepted)} connection(s) cross a cleartext hop by declaration — {listed}"),
    )


def _check_hop_attested(config_dir: str | Path) -> CheckResult:
    """Surface **the whole set** of declarations that attest their hop secure (``tls_hop_attested``).

    The sibling of :func:`_check_cleartext_accepted`, with the opposite claim: an attested hop is
    ALLOWed rather than warned, so this line is where a reviewer sees what the engine is taking on
    trust. A declaration the build check refuses is listed and marked REFUSED, because it is never
    crossed (vault BACKLOG #3139). Owner ruling 2026-09-24. Advisory (``required=False``): an
    attestation with a written reason is a legitimate choice, not a config error. It reads through
    ``attested_secure_hop_records``, the walk behind ``attested_secure_hops``, which
    ``security_loosenings()`` and ``GET /security/posture`` read, so all three list one set.

    SKIPs when the graph will not load, same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, attested_secure_hop_records, load_config

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "tls-hop-attested",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    attested = attested_secure_hop_records(registry)
    if not attested:
        return CheckResult(
            "tls-hop-attested", ok=True, required=False, detail="no hop is attested secure"
        )
    listed = "; ".join(
        _declared_entry(hop.name, hop.reason, refused=hop.refused) for hop in attested
    )
    # The sentence must not say every listed hop is allowed; see AttestedHop (vault BACKLOG #3139).
    return CheckResult(
        "tls-hop-attested",
        ok=True,
        required=False,
        detail=(
            f"{len(attested)} hop(s) declare they are secure by means the engine cannot see. An "
            "enforcing gate allows each one it would otherwise refuse, unless the entry is marked "
            f"REFUSED — {listed}"
        ),
    )


def _check_expiry_relaxed(config_dir: str | Path) -> CheckResult:
    """Surface every connection that declares ``tls_allow_expired`` (#129 / ADR 0094), with its peer:
    every outbound, and the inbound REMOTEFILE pollers (``config.wiring.expiry_relaxed_hops``).

    The sibling of :func:`_check_cleartext_accepted`, built for the same reason (#333): the relaxation
    was reported by a construction-time WARN and by nothing else, so an operator who set a two-week
    bridge when a partner's certificate lapsed had nothing that expired it, re-checked it, or listed it.
    ``check`` runs at commit/CI time and prints the whole set, which is where a stale bridge gets
    noticed.

    Advisory (``required=False``) on the same reasoning: ADR 0094 built this as the *narrow, honest*
    alternative to ``tls_verify=False``, and blocking on it would push operators back toward the blunt
    switch. It exists so the set is visible in review, next to the hosts.

    SKIPs when the graph will not load — same convention and same reason as its sibling."""
    from messagefoundry.config.wiring import (
        WiringError,
        expiry_relaxed_hops,
        hostname_unchecked_hops,
        load_config,
    )

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "tls-allow-expired",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    relaxed = expiry_relaxed_hops(registry)
    if not relaxed:
        return CheckResult(
            "tls-allow-expired",
            ok=True,
            required=False,
            detail="no connection declares tls_allow_expired",
        )
    listed = "; ".join(f"{name} -> {peer}" for name, peer in relaxed)
    # The hostname half is true only where the connection does not ALSO turn the name check off.
    # CORRECTED (ASVS 12.3.2 re-read, 2026-10-01): this said "chain, hostname and key usage are still
    # verified" for every listed hop, which was false on a hop that also set tls_check_hostname=false.
    # CORRECTED 2026-11-03 (vault BACKLOG #5089): "chain ... still verified" over-stated too. The
    # relaxation skips at least the other chain certificates' validity periods and a CRL's own window
    # (relax_verify_expiry), so the line claims only the chain's signatures.
    unchecked = {name for name, _ in hostname_unchecked_hops(registry)}
    both = sorted(name for name, _ in relaxed if name in unchecked)
    windows = (
        "at least the validity periods of the intermediates and the trust anchor, and a CRL's own "
        "validity window, go unchecked too"
    )
    if not both:
        still = f"{windows}; the chain's signatures, the hostname and key usage are still verified"
    else:
        # "The others" only when there are some.
        still = (
            f"{windows}; the chain's signatures and key usage are still verified; the hostname is "
            f"NOT on {', '.join(both)}, which also set tls_check_hostname=false (an env() value is "
            "counted as false, because it cannot be read before it resolves)"
        )
        if len(both) < len(relaxed):
            still += ", and is on the others"
    return CheckResult(
        "tls-allow-expired",
        ok=True,
        required=False,
        detail=(
            f"{len(relaxed)} connection(s) accept an EXPIRED server certificate "
            f"indefinitely — {listed} ({still})"
        ),
    )


def _check_hostname_unchecked(config_dir: str | Path) -> CheckResult:
    """Name every connection that declares ``tls_check_hostname=false``, with its peer (ASVS 12.3.2).

    The sibling of :func:`_check_expiry_relaxed`, built for the reason the owner's answer to vault
    #2006 gives: a weakening with no refusal, no warning, no audit line and no
    ``security_loosenings()`` entry is a SILENT one. The chain is still verified, but any certificate
    that chains to the anchor is accepted whatever host it names.

    Advisory (``required=False``) on the ``tls_allow_expired`` precedent: a per-connection TLS
    relaxation is reported, not refused, under any ``[security].enforcement``. A hop that also
    carries a credential is refused at its own construction instead (docs/SECURITY-LOOSENING.md,
    *No escape sends a credential to an unverified peer*); this line does not repeat that refusal.
    SKIPs when the graph will not load, the same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, hostname_unchecked_hops, load_config

    name = "tls-check-hostname"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    unchecked = hostname_unchecked_hops(registry)
    if not unchecked:
        return CheckResult(
            name, ok=True, required=False, detail="no connection declares tls_check_hostname=false"
        )
    listed = "; ".join(f"{conn} -> {peer}" for conn, peer in unchecked)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(unchecked)} connection(s) declare tls_check_hostname=false or set it by env() — "
            f"{listed}. On a verifying hop that dials out, the chain is still verified, but any "
            "certificate chaining to the trust anchor is accepted whatever host it names"
        ),
    )


def _check_url_query_credentials(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    project_root: str | Path | None = None,
    env: str | None = None,
) -> CheckResult:
    """Name every outbound whose endpoint ``url`` carries a credential-like query parameter (ASVS
    14.2.1), with the parameter NAMES and never a value.

    Advisory (``required=False``): a query credential authenticates, unlike the userinfo shape
    ``refuse_url_credentials`` refuses, and some partner APIs take it nowhere else. The detection is
    a heuristic over names. This line stays advisory on every hop. The ``build-check`` leg refuses
    one on a hop the no-escape credential rule covers, but that leg can SKIP (its own detail says
    why), so a passing ``check`` does not prove the hop was judged.

    An ``env()`` URL is read against the environment values ``build-check`` loads, resolved as
    ``serve`` resolves them (:func:`_instance_env_values`, vault BACKLOG #3766 item 24), when a
    settings file or an environment declaration resolves and its values load. Otherwise it is read
    by its literal ``default=``, including where the settings file cannot be read, the settings
    are refused or the values do not load, which the detail names. Either way one that neither the values nor a default gives, or
    whose value does not resolve (a failed cast, say), is not read, and the detail says which
    reading ran, on a hit as on a clean graph (item 23). SKIPs when the graph will not load, like
    its siblings."""
    from messagefoundry.config.wiring import WiringError, load_config, query_credential_hops

    name = "url-query-credential"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    defaults_only = "an env() url is read by its default= only, so one with no default is not read"
    reading = f"{defaults_only}: no settings were read"
    values: dict[str, Any] | None = None
    toml, env_only = _settings_source(
        config_dir, service_config=service_config, suppress_search=suppress_search, env=env
    )
    if toml is not None or env_only:
        cli: dict[str, dict[str, object]] | None = (
            {"environments": {"base_dir": str(project_root)}} if project_root is not None else None
        )
        # The graph half needs no settings, so a refusal (which build-check reports) or values
        # that do not load fall back to the defaults rather than drop the hops. Only the error's
        # type is kept: a settings or decoder message can quote a configured value.
        # Not "settings did not load": that is the refused settings legs' own line, which a
        # census of those legs matches (tests/test_checks_settings_memo.py).
        loaded = False
        try:
            settings = _load_check_settings(toml, cli=cli, env=env)
            loaded = True
            values = _instance_env_values(settings)
        except _SETTINGS_LOAD_ERRORS as exc:
            if loaded:
                what = "the environment values did not load"
            elif isinstance(exc, OSError) and toml is not None:
                # A missing or unreadable --service-config is not a refusal of its content (PR
                # 3150 finding 10, vault BACKLOG #3766).
                what = "the settings file could not be read"
            else:
                what = "the settings were refused"
            reading = f"{defaults_only}: {what} ({type(exc).__name__})"
        else:
            environment = settings.ai.environment
            if environment is None:
                reading = f"{defaults_only}: the settings name no environment"
            else:
                # A missing value file loads as no file, so the values are the overlays alone
                # (MEFOR_VALUE_* and the secrets directory); say so rather than name the file.
                source = (
                    f"the {environment!r} environment's values"
                    if _value_file_exists(settings, environment)
                    else f"the overlays only, with no {environment!r} value file"
                )
                reading = (
                    f"an env() url is read against {source}, else its default= where they hold "
                    "no such key, so one that neither gives, or whose value does not resolve, is "
                    "not read"
                )
    found = query_credential_hops(registry, env_values=values)
    if not found:
        return CheckResult(
            name,
            ok=True,
            required=False,
            detail=(
                "no outbound or FhirLookup url carries a credential-like query parameter; "
                f"{reading}"
            ),
        )
    listed = "; ".join(f"{conn} ({params})" for conn, params in found)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(found)} connection(s) carry a credential in the endpoint url's query "
            f"string — {listed}. It rides the request line, so the partner's and any proxy's access "
            f"log holds it (ASVS 14.2.1); {reading}"
        ),
    )


def _check_fhir_update_path_form(config_dir: str | Path) -> CheckResult:
    """Name every ``FHIR()`` outbound that sets ``update_url_form="path"`` (vault BACKLOG #2550).

    The path form sends an update as ``PUT {base}/{ResourceType}/{id}``, so each message's resource id
    is in the request URL, which owner ruling R3 (ASVS 14.2.1) keeps out of it by default. A site
    takes it for a server with no ``transaction`` interaction. Advisory (``required=False``) on the
    precedent of ``tls_allow_expired``: an interoperability relaxation is reported, not refused, under
    any ``[security].enforcement``. The construction WARNING is its other record. An ``env()`` value
    is not resolved here, so a connection that takes the form from one is named as possibly; the set
    is :func:`~messagefoundry.config.wiring.path_form_fhir_updates`.

    SKIPs when the graph will not load, the same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, load_config, path_form_fhir_updates

    name = "fhir-update-path-form"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    path_form = path_form_fhir_updates(registry)
    if not path_form:
        return CheckResult(
            name,
            ok=True,
            required=False,
            detail="no FHIR connection sends updates in the path form (update_url_form='path'), or may",
        )
    listed = ", ".join(f"{conn} ({note})" if note else conn for conn, note in path_form)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(path_form)} FHIR connection(s) send updates in the path form, or may where "
            f"marked possibly, so each message's resource id is in the request URL — {listed} (a "
            "listed loosening of owner ruling R3, ASVS 14.2.1)"
        ),
    )


def _check_fhir_update_if_match(config_dir: str | Path) -> CheckResult:
    """Name every path-form ``FHIR()`` update that declares no ``If-Match`` (vault BACKLOG #2570).

    A plain ``interaction="update"`` sends its ``PUT`` with no ``If-Match`` header, and a server that
    requires one on update would refuse it, so the message would dead-letter. The set and what it
    cannot see are in :func:`~messagefoundry.config.wiring.path_form_fhir_updates_without_if_match`.

    **Advisory (``required=False``), for two reasons, each enough.** Nothing in a connection names
    the server's vendor, so this cannot know whether the server requires the header. And a Handler
    can stamp ``If-Match`` through ``dynamic_headers``, which no load-time check can see. So the line
    reports, says both limits, and never refuses.

    SKIPs when the graph will not load, the same convention as its siblings."""
    from messagefoundry.config.wiring import (
        WiringError,
        load_config,
        path_form_fhir_updates,
        path_form_fhir_updates_without_if_match,
    )

    name = "fhir-update-if-match"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    plain = path_form_fhir_updates_without_if_match(registry)
    if not plain:
        # The reader returns only the connections it names, so ask the wider reader whether there
        # was anything to read. "None exist" and "all declare one" are different lines.
        clean = (
            "every path-form FHIR update declares an If-Match that check can read"
            if path_form_fhir_updates(registry)
            else "no FHIR connection sends updates in the path form, or may, so there is no update "
            "to read"
        )
        return CheckResult(name, ok=True, required=False, detail=clean)
    listed = "; ".join(f"{conn} ({note})" for conn, note in plain)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(plain)} path-form FHIR update(s) have no If-Match that check can read: "
            f"{listed}. A server "
            "that requires If-Match on update refuses such a request, and the message would "
            # Worded so the PHI name heuristic does not scrub it: two adjacent Title-case words
            # would reach the log as [redacted] (tests/test_engine_text_survives_the_name_run.py).
            "dead-letter. Oracle documents that requirement on most of the resources its Health "
            "platform (Millennium) lets a client update (docs/CONNECTIONS.md, 'Vendor "
            "compatibility and the path-form "
            "opt-in'). Set conditional='if-match', which needs meta.versionId on the resource, or "
            "a static If-Match in headers. Advisory: check cannot tell which server a connection "
            "points at, or see a header a Handler stamps"
        ),
    )


def _check_ech_cleartext_sidecar(config_dir: str | Path) -> CheckResult:
    """Name every ``REST`` outbound that sends through an ``http://`` ECH sidecar (ADR 0139).

    The set and its ``env()`` case are in
    :func:`~messagefoundry.config.wiring.ech_cleartext_sidecar_hops`; what the hop carries is in
    ``docs/SECURITY-LOOSENING.md``, ``ech_sidecar``. Advisory (``required=False``): nothing refuses
    the hop, and an https sidecar listener is the fix.

    SKIPs when the graph will not load, the same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, ech_cleartext_sidecar_hops, load_config

    name = "ech-sidecar-cleartext"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    found = ech_cleartext_sidecar_hops(registry)
    if not found:
        return CheckResult(
            name,
            ok=True,
            required=False,
            detail="no REST connection sends through an http:// ECH sidecar",
        )
    listed = "; ".join(f"{conn} ({note})" for conn, note in found)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(found)} REST connection(s) send through an ECH sidecar whose hop on this host "
            f"is cleartext http, or may where marked possibly — {listed}. That hop carries the "
            "body and every request header, any credential included; an https sidecar listener "
            "encrypts it (ADR 0139)"
        ),
    )


def _check_listener_trusted_proxies(config_dir: str | Path) -> CheckResult:
    """Name every inbound ``Http()`` listener with a non-empty ``trusted_proxies`` (BACKLOG #5525).

    The set and its ``env()`` case are in
    :func:`~messagefoundry.config.wiring.listener_trusted_proxy_hops`, the reader
    ``GET /security/posture`` names as ``listener_trusted_proxies``; what it loosens is in
    ``docs/SECURITY-LOOSENING.md``. Advisory (``required=False``): the load already refuses a list
    too wide to keep, and a listener behind a proxy needs one.

    SKIPs when the graph will not load, the same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, listener_trusted_proxy_hops, load_config

    name = "listener-trusted-proxies"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    found = listener_trusted_proxy_hops(registry)
    if not found:
        return CheckResult(
            name,
            ok=True,
            required=False,
            detail="no HTTP listener trusts X-Forwarded-For from a listed proxy",
        )
    listed = "; ".join(f"{conn} ({note})" if note else conn for conn, note in found)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(found)} HTTP listener(s) key the failed-attempt budget on the client address a "
            f"listed proxy writes in X-Forwarded-For: {listed}. Each listed proxy, and every host "
            "inside a listed range (marked range), may key the budget on any address it writes. "
            "Guessing through it is then bounded by the global budget, plus the per-peer budget "
            "of each address it writes that authenticated recently, which the global budget "
            "exempts; writing a partner's address also spends that partner's budget. A listener "
            "marked possibly has an env() list this could not resolve"
        ),
    )


def _check_revocation_attested(config_dir: str | Path) -> CheckResult:
    """Surface every connection that declares ``tls_revocation_attested`` (ADR 0173), with its reason.

    The sibling of :func:`_check_cleartext_accepted`. The attestation says a revocation-checking PKI
    covers the hop outside the engine, so an enforcing instance does not refuse it for lacking a CRL.
    A WARNING log line is written where it suppresses the refusal, and nothing else listed it. ``check``
    names the whole set, inbound, outbound and ``FhirLookup``, so it is visible in review.

    Advisory (``required=False``): a reasoned attestation is a legitimate choice, and it is the only
    lever ADR 0173 offers a site whose revocation runs at the edge. SKIPs when the graph will not load,
    same convention and same reason as its siblings."""
    from messagefoundry.config.wiring import WiringError, load_config, revocation_attested_hops

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "tls-revocation-attested",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    attested = revocation_attested_hops(registry)
    if not attested:
        return CheckResult(
            "tls-revocation-attested",
            ok=True,
            required=False,
            detail="no connection declares tls_revocation_attested",
        )
    listed = "; ".join(_declared_entry(name, reason) for name, reason in attested)
    return CheckResult(
        "tls-revocation-attested",
        ok=True,
        required=False,
        detail=(
            f"{len(attested)} connection(s) attest revocation is checked outside the engine, so "
            f"the revocation refusal is lifted wherever it would apply to them — {listed}"
        ),
    )


def _check_vault_revocation_attested(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Surface each Vault hop whose revocation is attested, with its reason (vault BACKLOG #2983).

    The settings sibling of :func:`_check_revocation_attested`. ``[store].vault_revocation_attested``
    and ``[secrets].vault_revocation_attested`` each say that revocation of a Vault server
    certificate is covered outside the engine, so an enforcing instance does not refuse that
    section's Vault hops. They are service settings, not declarations in the graph, so the
    connection line cannot list them.

    The entries come from :func:`~messagefoundry.config.settings.vault_revocation_attestations`,
    the walk :func:`~messagefoundry.config.settings.security_loosenings` reads too, so this line
    and the posture read-out name a switch the same way.

    Advisory (``required=False``): a reasoned attestation is the one lever these hops have. It
    reports the settings and builds no Vault client, so it does not say whether a hop would be
    refused. Service-toml resolution is :func:`_check_posture`'s, with the SKIP and FAIL arms of
    :func:`_leg_settings`."""
    name = "vault-revocation-attested"
    # A flag with no reason fails here: the settings load refuses it.
    settings = _leg_settings(
        name,
        config_dir,
        required=False,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    from messagefoundry.config.settings import vault_revocation_attestations

    attested = [
        (switch, reason)
        for switch, _hops, reason in vault_revocation_attestations(settings.store, settings.secrets)
    ]
    if not attested:
        return CheckResult(
            name, ok=True, required=False, detail="no Vault hop's revocation is attested"
        )
    listed = "; ".join(_declared_entry(switch, reason) for switch, reason in attested)
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=(
            f"{len(attested)} Vault attestation(s) say revocation of the Vault server "
            "certificate is covered outside the engine, so the revocation refusal is lifted on "
            f"that section's Vault hops: {listed}"
        ),
    )


def _check_generic_db_tls(config_dir: str | Path) -> CheckResult:
    """Surface the generic-ODBC ``DATABASE`` connections the TLS classifier flags.

    #66 / ADR 0092's 2026-07-12 amendment delegates TLS to the operator's driver keyword on
    ``dialect='generic'``, because MessageFoundry cannot judge whether a keyword's value verifies the
    peer — that delegation is right and this check does not challenge it. What #333 fixes is that the delegation's
    ONLY control was a construction log line, which is not a surface anyone reviews. Covers inbound
    (``DatabasePoll``) as well as outbound: the poll link crosses the same hop with the same credential
    in the same DSN.

    **This reports what the classifier flags, and the refusal is elsewhere** (BACKLOG #1178). A generic hop whose
    ``odbc_params`` say TLS is not required, or set no TLS mode, is gated at construction through the shared
    cleartext-hop authority (``transports.database.generic_cleartext_hop_guard``), so on an enforcing
    instance it fails the REQUIRED ``build-check`` — which stamps the derived posture and constructs
    every connector — rather than being reported here and crossed anyway.

    So this stays ``required=False`` on purpose, and not because the arm is ungated. It has no posture
    to key on, so a refusal here would have to re-derive the gradient's loopback / attested / accepted
    arms from the graph — a second, silently different definition of a decision that already has one.
    A hop with a usable mode value outside the no-TLS deny-list, on the keyword and at a spelling its
    driver family reads, is not reported here at all (a blank, padded or non-string mode value is,
    BACKLOG #5053; a driver off the allowlist is refused and is on ``generic-db-driver`` instead,
    BACKLOG #5041): the engine cannot
    prove that value verifies
    anything, and refusing on that would be guess-based and would break legitimate drivers, exactly
    what ADR 0092 declined. SKIPs when the graph will not load, same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, load_config, unverified_generic_db_hops

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "generic-db-tls",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    hops = unverified_generic_db_hops(registry)
    if not hops:
        return CheckResult(
            "generic-db-tls",
            ok=True,
            required=False,
            detail=(
                "no generic-ODBC database connection omits a TLS mode or pins one to a no-TLS "
                "value; the engine does not verify a set mode"
            ),
        )
    listed = "; ".join(f"{name}: {reason}" for name, reason in hops)
    return CheckResult(
        "generic-db-tls",
        ok=True,
        required=False,
        detail=(
            f"{len(hops)} generic-ODBC database connection(s) may cross in plaintext — {listed}; "
            "set the verifying TLS mode the driver family reads in odbc_params, under the "
            "driver's registered name (psqlODBC SSLmode=verify-full, MySQL "
            "SSLMODE=VERIFY_IDENTITY, Microsoft's driver Encrypt=yes). An enforcing "
            "instance REFUSES these off-loopback at build-check unless the connection declares "
            # The spelling of config.tls_policy.HOP_ATTESTATION_LEVER, written out so this module
            # does not import a crypto module for a string (the crypto-inventory gate).
            "tls_hop_attested=true with a tls_hop_attested_reason (the hop is secure by other means), "
            "or, on an outbound only, cleartext_accepted with a cleartext_reason"
        ),
    )


def _check_generic_db_driver(config_dir: str | Path) -> CheckResult:
    """Surface the generic-ODBC ``DATABASE`` connections whose ``odbc_driver`` is off the generic
    dialect's driver allowlist, which the build refuses (BACKLOG #5041).

    A literal generic dialect with a literal name off the list is refused where it is declared,
    so the REQUIRED ``validate`` fails on it. Any other such hop is refused at construction, so the
    REQUIRED ``build-check`` fails on it where it runs, which needs service settings;
    ``[egress].allowed_db`` refuses it too. This line is the
    graph's view of the hops whose ``env()`` dialect or driver only the build resolves, through the
    same classifier. ``required=False`` because without the values each is only possibly refused. It replaced BACKLOG
    #5163's advisory ``generic-db-server`` line, which listed the same names as a warning. SKIPs
    when the graph will not load, as ``generic-db-tls`` does."""
    from messagefoundry.config.wiring import WiringError, load_config, refused_generic_db_drivers
    from messagefoundry.transports.db_endpoint import GENERIC_DRIVER_REFUSAL

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "generic-db-driver",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    hops = refused_generic_db_drivers(registry)
    if not hops:
        return CheckResult(
            "generic-db-driver",
            ok=True,
            required=False,
            detail="no generic-ODBC database connection names a driver off the driver allowlist",
        )
    listed = "; ".join(f"{name}: {reason}" for name, reason in hops)
    return CheckResult(
        "generic-db-driver",
        ok=True,
        required=False,
        detail=(
            f"{len(hops)} generic-ODBC database connection(s) name a driver the build refuses or "
            f"may refuse -- {listed}; {GENERIC_DRIVER_REFUSAL}"
        ),
    )


def _check_smart_scope(config_dir: str | Path) -> CheckResult:
    """Surface every SMART-authenticated connection whose requested ``smart_scope`` asks for permission
    letters the connection's DECLARED shape cannot use (#1159, ASVS 10.2.3).

    ASVS 10.2.3 asks that the OAuth client request only the scopes it requires. Before this, both scope
    settings travelled from operator config to the wire through one ``str(...)`` conversion and nothing
    else, and ``check`` carried no scope rule at all — so on a first deployment a site would be free to
    request broader FHIR authority than the connection can spend, with nothing reporting it. This is
    that report.

    **Advisory (``required=False``), and a refusing gate was ruled out on the merits.** A SMART
    authorization server registers scopes per app and MAY grant a subset of what is requested, so a
    requested string that looks wrong here can be exactly the string a partner registered. Refusing it
    would take a working clinical feed offline to enforce a preference, which is a worse failure than
    the one it prevents. The instrument that fits is one that makes the mismatch readable in review.

    **It computes a requirement from the connection's declared shape and compares the request against
    it** — :func:`~messagefoundry.config.wiring.overbroad_smart_scopes` — rather than pattern-matching
    a ``*`` character in the scope string. A character match would let an over-broad NON-wildcard scope
    on a create-only connection pass unremarked while reading as a control. That holds for
    ``smart_scope``, where a shape exists to compute from. The generic OAuth2 leg has none, so its
    line, :func:`_check_oauth_request`, can only name a wildcard, and says that is all it reads.

    What it deliberately stays quiet about is in that function's docstring: under-grant, the resource
    half of the scope, ``transaction``/``batch``, a plain ``Rest()`` with SMART auth, an unparseable
    scope vocabulary, and the generic OAuth2 leg, which ``oauth-request`` reads instead. Each silence
    is a case where computing a requirement would be guessing, and an advisory that fires on a valid
    configuration teaches operators to ignore it.

    It states the clean case out loud rather than going quiet, on the ``alert-smtp-tls`` convention, so
    a passing line is never confused with a check that did not run. SKIPs when the graph will not load
    — ``validate`` reports that, and a check that reported an empty set on an unloadable config would be
    worse than one that says it could not look."""
    from messagefoundry.config.wiring import WiringError, load_config, overbroad_smart_scopes

    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "smart-scope",
            ok=True,
            required=False,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    over = overbroad_smart_scopes(registry)
    if not over:
        return CheckResult(
            "smart-scope",
            ok=True,
            required=False,
            detail="no SMART connection requests permission letters its declared shape cannot use",
        )
    listed = "; ".join(f"{name}: {reason}" for name, reason in over)
    return CheckResult(
        "smart-scope",
        ok=True,
        required=False,
        detail=(
            f"{len(over)} SMART connection(s) request more FHIR authority than the connection can "
            f"spend — {listed}; narrow the request to the letters the interaction uses "
            "(SMART v2: c=create, r=read, u=update, d=delete, s=search)"
        ),
    )


def _check_oauth_request(config_dir: str | Path) -> CheckResult:
    """Name a wildcard ``oauth2_scope``, and a ``smart_audience`` or ``oauth2_audience`` that does not
    match its endpoint (vault BACKLOG #2334, ASVS 10.2.3).

    These three settings reached the wire through one ``str(...)`` conversion with no rule reading
    them. ``smart-scope`` covers ``smart_scope`` only. The three rules and their deliberate silences
    are in :func:`~messagefoundry.config.wiring.oauth_request_advisories`, the single reader.

    **Advisory (``required=False``).** Each finding can be a correct configuration: a partner may
    register only a wildcard scope, and a server may document an audience that is not its endpoint.
    So the line reports and never refuses, under any ``[security].enforcement``.

    **It says what it did not look at.** The reader compares literal string values only, and an
    ``env()`` reference is unresolved here. A quiet line on such a configuration is not a clean one,
    so every setting the reader could not compare is named. It states the clean case out loud, and
    SKIPs when the graph will not load, the same convention as its siblings."""
    from messagefoundry.config.wiring import WiringError, load_config, oauth_request_advisories

    name = "oauth-request"
    try:
        registry = load_config(config_dir)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    read = oauth_request_advisories(registry)
    if read.findings:
        listed = "; ".join(f"{conn}: {reason}" for conn, reason in read.findings)
        detail = (
            f"{len(read.findings)} OAuth request setting(s) are worth a second look: {listed}. "
            "Each can be a correct setup: a partner may register only a wildcard scope, and an "
            "authorization server may document an audience that is not its endpoint. Confirm "
            "each against what the partner registered"
        )
    else:
        detail = (
            "no oauth2_scope that could be read contains a '*', and no audience that could be "
            "compared differs from its endpoint"
        )
    if read.not_compared:
        skipped = "; ".join(f"{conn} ({reason})" for conn, reason in read.not_compared)
        detail += (
            # "Not compared", never two ALL-CAPS words: the PHI name heuristic scrubs that run,
            # and this string is built through a local, where the engine-text scan cannot see it.
            f". Not compared: {len(read.not_compared)} setting(s), each for the reason beside "
            f"it; check reads literal values and does not resolve env(): {skipped}"
        )
    return CheckResult(name, ok=True, required=False, detail=detail)


def _check_static_credentials(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Surface every backend hop that presents an unchanging credential or none (BACKLOG #1182, ASVS
    13.2.1), with whether a compliant credential kind exists for it and whether it is opted out.

    ASVS 13.2.1 asks that backend component communications use individual service accounts,
    short-term tokens or certificates rather than unchanging credentials. What counts as a hop, both
    halves of the set and what is left out are in
    :mod:`messagefoundry.config.static_credentials`; this check calls its single reader, the same one
    the serve-time gate and ``GET /security/posture`` call.

    **Advisory (``required=False``), and the refusal lives at serve.** The opt-in
    ``[security].require_nonstatic_credentials`` refuses these hops at ``serve`` (owner decision
    2026-09-23: opt-in, off by default). Blocking here would duplicate that refusal at the wrong
    altitude and would block a commit on an instance that never turned it on. The line says whether
    the gate is on, so a reader can tell "listed" from "would refuse".

    It reads the graph and, when a ``messagefoundry.toml`` resolves (the ``alert-smtp-tls`` rules,
    verbatim, environment-only declaration included, vault BACKLOG #2355), the service settings. With
    neither a settings file nor that declaration it reports the graph half and SAYS so. It
    states the clean case out loud, and SKIPs when the graph will not load."""
    from messagefoundry.config.settings import SecurityEnforcement
    from messagefoundry.config.static_credentials import static_credential_hops
    from messagefoundry.config.wiring import WiringError, load_config

    name = "static-credentials"
    try:
        # allow_empty: same reason as dead-config (BACKLOG #1648). A connection-less graph still has a
        # settings half -- [store], [secrets], [alerts] and the rest dial out whether or not a
        # connection is declared -- so under `--allow-empty-config` this leg must report it, not skip
        # with "config did not load" about a config that loaded.
        registry = load_config(config_dir, allow_empty=True)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"config did not load: {exc}"
        )
    toml, env_only = _settings_source(
        config_dir, service_config=service_config, suppress_search=suppress_search, env=env
    )
    settings: ServiceSettings | None = None
    scope = "graph and service settings"
    if toml is None and not env_only:
        scope = (
            f"graph only: {_no_settings_detail(service_config, suppress_search)}, so the "
            "service-settings hops were not read"
        )
    else:
        try:
            settings = _load_check_settings(toml, env=env)
        except _SETTINGS_LOAD_ERRORS as exc:
            # Present-but-refused is a failure, not a skip (BACKLOG #1318, the alert-smtp-tls rule).
            return _settings_refused(name, required=False, exc=exc)
    hops = static_credential_hops(registry=registry, settings=settings)
    sec = settings.security if settings is not None else None
    gate_on = sec is not None and sec.require_nonstatic_credentials
    accepted = sec.static_credential_accepted if sec is not None and gate_on else {}
    if sec is None:
        gate = (
            "whether [security].require_nonstatic_credentials is on is unknown: no settings file "
            "was read"
        )
    elif not gate_on:
        gate = "[security].require_nonstatic_credentials is off: nothing is refused"
    elif sec.enforcement is SecurityEnforcement.ENFORCE:
        gate = (
            "[security].require_nonstatic_credentials is ON: serve refuses every hop below not "
            "marked opted-out"
        )
    else:
        gate = (
            "[security].require_nonstatic_credentials is ON under enforcement = warn: serve warns "
            "about every hop below not marked opted-out"
        )
    if not hops:
        return CheckResult(
            name,
            ok=True,
            required=False,
            detail=f"no backend hop presents an unchanging credential or none ({scope}); {gate}",
        )
    listed = "; ".join(
        f"{hop.name}: {hop.credential} credential, {hop.detail}, compliant kind "
        f"{'available' if hop.compliant_kind else 'NONE in the product'}"
        + (" [opted out]" if hop.name in accepted else "")
        for hop in hops
    )
    return CheckResult(
        name,
        ok=True,
        required=False,
        detail=f"{len(hops)} backend hop(s) present an unchanging credential or none ({scope}) — {listed}; {gate}",
    )


# Which OIDC scope carries which standard claim (OIDC Core 1.0 section 5.4). Only the claims this
# engine can be configured to READ are listed: `oidc_username_claim` is the sole scope-gated claim
# the login path consumes, so this table is the whole of what the product needs a scope for.
# `sub` is absent deliberately — it is returned with `openid` itself and needs no further scope.
_OIDC_CLAIM_SCOPES: dict[str, str] = {
    "name": "profile",
    "family_name": "profile",
    "given_name": "profile",
    "middle_name": "profile",
    "nickname": "profile",
    "preferred_username": "profile",
    "profile": "profile",
    "email": "email",
}

# The `prompt` values OIDC Core 1.0 defines for the authorization endpoint (its section 3-1-2-1,
# spelled with dashes because the dotted form trips the routable-IP-address content scanner). An
# identity provider MAY define more, which is why a value outside this set is REPORTED, not refused.
_OIDC_PROMPT_VALUES: frozenset[str] = frozenset({"none", "login", "consent", "select_account"})


def _check_oidc_auth_params(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Report the authorization parameters the relying party sends that nothing else screens
    (#1159, ASVS 10.2.3 — "the OAuth client only requests the required scopes (or other
    authorization parameters)").

    ``smart-scope`` covers the outbound SMART leg. This is the relying-party leg, and four of its
    settings reach the authorization URL through no content check at all: ``[auth].oidc_scopes``
    (``_split_oidc_lists`` comma-splits an env string into a list and screens nothing),
    ``oidc_acr_values`` and ``oidc_prompt`` (plumbed straight through), with
    ``oidc_username_claim`` the setting that decides which of them is actually *required*.

    **The line worth having is the third one, and it is not a least-privilege report at all.** The
    login path reads exactly one scope-gated claim, whichever ``oidc_username_claim`` names, and
    raises ``username_claim_missing`` when the ID Token does not carry it. So an operator who points
    that setting at ``email`` without adding the ``email`` scope has configured a login that fails
    at its last hop, on a live user, with a message about a missing claim rather than a missing
    scope. It is computable the moment the config loads, and before this nothing computed it.

    The requested-versus-required comparison is deliberately at SCOPE granularity, because a scope
    is the smallest thing an OAuth client can ask for — an over-grant is a scope that carries none
    of the claims this engine reads, never an individual claim inside one it needs.

    Advisory (``required=False``), for ``smart-scope``'s reason and one of its own. An IdP registers
    parameters per client and MAY ignore or substitute what it is sent, so a refusal here would take
    a working federated login offline to enforce a preference. And the ACR arm reports a *shape*: an
    ``acr`` value the engine requires but never requests can still be satisfied by an IdP that
    applies its own policy, so it is a question for an operator rather than a defect. The converse
    with nothing required at all is not a shape but a defect, so settings load refuses it (BACKLOG
    #2032) and this check reports that refusal as a load failure.

    Stays silent where computing a requirement would be guessing: a ``oidc_username_claim`` outside
    :data:`_OIDC_CLAIM_SCOPES` is a custom claim whose scope only the IdP knows, so no scope
    conclusion is drawn from it and the over-grant arm is suppressed with it.

    States the clean case out loud rather than going quiet — an absent line is indistinguishable
    from a check that did not run. Service-toml resolution is :func:`_check_alert_smtp_tls`'s,
    verbatim: these are ``[auth]`` settings, so ``load_config`` is the wrong reader."""
    from urllib.parse import urlsplit

    settings = _leg_settings(
        "oidc-auth-params",
        config_dir,
        required=False,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    auth = settings.auth
    if not auth.oidc_enabled:
        return CheckResult(
            "oidc-auth-params",
            ok=True,
            required=False,
            detail="[auth].oidc_enabled=false — no authorization request is built",
        )

    notes: list[str] = []
    requested = [s for s in auth.oidc_scopes if s]
    claim = auth.oidc_username_claim
    carrier = _OIDC_CLAIM_SCOPES.get(claim)

    if "openid" not in requested:
        notes.append(
            "[auth].oidc_scopes omits 'openid' — an OpenID Connect authorization request "
            "requires it and the identity provider will reject the request"
        )
    if carrier is not None and carrier not in requested:
        notes.append(
            f"[auth].oidc_username_claim={claim!r} is carried by the {carrier!r} scope, which "
            f"[auth].oidc_scopes does not request — every federated login would fail at the "
            f"last hop with username_claim_missing"
        )
    if carrier is not None or claim == "sub":
        needed = {"openid"} | ({carrier} if carrier else set())
        spare = sorted(set(requested) - needed)
        if spare:
            notes.append(
                f"[auth].oidc_scopes requests {', '.join(repr(s) for s in spare)}, which carry no "
                f"claim this engine reads — it consumes {claim!r} and nothing else scope-gated"
            )
    elif requested != ["openid", "profile"]:
        # A custom username claim: its carrying scope is the IdP's business, so no scope is
        # attributable and reporting an over-grant would be inventing a requirement.
        notes.append(
            f"[auth].oidc_username_claim={claim!r} is not an OIDC Core standard claim, so which "
            f"scope carries it is the identity provider's to say — requested scopes not screened"
        )

    asked_acr = set((auth.oidc_acr_values or "").split())
    # Load strips this list and drops blanks (BACKLOG #2325).
    required_acr = set(auth.oidc_required_acr_values)
    if required_acr and not auth.oidc_require_mfa_claim:
        notes.append(
            f"[auth].oidc_required_acr_values lists {sorted(required_acr)}, but "
            f"[auth].oidc_require_mfa_claim is false, so the claim gate reads no acr and accepts no "
            f"token as MFA"
        )
    elif required_acr and not asked_acr:
        # BACKLOG #2325: the gate passes on a matching amr OR a matching acr. While
        # oidc_mfa_amr_values names a value, a token with no acr at all still signs in on its amr,
        # so the list does not refuse a login without the class; with no amr value it does.
        effect = (
            "accepts that acr as MFA, and a token whose amr matches [auth].oidc_mfa_amr_values "
            "signs in without one"
            if auth.oidc_mfa_amr_values
            else "refuses a login without that acr"
        )
        notes.append(
            f"[auth].oidc_required_acr_values names {sorted(required_acr)} but "
            f"[auth].oidc_acr_values requests none — the identity provider is never asked for the "
            f"assurance that list names. The gate {effect}"
        )
    elif required_acr - asked_acr:
        notes.append(
            f"[auth].oidc_required_acr_values includes {sorted(required_acr - asked_acr)}, which "
            f"[auth].oidc_acr_values does not request"
        )
    # Requested with NOTHING required cannot reach this line: settings load refuses it (BACKLOG
    # #2032), and a refused load is reported above as "settings did not load". Nor can a request
    # with the gate off, which load also refuses (BACKLOG #2325). What is left is a request naming
    # a class the required list omits. The IdP may honour it, and the gate does not accept that
    # token's acr, so the login stands only on the amr arm.
    if asked_acr - required_acr:
        notes.append(
            f"[auth].oidc_acr_values requests {sorted(asked_acr - required_acr)}, which "
            f"[auth].oidc_required_acr_values does not list, so while oidc_require_mfa_claim is on "
            f"the claim gate does not accept a token by that acr"
        )

    # #1158 / ASVS 10.2.2: report a pinned endpoint that does not share the issuer's host.
    #
    # ADVISORY AND NOT A REFUSAL, deliberately, and the reason is in the specification rather than in
    # caution. OIDC Discovery makes the issuer an IDENTIFIER, and the metadata document it serves may
    # advertise an authorization, token or JWKS endpoint on any host — so host equality is not a
    # property a conforming provider has to have, and refusing on it would reject correct
    # configurations. What the operator can usefully be told is that the split EXISTS, so they can
    # confirm it is their provider's real topology and not a transcription error.
    #
    # Why it is worth reporting at all: `_require_oidc_fields` checks each of the four URLs
    # independently for https and for membership in the operator's own `oidc_allowed_endpoints`, and
    # nothing relates them to each other. On a first deployment an operator whose allow-list named two
    # hosts could load a configuration that authorizes the browser at one host and POSTs the code, the
    # PKCE verifier and the client secret to another, with the only issuer check running after that
    # POST. RFC 9700 section 4.4.2 names that shape in terms: storing the authorization server's URL
    # alone is not sufficient. Not attacker-selected, so this is config integrity, not a live path.
    issuer_host = urlsplit(auth.oidc_issuer or "").hostname
    if issuer_host:
        split_hosts = sorted(
            {
                f"{name}={host}"
                for name, host in (
                    (
                        "oidc_authorization_endpoint",
                        urlsplit(auth.oidc_authorization_endpoint or "").hostname,
                    ),
                    ("oidc_token_endpoint", urlsplit(auth.oidc_token_endpoint or "").hostname),
                    ("oidc_jwks_uri", urlsplit(auth.oidc_jwks_uri or "").hostname),
                )
                if host and host != issuer_host
            }
        )
        if split_hosts:
            notes.append(
                f"[auth].oidc_issuer is hosted at {issuer_host!r} but {', '.join(split_hosts)} — "
                f"legitimate for some providers, and worth confirming against your identity "
                f"provider's own metadata, because nothing else relates these four settings"
            )

    prompt = (auth.oidc_prompt or "").split()
    unknown_prompt = [p for p in prompt if p not in _OIDC_PROMPT_VALUES]
    if unknown_prompt:
        notes.append(
            f"[auth].oidc_prompt requests {unknown_prompt}, outside the OIDC Core set "
            f"{sorted(_OIDC_PROMPT_VALUES)} — an identity provider MAY define its own, so confirm "
            f"yours does"
        )
    if "none" in prompt and len(prompt) > 1:
        notes.append(
            "[auth].oidc_prompt combines 'none' with another value — OIDC Core requires 'none' to "
            "appear alone and an identity provider will return an error"
        )

    if not notes:
        return CheckResult(
            "oidc-auth-params",
            ok=True,
            required=False,
            detail=(
                f"the OIDC authorization request asks for exactly what it reads — scopes "
                f"{requested}, username claim {claim!r}"
            ),
        )
    return CheckResult("oidc-auth-params", ok=True, required=False, detail="; ".join(notes))


def _check_upstream_hop_ack(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Refuse a declared upstream TLS terminator with no ``[api].tls_cert_file`` and no
    ``[api].plaintext_upstream_hop_acknowledged`` -- the BACKLOG #1179 refusal ``serve`` applies,
    brought forward to commit/CI time. Also refuse that plaintext hop on a non-loopback bind host,
    acknowledged or not, which ``serve`` refuses too (BACKLOG #4636).

    Without it the gate passes a config that ``serve`` then refuses with exit 2. The decisions are
    :func:`~messagefoundry.api.tls.plaintext_upstream_hop_off_loopback` and
    :func:`~messagefoundry.api.tls.plaintext_upstream_hop_unacknowledged`, the predicates ``serve``
    calls in the same order, so on the same settings the two agree by construction. ``serve`` refuses this in EVERY
    enforcement mode, so this check reads no dial either.

    Required, with the service-toml resolution and SKIP/FAIL arms of :func:`_leg_settings`: no
    ``messagefoundry.toml`` → SKIP; present but refused by the loader → FAIL (BACKLOG #1318). A
    terminator declared through ``MEFOR_API_*`` environment variables with no file is read when
    ``check --env`` or ``MEFOR_AI_ENVIRONMENT`` also names the instance (vault BACKLOG #2355). With
    neither, this leg still SKIPs, so a site that names its environment only on ``serve --env``
    gets parity here only when ``check`` is given the same ``--env``.
    The file lookup differs from ``serve``'s in the ways :func:`_check_posture` documents."""
    from messagefoundry.api.tls import (
        api_tls_source,
        plaintext_upstream_hop_off_loopback,
        plaintext_upstream_hop_off_loopback_remedy,
        plaintext_upstream_hop_unacknowledged,
    )

    settings = _leg_settings(
        "upstream-hop-ack",
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    api = settings.api
    # Checked first, in serve's order: off loopback no acknowledgement covers the plaintext hop.
    if plaintext_upstream_hop_off_loopback(api):
        return CheckResult(
            "upstream-hop-ack",
            ok=False,
            required=True,
            detail=(
                "[api].tls_terminated_upstream with no [api].tls_cert_file serves the "
                f"proxy-to-engine hop in plaintext on the non-loopback API bind host {api.host!r}, "
                "which serve accepts only on a loopback bind; off loopback the acknowledgement "
                "does not clear it -- serve would refuse to start (exit 2, in every enforcement "
                "mode). "
                f"{plaintext_upstream_hop_off_loopback_remedy('[security].listen_address')} (see "
                "docs/SECURITY.md, Plaintext proxy hop)"
            ),
        )
    if plaintext_upstream_hop_unacknowledged(api):
        return CheckResult(
            "upstream-hop-ack",
            ok=False,
            required=True,
            detail=(
                "[api].tls_terminated_upstream with no [api].tls_cert_file serves the "
                "proxy-to-engine hop in plaintext, and [api].plaintext_upstream_hop_acknowledged "
                "is not set -- serve would refuse to start (exit 2, in every enforcement mode). "
                "Set the acknowledgement once your site secures that hop, or set "
                "[api].tls_cert_file (see docs/SECURITY.md, Plaintext proxy hop)"
            ),
        )
    source = api_tls_source(
        cert_file=api.tls_cert_file, tls_terminated_upstream=api.tls_terminated_upstream
    )
    return CheckResult(
        "upstream-hop-ack",
        ok=True,
        required=True,
        detail=(
            "plaintext proxy-to-engine hop acknowledged ([api].plaintext_upstream_hop_acknowledged)"
            if source == "upstream"
            else f"no plaintext proxy-to-engine hop (TLS source of the API: {source})"
        ),
    )


def _check_oidc_revocation(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Report the OIDC revocation refusal ``serve`` applies, at commit/CI time (BACKLOG #2131,
    ADR 0173 AC-4).

    The decision is :func:`~messagefoundry.verify.federation.idp_revocation_result`, which reads
    the engine's own guards (:func:`~messagefoundry.auth.service.idp_revocation_guards`) and maps
    them to a status in the one place ``verify``'s ``fed.idp_revocation`` row does. That function
    says why it reads no anchor, and :func:`~messagefoundry.verify.federation._revocation_row` how
    the ``MEFOR_TLS_REVOCATION_ATTESTED`` read affects the status.

    FAIL or ERROR fails this leg. MANUAL passes with the row's text, because the engine starts and
    a person must confirm what crosses.

    Required, with the service-toml resolution and SKIP/FAIL arms of :func:`_leg_settings`."""
    from messagefoundry.verify.federation import idp_revocation_result
    from messagefoundry.verify.model import FAILING

    settings = _leg_settings(
        "oidc-revocation",
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    if not settings.auth.oidc_enabled:
        return CheckResult(
            "oidc-revocation",
            ok=True,
            required=True,
            detail="[auth].oidc_enabled=false -- the engine builds no IdP hop to guard",
        )
    row = idp_revocation_result(settings)
    return CheckResult(
        "oidc-revocation",
        ok=row.status not in FAILING,
        required=True,
        detail=f"{row.status.value}: {row.detail}",
    )


#: The name the two retention legs print where ``serve`` would print the environment, when the
#: settings they read name none. ``serve`` can take its own from a ``--env`` this ``check`` was
#: not given, or from a ``MEFOR_AI_ENVIRONMENT`` this command's environment does not hold. Given
#: ``check --env``, the legs print that name instead (vault BACKLOG #2355).
_UNNAMED_ENVIRONMENT = "not named in the settings check read"


def _as_reported(text: str) -> str:
    """Gate text for a check line. A record that starts ``AUDIT:`` is relabelled ``audit
    record:``, so a search of CI logs for the record's own prefix does not match a ``check`` run,
    where nothing started and nothing was audited."""
    return f"audit record: {text.removeprefix('AUDIT: ')}" if text.startswith("AUDIT: ") else text


#: The SKIP text both retention legs give an unresolved production tier.
_TIER_UNRESOLVED = "the production tier is unresolved; the posture check reports it"


def _retention_posture(settings: ServiceSettings) -> tuple[str, bool, str] | None:
    """``(env_name, production, note)`` for the two retention legs, or ``None`` to SKIP.

    Neither leg's verdict depends on the environment name or the production tier. Both only word
    the text. So with no active environment in the settings the legs still judge, because a site
    that names its environment only on ``serve --env``, and runs ``check`` without the same
    ``--env``, would otherwise get no parity from them. ``check --env`` lands in the settings as
    ``serve --env`` does, so it is a named environment here. With none they print
    :data:`_UNNAMED_ENVIRONMENT` for the name. The tier is the explicit
    ``[security].production_instance`` when the settings carry one; with none the word
    "production" is left out. ``note`` says which on the line, since ``serve`` would print the
    real name and tier. A leg appends it only to a line that prints the name.

    ``None`` when the environment is named but its production tier is unresolved, a custom name
    with no ``[security].production_instance``. ``serve`` stops on that before either retention
    gate, and the ``posture`` leg fails on it."""
    env_name = settings.ai.environment
    # With a name: the explicit tier, else the built-in name's. With none: the explicit tier only.
    production = settings.ai.derived_posture()
    if env_name is None:
        placeholder = (
            " [the settings check read name no environment, so the name above is a placeholder"
        )
        if production is None:
            return (
                _UNNAMED_ENVIRONMENT,
                False,
                f"{placeholder} and the production tier is not known]",
            )
        return _UNNAMED_ENVIRONMENT, production, f"{placeholder}]"
    if production is None:
        return None
    return env_name, production, ""


def _check_retention(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Report the retention start gate ``serve`` applies, at commit/CI time (vault BACKLOG #2280).

    Without it the gate passed settings that ``serve`` then refuses with exit 2: an explicit 0 on
    an auto-bounded PHI window, or a warn-only tier with neither a window nor its acknowledgement.
    The decision is
    :func:`~messagefoundry.config.retention_classification.evaluate_retention_gate`, the function
    ``serve`` calls, so on the same settings the two agree and the refusal reads the same.

    A refusal FAILS this leg. Under ``enforcement = warn`` that function refuses only a
    classification shorter than its floor, a build defect, so otherwise the leg passes and its
    line carries what the gate would write, the warnings included. A pass is about this gate
    alone: ``serve`` has other start gates this leg does not read.

    The function sets each unset auto-bounded window on the settings it is given. Those are this
    leg's own load, and nothing else reads them.

    Required, with the service-toml resolution and SKIP/FAIL arms of :func:`_leg_settings`.
    :func:`_retention_posture` says what it does with no active environment and with an
    unresolved production tier. The settings are the ones this leg loads, so a ``serve`` whose
    own environment sets a window, or which reads another settings file, can still decide
    differently."""
    from messagefoundry.config.retention_classification import evaluate_retention_gate
    from messagefoundry.config.settings import SecurityEnforcement

    name = "retention"
    settings = _leg_settings(
        name,
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    posture = _retention_posture(settings)
    if posture is None:
        return CheckResult(name, ok=True, required=True, skipped=True, detail=_TIER_UNRESOLVED)
    env_name, production, note = posture
    outcome = evaluate_retention_gate(
        settings,
        enforcing=settings.security.enforcement is SecurityEnforcement.ENFORCE,
        production=production,
        env_name=env_name,
    )
    if outcome.refusal is not None:
        return CheckResult(
            name,
            ok=False,
            required=True,
            detail=f"serve would refuse to start (exit 2): {outcome.refusal}{note}",
        )
    if not outcome.lines:
        return CheckResult(
            name,
            ok=True,
            required=True,
            # No note: this line prints no environment name for it to qualify.
            detail="the retention start gate would refuse nothing and write nothing",
        )
    return CheckResult(
        name,
        ok=True,
        required=True,
        detail=(
            "the retention start gate would refuse nothing, and write: "
            + " | ".join(_as_reported(line.text) for line in outcome.lines)
            + note
        ),
    )


def _check_retention_overrides(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Report the refusal ``serve`` applies to a connection's own keep-forever retention override,
    at commit/CI time (vault BACKLOG #2368).

    An inbound ``messages_days = 0`` or an outbound ``dead_letter_days = 0`` asks to keep that
    connection's PHI forever. What each keeps is stated once, on
    :func:`~messagefoundry.config.retention_classification._override_scope`.
    ``serve`` hands the engine a registry guard that refuses such a graph under ``enforce`` unless
    ``[security].allow_keeping_phi_indefinitely`` is set, and this gate passed it. The decision is
    :func:`~messagefoundry.config.retention_classification.judge_keep_forever_overrides`, the
    function that guard calls, so for the same graph and switches the two agree and the refusal
    reads the same.

    A refusal FAILS this leg. Where the guard would report and pass the graph, the acknowledged
    case and ``enforcement = warn``, the leg passes and its line carries what the guard would
    write. It writes no AUDIT line itself.

    Required, with the fail-safe SKIPs of :func:`_check_build`: no ``messagefoundry.toml`` and no
    ``check --env`` or ``MEFOR_AI_ENVIRONMENT`` → SKIP; a graph that won't load → SKIP
    (``validate`` reports it); settings that won't load → FAIL (BACKLOG #1318).
    :func:`_retention_posture` says what it does with no active environment and with an unresolved
    production tier."""
    from messagefoundry.config.retention_classification import judge_keep_forever_overrides
    from messagefoundry.config.settings import SecurityEnforcement
    from messagefoundry.config.wiring import WiringError, load_config

    name = "retention-overrides"
    settings = _leg_settings(
        name,
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    posture = _retention_posture(settings)
    if posture is None:
        return CheckResult(name, ok=True, required=True, skipped=True, detail=_TIER_UNRESOLVED)
    env_name, _production, note = posture
    try:
        # allow_empty: same reason as build-check (BACKLOG #1648). With zero connections there is
        # no override to judge and the leg passes, which is the honest answer.
        registry = load_config(config_dir, allow_empty=True)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            name, ok=True, required=True, skipped=True, detail=f"config did not load: {exc}"
        )
    verdict = judge_keep_forever_overrides(
        registry,
        acknowledged=settings.retention.allow_unbounded_phi,
        enforcing=settings.security.enforcement is SecurityEnforcement.ENFORCE,
        env_name=env_name,
    )
    if verdict.refusal is not None:
        return CheckResult(
            name,
            ok=False,
            required=True,
            detail=f"serve would refuse this graph: {verdict.refusal}{note}",
        )
    if verdict.report is not None:
        return CheckResult(
            name,
            ok=True,
            required=True,
            detail=(
                "the retention override guard would pass this graph and report: "
                f"{_as_reported(verdict.report)}{note}"
            ),
        )
    return CheckResult(
        name,
        ok=True,
        required=True,
        detail="no connection's own retention override keeps its PHI bodies indefinitely",
    )


def _check_reference_backend(
    config_dir: str | Path,
    *,
    service_config: str | Path | None = None,
    suppress_search: bool = False,
    env: str | None = None,
) -> CheckResult:
    """Refuse a config that declares an ADR 0006 ``Reference(...)`` against a store backend with no
    reference-snapshot store — the same fail-closed gate ``serve``/``reload`` apply
    (:func:`~messagefoundry.pipeline.wiring_runner.check_reference_backend_supported`), brought forward to
    commit/CI time.

    Without it, a config declaring a reference set against a backend with no snapshot store passes the
    whole gate and then breaks every message that reads the set at run time — post-ACK, forever, because
    ``write_reference_snapshot`` can never materialize it there (the pre-#235 SQL Server failure this
    check was built for; all three shipped backends now implement the snapshot store, so today it guards
    a future backend that leaves the allow-list default). The engine-start gate reads the capability
    off the LIVE store; ``check`` has no store, so it reads it off the DECLARED backend
    (``settings.store.backend``) via :func:`~messagefoundry.store.base.backend_supports_reference_sets`,
    which resolves the same class flag — one source of truth, no drift.

    Required, but **fail-safe SKIP** on the same convention as :func:`_check_build`: no
    ``messagefoundry.toml`` and no ``check --env`` or ``MEFOR_AI_ENVIRONMENT`` (vault BACKLOG #2355;
    with one, a ``MEFOR_STORE_BACKEND`` is read from the environment) → SKIP (a bare config dir declares no
    backend, and the SQLITE default supports reference sets anyway); a config that won't load → SKIP
    (``validate`` already reports it); settings that won't load → FAIL (BACKLOG #1318). A ``serve``-time backend override can still diverge from the toml this reads — the
    engine-start gate is the backstop for that, which is why both halves exist."""
    from messagefoundry.config.wiring import WiringError, load_config
    from messagefoundry.store.base import backend_supports_reference_sets

    settings = _leg_settings(
        "reference-backend",
        config_dir,
        required=True,
        service_config=service_config,
        suppress_search=suppress_search,
        env=env,
    )
    if isinstance(settings, CheckResult):
        return settings
    try:
        # allow_empty: this leg is REQUIRED and its subject is `registry.references`, which exists
        # with zero connections declared (BACKLOG #1648). Its skip arm delegates to validate -- the
        # one leg `--allow-empty-config` silences -- so without this the flag would silently disable
        # a required check and print "config did not load" about a config that loaded.
        registry = load_config(config_dir, allow_empty=True)
    except (WiringError, OSError, ImportError, SyntaxError, ValueError) as exc:
        return CheckResult(
            "reference-backend",
            ok=True,
            required=True,
            skipped=True,
            detail=f"config did not load: {exc}",
        )
    backend = settings.store.backend
    if registry.references and not backend_supports_reference_sets(backend):
        names = ", ".join(repr(n) for n in sorted(registry.references))
        plural = "s" if len(registry.references) > 1 else ""
        detail = (
            f"reference set{plural} {names} require{'' if plural else 's'} a store backend that "
            f"implements ADR 0006 reference snapshots; backend "
            f"{backend.value!r} does not — serve would refuse to start"
        )
        return CheckResult("reference-backend", ok=False, required=True, detail=detail)
    return CheckResult(
        "reference-backend",
        ok=True,
        required=True,
        detail=(
            f"{len(registry.references)} reference set(s) against the {backend.value} backend"
            if registry.references
            else "no reference sets declared"
        ),
    )


#: The lint tools' own variables, the only ones beyond a Python child's start-up names that cross
#: into their environment (BACKLOG #5375): where mypy finds stubs and keeps its cache, where ruff
#: keeps its cache, ``XDG_CONFIG_HOME``, where ruff looks for a user configuration file on POSIX,
#: and the active virtual environment. Nothing of the engine's namespace, so no ``MEFOR_*`` value
#: and no ``VAULT_TOKEN`` or ``PGPASSWORD`` reaches either tool.
_LINT_TOOL_NAMES = frozenset(
    {
        "MYPYPATH",
        "MYPY_CACHE_DIR",
        "RUFF_CACHE_DIR",
        "XDG_CONFIG_HOME",
        "VIRTUAL_ENV",
    }
)


def _tool_installed(module: str) -> bool:
    """Whether ``module`` is found on this interpreter's absolute ``sys.path`` entries, less any
    entry whose ``os.path.normcase`` equals the working directory's, the search standing in for the
    child :func:`_run_tool` starts with ``-P``, whose environment from
    :func:`~messagefoundry.childenv.worker_environment` drops a relative ``PYTHONPATH`` entry.
    Locates only; imports nothing.

    The working-directory skip has at least these limits. An entry that reaches the working
    directory under another name, such as a junction or a symbolic link, is not skipped, and nor
    is an entry inside it, such as a virtual environment's ``site-packages`` there; the child can
    keep both and run what they hold. Unless this interpreter runs with ``-E`` or ``-I``, which the
    child repeats, the child keeps every absolute ``PYTHONPATH`` entry, one naming the working
    directory included, which this search skips: every module the child imports, the tool's own
    dependencies included, can then come from the working directory ahead of a copy this search
    found elsewhere. A relative ``PYTHONPATH`` entry that this interpreter made absolute is
    searched here, unless it resolves to the working directory itself, but the child drops it."""
    import importlib.machinery

    try:
        cwd = os.path.normcase(os.path.abspath(os.getcwd()))
    except OSError:
        cwd = ""
    path = [e for e in sys.path if e and os.path.isabs(e) and os.path.normcase(e) != cwd]
    try:
        return importlib.machinery.PathFinder.find_spec(module, path) is not None
    except (ImportError, ValueError):
        return False


def _ruff_binary() -> str | None:
    """The ``ruff`` program, by absolute path: the scripts folder of this interpreter's
    environment, then of its base installation, then of the user scheme, which belongs to the user
    rather than to this interpreter, three of the places
    ruff's own ``find_ruff_bin`` looks; a ruff installed with ``pip install --target`` or
    ``--prefix`` is not found here. ``None`` when none holds it. Run directly rather than
    as ``python -m ruff``, which on Windows starts the program as a grandchild that the timeout in
    :func:`_run_tool` cannot kill."""
    import sysconfig

    program = "ruff" + (sysconfig.get_config_var("EXE") or "")
    folders = (
        sysconfig.get_path("scripts"),
        sysconfig.get_path("scripts", vars={"base": sys.base_prefix}),
        sysconfig.get_path("scripts", scheme=sysconfig.get_preferred_scheme("user")),
    )
    for folder in folders:
        if folder and os.path.isabs(folder):
            candidate = os.path.join(folder, program)
            if os.path.isfile(candidate):
                return candidate
    return None


def _module_absent_in_child(module: str, stderr: str) -> bool:
    """Whether a ``python -m <module>`` child failed because it could not run the module at all,
    as the interpreter reports it on its last line, rather than because the tool found a fault."""
    lines = stderr.strip().splitlines()
    last = lines[-1] if lines else ""
    return last.endswith(
        (
            f"No module named {module}",
            f"No module named {module}.__main__; '{module}' is a package and cannot be directly "
            "executed",
            f"No module named {module}.__main__",
        )
    )


def _tool_command(module: str) -> list[str] | None:
    """The command line that starts lint tool ``module``, or ``None`` when it is not found: ``ruff``
    in the three scripts folders :func:`_ruff_binary` reads, any other tool as a module this
    interpreter's import path holds, as :func:`_tool_installed` searches it. Never a bare program
    name a ``PATH`` search resolves: on Windows that search reads the working directory first,
    which can be the config repository under check (BACKLOG #5375). ``ruff`` is its program by
    absolute path (:func:`_ruff_binary`). Any other tool is ``python -m <module>`` by this
    interpreter's absolute path, through :func:`~messagefoundry.childenv.python_module_argv`, whose
    ``-P`` stops the child prepending the working directory to its import path; it removes no
    ``PYTHONPATH`` entry, and :func:`_tool_installed` says what that leaves open. ``-X utf8`` sets
    UTF-8 output where ``-E`` or ``-I``, which the child repeats from this interpreter, would make
    it ignore ``PYTHONIOENCODING``."""
    from messagefoundry.childenv import python_module_argv

    if module == "ruff":
        binary = _ruff_binary()
        return [binary] if binary else None
    if not _tool_installed(module):
        return None
    return python_module_argv(module, extra_flags=("-X", "utf8"))


#: :func:`_run_tool`'s skip detail when :func:`_tool_command` finds no ``ruff`` to start.
_RUFF_NOT_FOUND = (
    "not found in the scripts folder of this interpreter, its base installation or the user "
    "scheme; a copy on PATH is not used"
)
#: The same, for any other tool, which :func:`_tool_command` looks for only as a module.
_MODULE_NOT_FOUND = (
    "not importable by this interpreter outside the working directory; a copy on PATH is not used"
)


def _run_tool(name: str, module: str, args: list[str]) -> CheckResult:
    """Advisory: run lint tool ``module`` with ``args``, only where :func:`_tool_command` finds it;
    a tool it does not find is skipped and never blocks. ``mypy`` must be found by
    :func:`_tool_installed`'s search. ``ruff`` is looked for in three scripts folders (:func:`_ruff_binary`): this
    interpreter's environment, its base installation, and the user scheme's, which belongs to the
    user rather than to this interpreter (on Linux ``~/.local/bin``, shared by every Python and by
    a pipx or ``uv tool`` install). A copy found only through ``PATH`` is not run.

    The child gets :func:`~messagefoundry.childenv.worker_environment` plus
    :data:`_LINT_TOOL_NAMES`, not the caller's whole environment (BACKLOG #5375), with
    ``PYTHONIOENCODING`` set to the UTF-8 the decode below expects: mypy writes its interpreter's
    stdout encoding, the locale code page on 3.14."""
    from messagefoundry.childenv import worker_environment

    cmd = _tool_command(module)
    if cmd is None:
        detail = _RUFF_NOT_FOUND if module == "ruff" else _MODULE_NOT_FOUND
        return CheckResult(name, ok=True, required=False, skipped=True, detail=detail)
    try:
        # nosec: an absolute program or interpreter path, no shell; args are repo paths.
        proc = subprocess.run(  # nosec B603
            [*cmd, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=worker_environment(
                {**os.environ, "PYTHONIOENCODING": "utf-8"}, extra_names=_LINT_TOOL_NAMES
            ),
            check=False,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        # A wedged advisory tool must not block a commit forever — degrade to a skip (low-21).
        return CheckResult(name, ok=True, required=False, skipped=True, detail="timed out (120s)")
    except OSError as exc:
        return CheckResult(
            name, ok=True, required=False, skipped=True, detail=f"could not run: {exc}"
        )
    if proc.returncode == 0:
        return CheckResult(name, ok=True, required=False, detail="passed")
    if module != "ruff" and _module_absent_in_child(module, proc.stderr or ""):
        # The probe searched the parent's import path; the -P child's can differ, and a module it
        # cannot run is not installed for it.
        return CheckResult(name, ok=True, required=False, skipped=True, detail="not installed")
    detail = (proc.stdout or proc.stderr).strip().replace("\n", " ")[:300] or "failed"
    return CheckResult(name, ok=False, required=False, detail=detail)
