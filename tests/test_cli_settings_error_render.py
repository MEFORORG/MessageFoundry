# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""CLI arms that print a whole-file ``load_settings`` failure render it, never stringify it.

Vault BACKLOG #2760 (review findings H-3 and F-4). ``str(ValidationError)`` carries ``input_value=``
for each failing field, and for an ``after``-mode section validator that is the whole section's input
mapping, environment-supplied secrets included: a ``[store]`` missing ``server`` with
``MEFOR_STORE_PASSWORD`` set would print the store password. A scheduled ``backup`` or ``rotate-key``
writes its output to a job log, so on a first deployment that line would be persisted.

TWO LAYERS, AND THIS FILE HOLDS THE SECOND. Since BACKLOG #296 the settings models hide their own
input (``tests/test_settings_errors_echo_no_input.py``), so a real ``[store]`` failure no longer
carries the password even through ``str(exc)``. That is why the real-config leg below cannot fail on
its own and is not the control: it proves the output stays USEFUL. The leg that can fail patches
``load_settings`` to raise a ``ValidationError`` from a plain model that DOES carry the secret -- the
shape a section added later outside ``_InputHidingModel`` would raise -- and asserts its control
first: the planted secret is in ``str(exc)``. Each arm must then render it through
``settings_error_detail`` and print the field and message without the planted input, except the
``_NO_DETAIL_ARMS``, which print no text of the failure at all.

``_ARMS`` holds at least the operator commands vault BACKLOG #2760 moved onto the renderer and
the ones that already used it, except ``serve`` and ``supervise``, which start the engine. A new
CLI arm that loads the whole settings file belongs in it.

The URL refusal cases (vault BACKLOG #2850) go at the models instead of through an arm. Every arm
but the ``_NO_DETAIL_ARMS`` prints a validator's message as written, so a message that quotes
nothing is what they rest on.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from messagefoundry.__main__ import main
from messagefoundry.config import security_edit
from messagefoundry.config import settings as settings_module
from messagefoundry.config.settings import BackupSettings, DrSettings
from tests.test_cli_offline_resolution import _assert_prints_the_fixed_line
from tests.test_settings_errors_echo_no_input import _renderings

#: Synthetic, never a real credential, and deliberately low-entropy so the secret scanner does not
#: read it as one (no allowlist entry needed). Short, so pydantic's middle abbreviation of a long
#: input repr cannot hide it from the control.
_CANARY = "canary-canary-canary"
_MESSAGE = "postgres backend requires: server, database, username"
_FAILING_STORE = '[store]\nbackend = "postgres"\n'


def _leaky_error() -> ValidationError:
    """The failure a section outside ``_InputHidingModel`` would raise: input still attached."""
    return ValidationError.from_exception_data(
        "ServiceSettings",
        [
            {
                "type": "value_error",
                "loc": ("store",),
                "input": {"backend": "postgres", "password": _CANARY},
                "ctx": {"error": ValueError(_MESSAGE)},
            }
        ],
    )


def _archive(tmp: Path) -> str:
    # restore-verify checks the archive exists before it loads settings.
    path = tmp / "x.mfbak"
    path.write_bytes(b"not an archive")
    return str(path)


#: (id, argv builder). Each argv names the settings file at ``cfg``; ``tmp`` is a scratch directory.
_ARMS: list[tuple[str, Callable[[Path, Path], list[str]]]] = [
    ("cert-inventory", lambda cfg, tmp: ["cert", "inventory", "--service-config", str(cfg)]),
    (
        "admin-unlock",
        lambda cfg, tmp: ["admin-unlock", "--username", "a", "--service-config", str(cfg)],
    ),
    (
        "admin-set-notify-email",
        lambda cfg, tmp: [
            "admin-set-notify-email",
            "--username",
            "a",
            "--email",
            "a@example.test",
            "--service-config",
            str(cfg),
        ],
    ),
    (
        "provision-admin",
        lambda cfg, tmp: [
            "provision-admin",
            "--username",
            "a",
            "--email",
            "ops@example.invalid",
            "--service-config",
            str(cfg),
        ],
    ),
    ("rotate-key", lambda cfg, tmp: ["rotate-key", "--service-config", str(cfg)]),
    ("audit-verify", lambda cfg, tmp: ["audit-verify", "--service-config", str(cfg)]),
    ("audit-anchor", lambda cfg, tmp: ["audit-anchor", "--service-config", str(cfg)]),
    ("ai-policy", lambda cfg, tmp: ["ai-policy", "--service-config", str(cfg)]),
    ("cluster-vip", lambda cfg, tmp: ["cluster-vip", "--service-config", str(cfg)]),
    (
        "backup",
        lambda cfg, tmp: ["backup", "--service-config", str(cfg), "--destination", str(tmp / "b")],
    ),
    (
        "restore-verify",
        lambda cfg, tmp: ["restore-verify", _archive(tmp), "--service-config", str(cfg)],
    ),
    ("cipher-audit", lambda cfg, tmp: ["cipher-audit", "--service-config", str(cfg)]),
    (
        "restore",
        lambda cfg, tmp: [
            "restore",
            _archive(tmp),
            "--to",
            str(tmp / "restored.db"),
            "--service-config",
            str(cfg),
        ],
    ),
    (
        "connection-upsert",
        lambda cfg, tmp: [
            "connection",
            "upsert",
            "--config",
            str(tmp),
            "--service-config",
            str(cfg),
            "--data",
            '{"name": "IB_X", "direction": "inbound", "type": "mllp"}',
        ],
    ),
    (
        "support-bundle",
        lambda cfg, tmp: [
            "support-bundle",
            "--config",
            str(tmp),
            "--service-config",
            str(cfg),
            "--out",
            str(tmp / "bundle.zip"),
        ],
    ),
    (
        "security-set",
        lambda cfg, tmp: [
            "security",
            "set",
            "--service-config",
            str(cfg),
            "--data",
            '{"require_mfa": true}',
        ],
    ),
    (
        # Exits 0: a file that will not load makes the report partial, and the reason says why
        # (vault BACKLOG #2600).
        "security-show",
        lambda cfg, tmp: ["security", "show", "--service-config", str(cfg), "--json"],
    ),
    (
        "alert-add",
        lambda cfg, tmp: [
            "alert",
            "add",
            "--service-config",
            str(cfg),
            "--data",
            '{"event_type": "connection_stopped"}',
        ],
    ),
    (
        "alert-remove",
        lambda cfg, tmp: ["alert", "remove", "--service-config", str(cfg), "--index", "0"],
    ),
    # validate, graph and dryrun load the settings only under --env (vault BACKLOG #5554).
    ("validate-env", lambda cfg, tmp: _offline_env_arm("validate", cfg, tmp)),
    ("graph-env", lambda cfg, tmp: _offline_env_arm("graph", cfg, tmp)),
    ("dryrun-env", lambda cfg, tmp: _offline_env_arm("dryrun", cfg, tmp)),
]


def _offline_env_arm(command: str, cfg: Path, tmp: Path) -> list[str]:
    argv = [command, "--config", str(tmp), "--service-config", str(cfg), "--env", "prod", "--json"]
    if command == "dryrun":
        msg = tmp / "adt.hl7"
        msg.write_text("MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\r", encoding="utf-8")
        argv += ["--messages", str(msg)]
    return argv


#: The file each arm starts from. ``alert remove`` needs a rule to remove before it reloads.
_STARTING_FILE = {"alert-remove": '[[alerts.rules]]\nevent_type = "connection_stopped"\n'}

#: The arms whose load is the post-write check of an edit, which must also roll the edit back.
_EDIT_ARMS = {"security-set", "alert-add", "alert-remove"}

#: The arms a load failure does not fail. ``support-bundle`` reports it as a warning, and
#: ``security show`` as a partial report with its reason. ``graph`` lists it under
#: ``env_problems`` beside the graph.
_EXIT_0_ARMS = {"support-bundle", "security-show", "graph-env"}

#: The arms that print a fixed line in place of the failure, because they printed no settings
#: failure before vault BACKLOG #5554. ``_names_the_reason`` checks that line and that the
#: message is absent.
_NO_DETAIL_ARMS = {"validate-env", "graph-env", "dryrun-env"}


def _names_the_reason(arm: str, out: str, message: str) -> bool:
    if arm in _NO_DETAIL_ARMS:
        _assert_prints_the_fixed_line(arm.removesuffix("-env"), out)
        return message not in out
    return _FIELD in out and message in out


#: How ``settings_error_detail`` names the failing section. Pydantic's own text puts the location on
#: a line of its own, and a bare ``store`` would also match a temporary path.
_FIELD = "store: "


def _run(
    arm: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    body: str,
) -> tuple[int, str, Path, str]:
    argv_for = dict(_ARMS)[arm]
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text(body, encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    code = main(argv_for(cfg, work))
    captured = capsys.readouterr()
    return code, captured.out + captured.err, cfg, body


def _patch_leaky_load(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []

    def leaky(*_args: Any, **_kwargs: Any) -> Any:
        calls.append(1)
        raise _leaky_error()

    # Every arm imports load_settings from the settings module at call time, so the patch reaches it.
    monkeypatch.setattr(settings_module, "load_settings", leaky)
    return calls


def test_the_planted_secret_is_in_the_raw_rendering() -> None:
    """The control: ``str`` of the patched failure DOES carry the secret, so the sweep can fail."""
    exc = _leaky_error()
    assert _CANARY in str(exc)
    assert _CANARY not in settings_module.settings_error_detail(exc)


@pytest.mark.parametrize("arm", [arm for arm, _ in _ARMS])
def test_an_arm_renders_a_load_failure_without_its_input(
    arm: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _patch_leaky_load(monkeypatch)
    code, out, cfg, body = _run(arm, tmp_path, capsys, _STARTING_FILE.get(arm, ""))

    assert calls, f"{arm} never reached load_settings, so this case proves nothing"
    assert _CANARY not in out, f"{arm} printed the input of a settings load failure: {out!r}"
    # Useful, not just quiet: the section and the reason are still named, except by the
    # _NO_DETAIL_ARMS, which print their fixed line and no reason.
    assert _names_the_reason(arm, out, _MESSAGE), out
    assert (code == 0) is (arm in _EXIT_0_ARMS), (arm, code)
    if arm in _EDIT_ARMS:
        # The post-write check refused, and the edit was rolled back. `security set` reports its
        # loosenings from the load that check made, so no other load ran to refuse it first.
        assert "the edit was not saved" in out, out
        assert cfg.read_text(encoding="utf-8") == body


@pytest.mark.parametrize("arm", [arm for arm, _ in _ARMS])
def test_a_real_store_failure_names_the_field_and_never_the_env_secret(
    arm: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The unpatched load: the env-supplied password is in the refused ``[store]`` input."""
    monkeypatch.setenv("MEFOR_STORE_PASSWORD", _CANARY)
    assert settings_module._env_overrides({"MEFOR_STORE_PASSWORD": _CANARY})["store"] == {
        "password": _CANARY
    }
    body = _FAILING_STORE + _STARTING_FILE.get(arm, "")
    code, out, cfg, _ = _run(arm, tmp_path, capsys, body)

    assert _CANARY not in out, f"{arm} printed an env-supplied secret: {out!r}"
    assert _names_the_reason(arm, out, "server, database, username"), out
    assert "input_value" not in out and "errors.pydantic.dev" not in out, out
    if arm not in _EXIT_0_ARMS:
        assert code != 0
    if arm in _EDIT_ARMS:
        assert "the edit was not saved" in out, out
        assert cfg.read_text(encoding="utf-8") == body


def test_a_json_caller_still_gets_a_json_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``backup --json`` is what a scheduler parses; the rendered failure is its ``error``."""
    _patch_leaky_load(monkeypatch)
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text("", encoding="utf-8")
    code = main(["backup", "--service-config", str(cfg), "--destination", str(tmp_path), "--json"])
    out = capsys.readouterr().out
    assert code != 0
    error = str(json.loads(out)["error"])
    assert _CANARY not in error and _MESSAGE in error


#: The path settings held to a refusal that quotes nothing: (model, field). Vault BACKLOG #2850.
_PATH_FIELDS: list[tuple[type[BaseModel], str]] = [
    (BackupSettings, "destination"),
    (DrSettings, "seed_archive"),
    (DrSettings, "seed_dir"),
    (DrSettings, "restore_token"),
]
_each_path_field = pytest.mark.parametrize(
    ("model", "field"), _PATH_FIELDS, ids=[field for _, field in _PATH_FIELDS]
)

#: Each value the URL refusal takes, with the canary where a URL can hold it. The last two put it in
#: front of ``://``, where the refusal's detector matches it as a scheme, lowered: a test that plants
#: it only in the userinfo or the query cannot tell quoting the scheme from quoting nothing.
_CREDENTIAL_URLS = {
    "userinfo": f"s3://key:{_CANARY}@bucket/x",
    "signed-query": f"https://acct.blob.example/c?sig={_CANARY}",
    "scheme-past-the-old-fixed-list": f"sftp://user:{_CANARY}@host/seed?sig={_CANARY}",
    "before-the-separator": f"{_CANARY}://u@h",
    "before-the-separator-upper-case": f"{_CANARY.upper()}://u@h",
    # Shapes the scheme test misses, refused by the positive path check (BACKLOG #5110).
    "one-letter-scheme": f"x://u:{_CANARY}@h/x",
    "one-letter-scheme-token": f"x://{_CANARY}@h/x",
    "colon-in-scheme": f"KEY:{_CANARY}://host/x",
    "scheme-only": f"s3:bucket?sig={_CANARY}",
    "digit-first-scheme": f"1s://user:{_CANARY}@host/seed",
    "query-after-a-drive": f"C:/c?sig={_CANARY}",
    "one-letter-scheme-three-slashes": f"x:///{_CANARY}@h/x",
    "nul-in-a-drive-path": f"D:/b\x00{_CANARY}",
}


def _refused(model: type[BaseModel], field: str, value: str) -> ValidationError:
    """The refusal of ``value`` in ``field``, at the model, past ``load_settings`` and the CLI."""
    with pytest.raises(ValidationError) as caught:
        model(**{field: value})
    return caught.value


def _assert_quotes_no_canary(exc: ValidationError, field: str, expected: str) -> None:
    """``expected`` is the refusal that fired, the only one, on ``field``: a case that stopped at
    another validator proves nothing about this one. Then the canary is on no surface, compared
    lower-cased because the detector lowers what it matches."""
    errors = exc.errors()
    assert [err["loc"] for err in errors] == [(field,)]
    assert expected in errors[0]["msg"], errors
    assert expected in settings_module.settings_error_detail(exc)
    for text in _renderings(exc):
        assert _CANARY not in text.lower(), text


@_each_path_field
@pytest.mark.parametrize("value", _CREDENTIAL_URLS.values(), ids=_CREDENTIAL_URLS)
def test_a_url_refusal_quotes_no_part_of_the_value(
    model: type[BaseModel], field: str, value: str
) -> None:
    """Vault BACKLOG #2850. ``settings_error_detail`` prints a validator's message as written, so a
    refusal names the setting and the value is in none of the message, ``str(exc)`` or
    ``exc.errors()``."""
    _assert_quotes_no_canary(
        _refused(model, field, value), field, f".{field} must be a LOCAL or UNC path, not a URL"
    )


@_each_path_field
def test_a_url_refusal_is_the_same_text_whatever_the_url(
    model: type[BaseModel], field: str
) -> None:
    """The canary is one token. One fixed message per field holds the refusal to quoting nothing of
    any value, whatever part of it a later edit would pick."""
    details = {
        settings_module.settings_error_detail(_refused(model, field, value))
        for value in _CREDENTIAL_URLS.values()
    }
    assert len(details) == 1, details


def test_a_seed_dir_refused_as_not_absolute_quotes_no_part_of_the_value() -> None:
    """``seed_dir``'s second refusal. A relative value with no ``:`` passes the path-shape refusal
    and reaches ``_seed_dir_absolute``; one holding a ``:`` past a drive letter is refused first
    since BACKLOG #5110."""
    exc = _refused(DrSettings, "seed_dir", f"{_CANARY}@host/seed")
    _assert_quotes_no_canary(exc, "seed_dir", "[dr].seed_dir must be an absolute path, or omitted")


@pytest.mark.parametrize("existed", [True, False], ids=["file-existed", "file-created"])
def test_security_edit_rolls_back_when_the_callback_refuses_in_its_own_type(
    tmp_path: Path, existed: bool
) -> None:
    """A callback that raises ``SecurityEditError`` -- what the CLI's rendering callback now raises --
    still rolls the write back. It used to be re-raised before the rollback, leaving the refused
    text on disk."""
    path = tmp_path / "messagefoundry.toml"
    original = "# keep me\n[security]\nrequire_mfa = false\n"
    if existed:
        path.write_text(original, encoding="utf-8")

    def refuse(_: Path) -> None:
        raise security_edit.SecurityEditError("refused by the callback")

    with pytest.raises(security_edit.SecurityEditError, match="refused by the callback"):
        security_edit.set_security(
            path, {"require_mfa": True}, validate=refuse, check_resets=lambda _k: None
        )
    if existed:
        assert path.read_text(encoding="utf-8") == original
    else:
        assert not path.exists()


#: The commands whose settings refusal is "could not start", exit 2. `audit-verify` and
#: `audit-anchor` have the same case in `tests/test_audit_integrity.py`'s `_BAD_SETTINGS`.
_DIRECTORY_ARMS = [
    ["rotate-key"],
    ["admin-unlock", "--username", "a", "--json"],
    ["admin-set-notify-email", "--username", "a", "--email", "a@example.org", "--json"],
    ["admin-reset-totp", "--username", "a", "--json"],
    # BACKLOG #2337: the transit-bound commands share the admin commands' host gate.
    ["store", "attest-transit-bound", "--reason", "r", "--json"],
    ["store", "withdraw-transit-bound", "--json"],
]


@pytest.mark.parametrize(
    "argv",
    _DIRECTORY_ARMS,
    ids=[argv[1] if argv[0] == "store" else argv[0] for argv in _DIRECTORY_ARMS],
)
def test_a_directory_named_as_the_service_config_exits_2(
    argv: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #3110, item 4. A directory named as ``--service-config`` passes the load's
    existence check and raises an ``OSError`` at the open, which ``_load_service_settings`` catches
    (#2760). These commands then exit 2, could not start, with one rendered line. ``rotate-key``
    exited 1 at the dispatch floor before #2760, and the admin commands' shared host gate exited 1,
    the code they give a refusal about the account. ``store attest-transit-bound`` and
    ``withdraw-transit-bound`` share that gate (BACKLOG #2337), so they are two arms here too."""
    code = main([*argv, "--service-config", str(tmp_path), "--db", str(tmp_path / "x.db")])
    captured = capsys.readouterr()
    assert code == 2, (captured.out, captured.err)
    if "--json" in argv:
        assert "error" in json.loads(captured.out), captured.out
    else:
        assert captured.err.startswith("error: "), captured.err
    assert "Traceback" not in captured.out + captured.err


def test_support_bundle_refuses_an_explicit_settings_path_it_cannot_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A directory named as ``--service-config`` is a user error like a missing file, not a warning
    beside an incomplete bundle that exits 0."""
    code = main(
        [
            "support-bundle",
            "--config",
            str(tmp_path),
            "--service-config",
            str(tmp_path),
            "--out",
            str(tmp_path / "bundle.zip"),
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "cannot read --service-config" in err
    assert not (tmp_path / "bundle.zip").exists()
