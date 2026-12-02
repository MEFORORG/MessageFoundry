# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Service settings: TOML + env + CLI loading with CLI > env > file > default precedence."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from messagefoundry.config.settings import (
    _DEFAULT_FILE,
    ApiSettings,
    AuthSettings,
    ClusterSettings,
    DeliverySettings,
    DrSettings,
    ServiceSettings,
    SqlAuth,
    SqliteSync,
    StoreBackend,
    _section_models,
    load_settings,
)
from messagefoundry.store.base import pool_over_provisioned_warning, warm_pool_target


def _write(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def test_defaults_when_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # no ./messagefoundry.toml here
    s = load_settings(environ={})
    assert s.store.backend is StoreBackend.SQLITE
    assert s.store.path == "messagefoundry.db"
    assert s.store.synchronous is SqliteSync.NORMAL
    assert s.api.host == "127.0.0.1" and s.api.port == 8765
    assert s.logging.level == "INFO"


def test_file_is_loaded(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\npath = "x.db"\nsynchronous = "full"\n[api]\nport = 9000\n[logging]\nlevel = "warning"\n',
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.store.path == "x.db" and s.store.synchronous is SqliteSync.FULL
    assert s.api.port == 9000
    assert s.logging.level == "WARNING"  # normalized to upper-case


def test_default_file_used_when_present(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    _write(tmp_path / "messagefoundry.toml", "[api]\nport = 7000\n")
    s = load_settings(environ={})  # config_path=None -> picks up ./messagefoundry.toml
    assert s.api.port == 7000


def test_env_overrides_file(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\npath = "file.db"\n[api]\nport = 1\n')
    s = load_settings(
        config_path=cfg,
        environ={"MEFOR_STORE_PATH": "env.db", "MEFOR_API_PORT": "2"},
    )
    assert s.store.path == "env.db"  # env wins over file
    assert s.api.port == 2  # string env value coerced to int


def test_config_reload_roots_from_env_splits_on_pathsep(tmp_path: Path) -> None:
    # low-12: the only list-typed setting must be settable via env; a single string is split on the
    # platform path separator into the list.
    roots = os.pathsep.join(["/srv/staging", "/srv/ide"])
    s = load_settings(environ={"MEFOR_API_CONFIG_RELOAD_ROOTS": roots})
    assert s.api.config_reload_roots == ["/srv/staging", "/srv/ide"]


def test_tls_client_cert_files_from_env_splits_on_pathsep() -> None:
    # ASVS 6.4.5: a PEM-path list, so it must be env-settable like every other [api] list setting —
    # it shipped as the ONE list field left out of the splitter.
    files = os.pathsep.join(["/certs/acme/client.pem", "/certs/globex/client.pem"])
    s = load_settings(environ={"MEFOR_API_TLS_CLIENT_CERT_FILES": files})
    assert s.api.tls_client_cert_files == ["/certs/acme/client.pem", "/certs/globex/client.pem"]


def test_trusted_proxies_host_bits_entry_is_refused_from_the_file(tmp_path: Path) -> None:
    """BACKLOG #2488: the TOML form. uvicorn would read ``10.0.0.1/24`` as a literal that matches
    no peer, so the load refuses it. It names the single address, then the network it spans."""
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[api]\ntls_terminated_upstream = true\ntrusted_proxies = ["10.0.0.1/24"]\n',
    )
    with pytest.raises(ValidationError, match=re.escape("'10.0.0.1/24' has host bits set")) as exc:
        load_settings(config_path=cfg, environ={})
    assert "'10.0.0.0/24'" in str(exc.value) and "'10.0.0.1'" in str(exc.value)


def test_trusted_proxies_host_bits_entry_is_refused_from_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2488: the env form. ``MEFOR_API_TRUSTED_PROXIES`` is split on commas before the
    validator runs, so each split entry meets the same strict parse."""
    monkeypatch.chdir(tmp_path)  # no ./messagefoundry.toml here
    env = {"MEFOR_API_TLS_TERMINATED_UPSTREAM": "true"}
    refused = "10.0.0.7,10.0.0.1/24"
    with pytest.raises(ValidationError, match=re.escape("'10.0.0.1/24' has host bits set")):
        load_settings(environ={**env, "MEFOR_API_TRUSTED_PROXIES": refused})
    # Control: the network it meant loads through the same path.
    accepted = "10.0.0.7, 10.0.0.0/24"
    s = load_settings(environ={**env, "MEFOR_API_TRUSTED_PROXIES": accepted})
    assert s.api.trusted_proxies == ["10.0.0.7", "10.0.0.0/24"]


def test_trusted_proxies_and_ws_origins_from_env_keep_their_colons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3042: both lists were split on ``os.pathsep``, which is ``:`` on POSIX, so an IPv6
    proxy entry and an origin with a port came apart there. They split on commas now, as
    ``MEFOR_SECURITY_ALLOWED_CLIENT_NETWORKS`` does, on every platform.

    Mutation: put the two keys back on ``_split_roots``. Red on Linux: the IPv6 entry is shredded
    into pieces the strict parse refuses; on Windows, the whole string is one entry."""
    monkeypatch.chdir(tmp_path)  # no ./messagefoundry.toml here
    s = load_settings(
        environ={
            "MEFOR_API_TLS_TERMINATED_UPSTREAM": "true",
            "MEFOR_API_TRUSTED_PROXIES": "fd00::7, 10.0.0.7,fe80::/64",
            "MEFOR_API_WS_ALLOWED_ORIGINS": "https://ops.example.test:8443,https://b.example.test",
        }
    )
    assert s.api.trusted_proxies == ["fd00::7", "10.0.0.7", "fe80::/64"]
    assert s.api.ws_allowed_origins == ["https://ops.example.test:8443", "https://b.example.test"]


def test_ws_allowed_origins_semicolon_list_is_refused_from_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3764 item 2: an old ``;``-joined value loaded as ONE origin, which no ``Origin``
    header equals, so a client it meant to allow was refused with nothing naming why. It now
    refuses at load, naming the comma-separated form. Red before: it loaded as one entry."""
    monkeypatch.chdir(tmp_path)
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[api]\nws_allowed_origins = ["https://a.example.test;https://b.example.test"]\n',
    )
    with pytest.raises(ValidationError, match="comma-separated") as exc:
        load_settings(config_path=cfg, environ={})
    assert "entry 1 (the env form skips empty fields) holds a ';'" in str(exc.value)


def test_ws_allowed_origins_semicolon_list_is_refused_from_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3764 item 2: the env form is split on commas first, so a ``;`` survives into one
    entry and meets the same refusal."""
    monkeypatch.chdir(tmp_path)
    env = {"MEFOR_API_WS_ALLOWED_ORIGINS": "https://a.example.test;https://b.example.test"}
    with pytest.raises(ValidationError, match="comma-separated"):
        load_settings(environ=env)


@pytest.mark.parametrize(
    "entry",
    [
        "not an origin",
        "*",
        "null",
        "",
        "a.example.test",
        "ws://a.example.test",
        "file:///etc",
        "https://a.example.test/console",
        "https://a.example.test?",
        "https://a.example.test#top",
        "https://a.example.test:99999",
        "https://a.example.test:port",
        "https://a.example.test:\u0664\u0664\u0663",
        "https://[fd00::7",
        "https://[v1.x]",
        "https://[fe80::1%25eth0]",
        "https://b\u00fccher.example.test",
        "https://a.example.test/\u00fc",
        "https://a.example.test,https://b.example.test",
        "\x01https://a.example.test",
        # A host a browser forbids, decodes or rewrites, so its Origin is another string.
        "https://%41.example.test",
        "https://a.example.test\\",
        "https://a<b.example.test",
        "https://127.1",
        "https://0x7f.0.0.1",
        "https://010.0.0.1",
        "https://127.0.0.1.",
        "https://a.example.test:0",
        "https://a.example.test/?access_token=SENTINEL-not-a-real-token",
    ],
)
def test_ws_allowed_origins_refuses_a_non_origin(entry: str) -> None:
    """BACKLOG #3764 item 2: an entry no ``Origin`` header can equal loaded and matched nothing.
    Each is refused by position with the accepted form, and never quoted, since a pasted URL can
    carry a credential and the message reaches the log. A list carries no wildcard, so ``*`` and
    ``null`` are refused too (``null`` is what every sandboxed page sends)."""
    with pytest.raises(ValidationError, match=r"scheme://host\[:port\]") as exc:
        ApiSettings.model_validate({"ws_allowed_origins": ["https://ok.example.test", entry]})
    assert "[api].ws_allowed_origins entry 2 " in str(exc.value)
    if entry:
        assert repr(entry) not in str(exc.value)


def test_ws_allowed_origins_ipv4_hint_covers_an_out_of_range_part() -> None:
    """BACKLOG #3764 item 2: 256.1.1.1 is no address at all, so the hint cannot say a browser
    rewrites it; it names the range instead."""
    with pytest.raises(ValidationError, match="four decimal parts from 0 to 255"):
        ApiSettings.model_validate({"ws_allowed_origins": ["https://256.1.1.1"]})


def test_ws_allowed_origins_position_says_the_env_form_skips_empty_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3764 item 2: the env split drops an empty or blank field, so the position says so;
    here the bad entry is the fourth field but the second entry. The file form keeps an empty
    string, which is refused at its own index."""
    monkeypatch.chdir(tmp_path)
    env = {
        "MEFOR_API_WS_ALLOWED_ORIGINS": "https://ok.example.test,, ,https://ops.example.test:443"
    }
    skips = "(the env form skips empty fields)"
    with pytest.raises(ValidationError, match=re.escape(f"entry 2 {skips}")):
        load_settings(environ=env)
    file_form = {"ws_allowed_origins": ["https://ok.example.test", "", "https://b.example.test"]}
    with pytest.raises(ValidationError, match=re.escape(f"entry 2 {skips} is not a bare origin")):
        ApiSettings.model_validate(file_form)


def test_ws_allowed_origins_refuses_userinfo_without_quoting_it() -> None:
    """BACKLOG #3764 item 2: userinfo is refused, and the refusal never echoes the entry, since a
    load error reaches stderr and the service log and the userinfo can carry a password."""
    secret = "SENTINEL-not-a-real-password"
    entry = f"https://svc:{secret}@ops.example.test"
    with pytest.raises(ValidationError, match="userinfo") as exc:
        ApiSettings.model_validate({"ws_allowed_origins": [entry]})
    assert secret not in str(exc.value)


@pytest.mark.parametrize(
    "entry",
    [
        "https://ops.example.test",
        "https://ops.example.test:8443",
        "http://127.0.0.1:8765",
        "https://[fd00::7]:8443",
        "https://[::ffff:7f00:1]",
    ],
)
def test_ws_allowed_origins_loads_an_origin_as_written(entry: str) -> None:
    """BACKLOG #3764 item 2: an entry spelled as an ``Origin`` header carries it loads unchanged,
    the env form included."""
    assert ApiSettings.model_validate({"ws_allowed_origins": [entry]}).ws_allowed_origins == [entry]
    assert ApiSettings.model_validate({"ws_allowed_origins": entry}).ws_allowed_origins == [entry]


@pytest.mark.parametrize(
    ("entry", "canonical"),
    [
        ("HTTPS://Ops.Example.TEST", "https://ops.example.test"),
        ("https://ops.example.test/", "https://ops.example.test"),
        ("https://ops.example.test:443", "https://ops.example.test"),
        ("http://ops.example.test:80", "http://ops.example.test"),
        ("https://ops.example.test:", "https://ops.example.test"),
        ("https://[FD00:0:0::7]", "https://[fd00::7]"),
        # A browser writes an IPv4-mapped address in hex; IPv6Address.compressed writes it dotted.
        ("https://[::ffff:127.0.0.1]", "https://[::ffff:7f00:1]"),
        ("https://[1:0:0:2:0:0:0:3]", "https://[1:0:0:2::3]"),
    ],
)
def test_ws_allowed_origins_refuses_another_spelling_naming_the_origin(
    entry: str, canonical: str
) -> None:
    """BACKLOG #3764 item 2: a real origin in another spelling loaded as written and matched no
    handshake, since the check is exact. It is refused with the spelling to list, rather than
    rewritten, so what the file says is what matches."""
    with pytest.raises(ValidationError, match=re.escape(f"list {canonical!r}")):
        ApiSettings.model_validate({"ws_allowed_origins": [entry]})


def test_ws_allowed_origins_listed_origin_passes_the_handshake_origin_check() -> None:
    """BACKLOG #3764 item 2: the spelling a refusal names is the one the handshake's own Origin
    check admits, fed the header a browser sends at ``https://[::ffff:127.0.0.1]:8443`` (the
    WHATWG serializer writes the mapped address in hex). This is the Origin check alone: on the
    header path a browser still needs a bearer token, which it cannot send."""
    from types import SimpleNamespace

    from starlette.websockets import WebSocket

    from messagefoundry.api.security import _ws_origin_allowed

    with pytest.raises(ValidationError, match=r"list '(https://\[::ffff:7f00:1\]:8443)'") as exc:
        ApiSettings.model_validate({"ws_allowed_origins": ["https://[::ffff:127.0.0.1]:8443"]})
    named = re.search(r"list '([^']+)'", str(exc.value))
    assert named is not None
    allowed = tuple(
        ApiSettings.model_validate({"ws_allowed_origins": [named[1]]}).ws_allowed_origins
    )

    async def _never(*_args: Any) -> Any:
        raise AssertionError("the origin check never touches the socket")

    scope = {
        "type": "websocket",
        "headers": [(b"origin", b"https://[::ffff:7f00:1]:8443")],
        "app": SimpleNamespace(state=SimpleNamespace(ws_allowed_origins=allowed)),
    }
    assert _ws_origin_allowed(WebSocket(scope, receive=_never, send=_never)) is True


def test_sandbox_mode_is_settable_by_env(tmp_path: Path) -> None:
    """BACKLOG #1365: ``[sandbox]`` was missing from ``_SECTIONS``, so ``MEFOR_SANDBOX_MODE`` parsed to
    a section that did not exist and was DROPPED. The identical key in the config FILE worked, so an
    operator setting it by environment got in-process execution with nothing saying otherwise -- ADR
    0087 isolation (ASVS 15.2.5) silently reporting itself on.

    ASSERTS THE VALUE CHANGED, NOT THAT IT EQUALS A LITERAL. An assertion against a fixed expected
    value passes whenever that value happens to be the default, which is precisely the arm that cannot
    tell "applied" from "dropped" -- the first version of this check picked a field already holding the
    value it set and proved nothing.
    """
    cfg = _write(tmp_path / "messagefoundry.toml", '[ai]\nenvironment = "dev"\n')
    base = load_settings(config_path=cfg, environ={})
    other = "subprocess" if base.sandbox.mode == "off" else "off"
    assert other != base.sandbox.mode  # the arm is only meaningful if it flips

    s = load_settings(config_path=cfg, environ={"MEFOR_SANDBOX_MODE": other})
    assert s.sandbox.mode == other
    assert s.sandbox.mode != base.sandbox.mode


def test_an_unrecognised_sandbox_mode_is_refused_rather_than_defaulting(tmp_path: Path) -> None:
    """A typo must fail closed. Before #1365 the whole variable was dropped, so a garbage value was
    accepted in silence; once the section resolves, the ``Literal`` rejects it and names the choices."""
    cfg = _write(tmp_path / "messagefoundry.toml", '[ai]\nenvironment = "dev"\n')
    with pytest.raises(ValidationError, match="subprocess"):
        load_settings(config_path=cfg, environ={"MEFOR_SANDBOX_MODE": "nonsense-value"})


def test_every_section_model_is_env_overridable_or_documented_as_not(tmp_path: Path) -> None:
    """THE GUARD THAT WOULD HAVE CAUGHT #1365, AND WILL CATCH THE NEXT ONE.

    A section absent from ``_SECTIONS`` cannot be set from the environment: ``_env_overrides`` drops
    the variable and returns normally. When #1365 was fixed nothing reported that. Since vault
    BACKLOG #2600 the load refuses a variable aimed at a modelled section with no env layer
    (``_reject_unknown_env_keys``), so the operator is told, but the section is still unreachable
    by environment. Only a comparison against the section models makes that visible ahead of time,
    which is why this is a set difference rather than a test of any one key.

    Each exclusion carries its reason. Adding a new settings section without deciding this question
    reds here instead of shipping a switch the environment cannot reach.
    """
    from messagefoundry.config.settings import _ENV_PREFIX, _SECTIONS, _section_models

    # Sections deliberately NOT reachable by ``MEFOR_*`` today, each with the reason it is not a bug
    # this test should hide.
    known_absent = {
        # UNREACHABLE BY CONSTRUCTION, not merely unlisted. `_env_overrides` partitions on the FIRST
        # underscore, so MEFOR_CERT_MONITOR_ENABLED resolves to section "cert", not "cert_monitor".
        # Listing these would NOT make them settable; that needs a parser change, not an entry here.
        "cert_monitor",
        "secret_rotation",
        "update_check",
        # Single-word and therefore reachable the moment it is listed -- the same defect as #1365,
        # left out of that item deliberately to keep the fix to what was dispatched. Not a decision
        # that it should stay unreachable.
        "service",
    }
    models = set(_section_models())
    unreachable = sorted(models - set(_SECTIONS) - known_absent)
    assert not unreachable, (
        f"settings section(s) {unreachable} have a model but no _SECTIONS entry, so MEFOR_"
        f"{_ENV_PREFIX and ''}<SECTION>_<KEY> for them is REFUSED at load and can never apply. Add "
        "the entry, or add the name above with the reason it cannot be env-set."
    )
    # And the inverse: an entry naming no model would route env values into nothing.
    orphans = sorted(set(_SECTIONS) - models)
    assert not orphans, f"_SECTIONS names section(s) with no settings model: {orphans}"


def test_inbound_bind_host_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    s = load_settings(environ={})
    assert s.inbound.bind_host == "127.0.0.1"  # safe loopback default


def test_inbound_bind_host_from_file_and_env(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[inbound]\nbind_host = "0.0.0.0"\n')
    assert load_settings(config_path=cfg, environ={}).inbound.bind_host == "0.0.0.0"
    # env (MEFOR_INBOUND_BIND_HOST) overrides the file
    s = load_settings(config_path=cfg, environ={"MEFOR_INBOUND_BIND_HOST": "10.0.0.5"})
    assert s.inbound.bind_host == "10.0.0.5"


def test_environments_dir_default_and_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert load_settings(environ={}).environments.dir == "environments"  # default
    cfg = _write(tmp_path / "messagefoundry.toml", '[environments]\ndir = "envs"\n')
    assert load_settings(config_path=cfg, environ={}).environments.dir == "envs"


def test_cli_overrides_env_and_file(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\npath = "file.db"\n')
    s = load_settings(
        config_path=cfg,
        environ={"MEFOR_STORE_PATH": "env.db"},
        cli={"store": {"path": "cli.db"}},
    )
    assert s.store.path == "cli.db"  # CLI is highest precedence


def test_unknown_section_is_refused(tmp_path: Path) -> None:
    # 2026-10-02 full review, decision 10, extending the 2026-08-16 owner ruling: a misspelt SECTION
    # used to drop every key under it silently. The motivating case: the integrity tripwire is opt-in,
    # so `[integrty]` left it alert-only while the operator believed it failed closed.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlite"\n[integrty]\nfail_closed_on_drift = true\n',
    )
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    assert message.startswith("unrecognized config section(s): ")
    assert "[integrty] (did you mean '[integrity]'?)" in message
    assert "docs/CONFIGURATION.md" in message


def test_an_unmodelled_section_with_no_near_name_is_refused(tmp_path: Path) -> None:
    # Not only typos: a section the engine has no model for (the old docs' `[engine]`, a section from
    # newer docs) is refused too, with no suggestion when nothing is close.
    cfg = _write(tmp_path / "messagefoundry.toml", '[telemetry]\nendpoint = "x"\n')
    with pytest.raises(ValueError, match=r"section\(s\): \[telemetry\]\. "):
        load_settings(config_path=cfg, environ={})


def test_a_top_level_key_outside_any_section_is_refused(tmp_path: Path) -> None:
    # A key written above the first [section] header belongs to no section and was dropped silently.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "fail_closed_on_drift = true\n[integrity]\nenabled = true\n",
    )
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    # The suggestion names the section that DEFINES the key, not a section whose name looks like it.
    assert (
        "top-level key 'fail_closed_on_drift' (did you mean '[integrity].fail_closed_on_drift'?)"
        in message
    )
    assert "belongs to no section" in message


@pytest.mark.parametrize(
    "key",
    [
        "port",  # defined by more than one section: a guess would move it into the wrong one
        "require_mfa",  # moved to [security]: the old home is a spelling the loader refuses
        "password",  # a secret: it belongs in env, not in any section of this file
    ],
)
def test_a_stray_key_gets_no_suggestion_when_none_is_safe(tmp_path: Path, key: str) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", f'{key} = "v-9f3a"\n')
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    assert f"top-level key '{key}'. " in message  # named, with no "(did you mean" after it
    assert "v-9f3a" not in message


def test_a_control_character_in_a_refused_name_is_escaped(tmp_path: Path) -> None:
    # The refusal reaches the service log; a quoted TOML key holding a newline must not forge a line.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '"x\\n2026-10-07 INFO started" = 1\n[store]\n"y\\rz" = 1\n',
    )
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    assert "\n" not in message and "\r" not in message
    assert "top-level key 'x\\n2026-10-07 INFO started'" in message
    assert "[store].y\\rz" in message


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            'store = "elsewhere.db"\n',
            "top-level key 'store' (a section: write it as a [store] table)",
        ),
        (
            "[[integrity]]\nfail_closed_on_drift = true\n",
            "[[integrity]] (a section is one [integrity] table, not an array of tables)",
        ),
        (
            '[[outbound]]\nname = "x"\n',
            "[[outbound]] (connection entries belong in connections.toml, not this file)",
        ),
    ],
)
def test_a_known_or_unknown_name_that_is_not_a_table_is_refused(
    tmp_path: Path, body: str, expected: str
) -> None:
    # A modelled section given a non-table value is dropped by the merge (it copies tables only), so
    # pydantic never sees it: without this arm `[[integrity]]` loads clean with the tripwire alert-only.
    cfg = _write(tmp_path / "messagefoundry.toml", body)
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    assert expected in str(excinfo.value)
    assert "elsewhere.db" not in str(excinfo.value)


def test_the_stray_key_hint_is_only_given_for_a_stray_key(tmp_path: Path) -> None:
    # A misspelt key INSIDE a section is a spelling problem, not a placement one.
    cfg = _write(tmp_path / "messagefoundry.toml", "[egress]\ndeny_by_defalt = true\n")
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    assert "belongs to no section" not in str(excinfo.value)


def test_the_section_refusal_never_echoes_a_value(tmp_path: Path) -> None:
    # The file carries secrets (_FILE_SECRET_KEYS exists because they land here), and a load failure is
    # printed verbatim to stderr, which the service captures to a log file.
    secret = "not-a-real-secret-4f1c"
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        f'token = "{secret}"\n[scerets]\nvault_token = "{secret}"\n[store]\nregion = "{secret}"\n',
    )
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    assert secret not in message
    # Unknown sections and unknown keys are reported together. (A MOVED or REMOVED key is still
    # refused first, by its own specific message.)
    assert "[scerets] (did you mean '[secrets]'?)" in message
    assert "top-level key 'token'" in message
    assert "[store].region" in message


def test_the_section_refusal_is_scoped_to_the_file(tmp_path: Path) -> None:
    # The env layer is exempt, as it is for keys under the 2026-08-16 ruling: a MEFOR_* variable naming
    # no modelled section is dropped by the env scrape, so a documented out-of-band variable such as
    # MEFOR_ALLOW_INSECURE_TLS, whose first segment is no section, keeps loading. The cost is that an
    # env-side section typo stays silent; this pins the scope as decided, not as a desired outcome.
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\nbackend = "sqlite"\n')
    s = load_settings(
        config_path=cfg,
        environ={"MEFOR_INTEGRTY_FAIL_CLOSED_ON_DRIFT": "1", "MEFOR_ALLOW_INSECURE_TLS": "1"},
    )
    assert s.store.backend is StoreBackend.SQLITE
    assert s.integrity.fail_closed_on_drift is False


def test_every_modelled_section_still_loads(tmp_path: Path) -> None:
    # The control: the refusal must spare every section the model defines, derived from the model so a
    # section added later is covered without editing this test. It shares that derivation with the
    # refusal, so it pins the sparing, not the set; the next assertion pins that every section's KEYS
    # are checked too (_section_models would skip a field with a non-model annotation).
    body = "".join(f"[{name}]\n" for name in sorted(ServiceSettings.model_fields))
    assert set(_section_models()) == set(ServiceSettings.model_fields)
    assert "[integrity]\n" in body and "[cluster]\n" in body  # the derivation found the sections
    cfg = _write(tmp_path / "messagefoundry.toml", body)
    s = load_settings(config_path=cfg, environ={})
    assert s.store.backend is StoreBackend.SQLITE


def test_the_configuration_doc_examples_name_only_modelled_sections() -> None:
    # The settings catalogue is where an operator copies a section from, so an example naming a section
    # the loader now refuses would hand out a file that fails to start. EVERY fenced TOML block in this
    # doc is held to that, including one inside a blockquote (its "> " prefix is stripped) and one
    # naming no modelled section at all, which is the case worth catching. A block that does not parse
    # fails too, rather than being skipped. The scaffold's messagefoundry.toml is loaded whole in
    # tests/test_scaffold.py.
    doc = (Path(__file__).resolve().parents[1] / "docs" / "CONFIGURATION.md").read_text(
        encoding="utf-8"
    )
    sections = set(ServiceSettings.model_fields)
    # Not tests/_docs_toml.TOML_FENCE_RE: that one does not reach a fence inside a blockquote, and two of
    # this doc's [security] examples sit in one.
    fence = re.compile(r"^(>?[ \t]*)```toml[^\n]*\n(.*?)^\1```[ \t]*$", flags=re.S | re.M)
    checked = 0
    for match in fence.finditer(doc):
        prefix = match.group(1)
        block = "\n".join(line.removeprefix(prefix) for line in match.group(2).splitlines())
        names = set(tomllib.loads(block))
        assert names <= sections, f"unmodelled section(s) {sorted(names - sections)} in:\n{block}"
        checked += 1
    # Positive control: the scan reached the blockquoted [security] examples and the full example file.
    assert checked >= 8


def test_unknown_key_in_a_known_section_is_refused(tmp_path: Path) -> None:
    # Owner ruling: refuse unknown keys. It used to load clean, do nothing and say nothing, so the
    # operator kept believing the setting was in effect.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlite"\nregion = "us-east"\n',
    )
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    assert "[store].region" in message  # names the section AND the key
    assert "docs/CONFIGURATION.md" in message  # points somewhere the operator can act on
    assert "us-east" not in message  # never the VALUE — the file carries secrets


def test_unknown_key_refusal_suggests_the_near_miss(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\npathh = "x.db"\n')
    with pytest.raises(ValueError, match=r"\[store\]\.pathh \(did you mean 'path'\?\)"):
        load_settings(config_path=cfg, environ={})


def test_unknown_key_refusal_reports_every_offender_at_once(tmp_path: Path) -> None:
    # One pass, not one restart per typo.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nregion = "us-east"\n[api]\nprot = 8765\n',
    )
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    assert "[store].region" in str(excinfo.value)
    assert "[api].prot" in str(excinfo.value)


@pytest.mark.parametrize("key", ["bootstrap_expiry_hours", "bootstrap_warn_hours"])
def test_the_retired_bootstrap_timers_are_refused_as_unknown_keys(tmp_path: Path, key: str) -> None:
    # ADR 0183 Amendment A, Wave 3 (BACKLOG #1136): the engine creates no default account, so the two
    # timers that retired it are gone. They are refused by the GENERIC unknown-key path, not by a
    # named entry in _REMOVED_KEYS -- the ADR keeps them out of that table on purpose.
    cfg = _write(tmp_path / "messagefoundry.toml", f"[auth]\n{key} = 72\n")
    with pytest.raises(ValueError) as excinfo:
        load_settings(config_path=cfg, environ={})
    message = str(excinfo.value)
    assert message.startswith("unrecognized config key(s): ")
    assert f"[auth].{key}" in message
    assert key not in AuthSettings.model_fields


def test_a_relocated_key_keeps_its_specific_message(tmp_path: Path) -> None:
    # [auth].require_mfa IS a real field, so it is refused by _reject_relocated_keys with the message
    # that names its new home — the generic unknown-key refusal must not shadow it.
    cfg = _write(tmp_path / "messagefoundry.toml", "[auth]\nrequire_mfa = true\n")
    with pytest.raises(ValueError, match=r"moved to \[security\]\.require_mfa"):
        load_settings(config_path=cfg, environ={})


def test_an_engine_written_config_still_loads(tmp_path: Path) -> None:
    """The regression guard for the failure mode the loader-level check exists to avoid.

    A model-level ``extra="forbid"`` would refuse keys the ENGINE ITSELF writes into the section dicts:
    the ``[security]`` desugar, the ``MEFOR_*`` env overlay (which scrapes documented variables that are
    read out-of-band from ``os.environ`` and are not fields), and the CLI merge. All three must survive.
    """
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        # [security] desugars into api/auth/egress/retention/store/diagnostics/ai fields.
        "[security]\n"
        "require_mfa = true\n"
        "block_unlisted_outbound = true\n"
        "serve_web_console = true\n"
        "local_access_only = true\n"
        "delete_message_bodies_after_days = 30\n",
    )
    s = load_settings(
        config_path=cfg,
        environ={
            "MEFOR_STORE_PATH": "env.db",
            # Read straight from os.environ by store/keyprovider_vault.py and config/tls_policy.py —
            # NOT StoreSettings/TlsSettings fields, but the env overlay scrapes them in anyway.
            "MEFOR_STORE_VAULT_ADDR": "https://vault.example.org",
            "MEFOR_STORE_VAULT_TOKEN": "not-a-real-token",
            "MEFOR_TLS_REVOCATION_ATTESTED": "1",
            "MEFOR_DELIVERY_PHASE_TIMING": "1",
            "MEFOR_PIPELINE_LANE_EPISODE_TIMING": "1",
        },
        cli={"store": {"path": "cli.db"}, "api": {"port": 9001}},
    )
    assert s.store.path == "cli.db"
    assert s.api.port == 9001
    assert s.auth.require_mfa is True  # desugared from [security].require_mfa
    assert s.egress.deny_by_default is True
    assert s.api.host == "127.0.0.1"
    assert s.retention.messages_days == 30


def test_the_refusal_covers_the_file_and_env_but_not_cli(tmp_path: Path) -> None:
    """Pins the SCOPE of the refusal, so the gap that is left reads as a decision.

    The file refuses an unknown key under a modelled section. The environment has a narrower
    refusal since vault BACKLOG #2600; ``tests/test_settings_env_keys.py`` holds its tests.
    CLI keys are engine-written, never operator-spelled, and nothing checks them."""
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\nbackend = "sqlite"\n')

    bad = _write(tmp_path / "bad.toml", '[store]\nbackend = "sqlite"\npathh = "typo.db"\n')
    with pytest.raises(ValueError, match=r"\[store\]\.pathh"):
        load_settings(config_path=bad, environ={})

    with pytest.raises(ValueError, match="MEFOR_STORE_PATHH"):
        load_settings(config_path=cfg, environ={"MEFOR_STORE_PATHH": "typo.db"})

    from_cli = load_settings(config_path=cfg, environ={}, cli={"store": {"pathh": "typo.db"}})
    assert from_cli.store.path == "messagefoundry.db"  # dropped, and nothing said


def test_an_unknown_security_key_from_env_is_still_refused(tmp_path: Path) -> None:
    # [security] has its own refusal, older than the environment-wide one and worded by section
    # and key: every shipped MEFOR_SECURITY_* name maps to a real field, so there is no
    # out-of-band variable to collide with.
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\nbackend = "sqlite"\n')
    with pytest.raises(ValueError, match=r"\[security\]\.block_unlisted_outboud"):
        load_settings(config_path=cfg, environ={"MEFOR_SECURITY_BLOCK_UNLISTED_OUTBOUD": "true"})


def test_retention_section_loads(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        # messages_days moved to [security].delete_message_bodies_after_days (ADR 0118); the rest of
        # [retention] stays. Desugar populates settings.retention.messages_days from it.
        "security.delete_message_bodies_after_days = 30\n"
        '[retention]\ndead_letter_days = 90\nvacuum_at = "03:30"\n',
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.retention.messages_days == 30
    assert s.retention.dead_letter_days == 90
    assert s.retention.vacuum_time() == (3, 30)


def test_store_encryption_rotation_settings(tmp_path: Path) -> None:
    # require_encryption from the file; the retired-keys list is a secret → env only.
    cfg = _write(tmp_path / "messagefoundry.toml", "[store]\nrequire_encryption = true\n")
    s = load_settings(
        config_path=cfg, environ={"MEFOR_STORE_ENCRYPTION_KEYS_RETIRED": "oldkey1,oldkey2"}
    )
    assert s.store.require_encryption is True
    assert s.store.encryption_keys_retired == "oldkey1,oldkey2"


def test_egress_allowlist_loads_from_file_and_env(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[egress]\nallowed_mllp = ["hl7.partner.org:2575", "10.0.0.5"]\n',
    )
    s = load_settings(
        config_path=cfg, environ={"MEFOR_EGRESS_ALLOWED_FILE_DIRS": "/data/out,/data/archive"}
    )
    assert s.egress.allowed_mllp == ["hl7.partner.org:2575", "10.0.0.5"]  # from file
    assert s.egress.allowed_file_dirs == ["/data/out", "/data/archive"]  # from env (comma-split)


def test_retention_secure_by_default_knob(tmp_path: Path) -> None:
    # #186a: allow_unbounded_phi defaults to the SECURE posture (False = the serve gate bounds PHI
    # retention). The [egress].deny_by_default MODEL default is true since vault BACKLOG #2605: it
    # used to be false with a serve-side flip, which left every other entry point allow-all.
    s = ServiceSettings()
    assert s.retention.allow_unbounded_phi is False
    assert s.egress.deny_by_default is True
    # allow_unbounded_phi moved to [security].allow_keeping_phi_indefinitely (ADR 0118).
    cfg = _write(
        tmp_path / "messagefoundry.toml", "security.allow_keeping_phi_indefinitely = true\n"
    )
    loaded = load_settings(config_path=cfg, environ={})
    assert loaded.retention.allow_unbounded_phi is True


def test_security_notifications_required_default(tmp_path: Path) -> None:
    # #188: security_notifications_required defaults to the SECURE posture (True = the serve gate
    # requires an out-of-band channel). Parses false (the audited opt-out) from the file.
    assert ServiceSettings().alerts.security_notifications_required is True
    cfg = _write(
        tmp_path / "messagefoundry.toml", "[alerts]\nsecurity_notifications_required = false\n"
    )
    loaded = load_settings(config_path=cfg, environ={})
    assert loaded.alerts.security_notifications_required is False


def test_auth_password_min_length_may_not_exceed_the_password_bound() -> None:
    """RED when: a password_min_length above the sign-in requests' password bound loads, so the
    engine mints a temporary password at least that long that no sign-in surface accepts (BACKLOG
    #5397), the bound forgets the class suffix a temporary password may carry, or the bound the
    settings check is not the one the requests apply."""
    from messagefoundry.api.auth_models import LoginRequest, ReauthRequest
    from messagefoundry.auth.policy import PasswordPolicy
    from messagefoundry.auth.service import generate_policy_password
    from messagefoundry.password_bounds import PASSWORD_MAX, PASSWORD_MIN_LENGTH_MAX

    assert PASSWORD_MIN_LENGTH_MAX == 1020
    with pytest.raises(ValidationError, match="password_min_length must be at most 1020"):
        AuthSettings(password_min_length=PASSWORD_MIN_LENGTH_MAX + 1)
    # At the bound it loads, and the longest temporary password it can mint, the suffixed form a
    # class rule produces, still fits the requests.
    settings = AuthSettings(
        password_min_length=PASSWORD_MIN_LENGTH_MAX,
        password_require_symbol=True,
        password_check_breached=False,
    )
    minted = generate_policy_password(PasswordPolicy.from_settings(settings))
    longest = "a" * PASSWORD_MAX
    assert len(minted) <= PASSWORD_MAX
    LoginRequest(username="op", password=longest)
    ReauthRequest(password=longest)


def test_auth_password_policy_defaults_are_asvs_aligned() -> None:
    a = ServiceSettings().auth  # WP-3: length-first, no mandatory composition, breach screening on
    assert a.password_min_length == 15
    assert not (
        a.password_require_uppercase
        or a.password_require_lowercase
        or a.password_require_digit
        or a.password_require_symbol
    )
    assert a.password_check_breached and a.password_check_context
    assert a.password_check_username  # v2: own-username rejection on by default
    assert a.password_breach_corpus_file is None  # opt-in larger offline corpus (6.2.12)


def test_auth_breach_corpus_and_username_check_from_env() -> None:
    s = load_settings(
        environ={
            "MEFOR_AUTH_PASSWORD_CHECK_USERNAME": "false",
            "MEFOR_AUTH_PASSWORD_BREACH_CORPUS_FILE": "/srv/breach/extra.txt",
        }
    )
    assert s.auth.password_check_username is False
    assert s.auth.password_breach_corpus_file == "/srv/breach/extra.txt"


def test_missing_explicit_config_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_settings(config_path=tmp_path / "nope.toml", environ={})


def test_invalid_level_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValidationError):
        load_settings(environ={"MEFOR_LOGGING_LEVEL": "loud"})


# --- [logging] structured format + off-box forwarding (sec-offbox-log) --------


def test_logging_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    log = load_settings(environ={}).logging
    assert log.format.value == "text"  # stdout unchanged by default
    assert log.forward_enabled is False
    assert log.forward_port == 514
    assert log.forward_protocol.value == "udp"
    assert log.forward_format.value == "json"  # JSON is the SIEM-friendly off-box default


def test_logging_forward_enabled_requires_host(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", "[logging]\nforward_enabled = true\n")
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_logging_forward_settings_parsed(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nformat = "json"\nforward_enabled = true\nforward_host = "siem.local"\n'
        'forward_port = 6514\nforward_protocol = "tcp"\nforward_format = "text"\n',
    )
    log = load_settings(config_path=cfg, environ={}).logging
    assert log.format.value == "json"
    assert log.forward_enabled and log.forward_host == "siem.local"
    assert log.forward_port == 6514
    assert log.forward_protocol.value == "tcp"
    assert log.forward_format.value == "text"


def test_logging_forward_port_out_of_range(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", "[logging]\nforward_port = 70000\n")
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_logging_invalid_format_rejected(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[logging]\nformat = "xml"\n')
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


# --- ADR 0080: default-on-when-configured + native TLS-syslog + clock-sync gate ------


def test_logging_forward_default_on_when_host_set(tmp_path: Path) -> None:
    # Configuring a collector (forward_host) turns forwarding ON by default (forward_enabled unset →
    # derived True), so an operator can't silently forget the enable flag.
    cfg = _write(tmp_path / "messagefoundry.toml", '[logging]\nforward_host = "siem.local"\n')
    log = load_settings(config_path=cfg, environ={}).logging
    assert log.forward_enabled is True
    assert log.forward_host == "siem.local"


def test_logging_forward_explicit_disable_wins_over_host(tmp_path: Path) -> None:
    # The documented opt-out: forward_enabled=false is honored even with a collector configured.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nforward_enabled = false\nforward_host = "siem.local"\n',
    )
    log = load_settings(config_path=cfg, environ={}).logging
    assert log.forward_enabled is False


def test_logging_no_collector_leaves_forwarding_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No forward_host → forwarding OFF (byte-identical to the pre-0080 stdout-only default). The None
    # default is resolved to a concrete False by the validator.
    monkeypatch.chdir(tmp_path)
    log = load_settings(environ={}).logging
    assert log.forward_enabled is False


def test_logging_tls_requires_ca_when_verifying(tmp_path: Path) -> None:
    # protocol="tls" with verification on (the default) requires an explicit CA anchor.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nforward_host = "siem.local"\nforward_protocol = "tls"\n',
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_logging_tls_with_ca_parses(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nforward_host = "siem.local"\nforward_protocol = "tls"\n'
        'forward_tls_ca_file = "/etc/mefor/siem-ca.pem"\nforward_tls_client_cert = "/etc/mefor/client.pem"\n',
    )
    log = load_settings(config_path=cfg, environ={}).logging
    assert log.forward_protocol.value == "tls"
    assert log.forward_tls_ca_file == "/etc/mefor/siem-ca.pem"
    assert log.forward_tls_verify is True  # secure default
    assert log.forward_tls_client_cert == "/etc/mefor/client.pem"


def test_logging_tls_verify_false_needs_no_ca(tmp_path: Path) -> None:
    # The insecure opt-out: forward_tls_verify=false accepts an unverified collector without a CA file.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nforward_host = "siem.local"\nforward_protocol = "tls"\nforward_tls_verify = false\n',
    )
    log = load_settings(config_path=cfg, environ={}).logging
    assert log.forward_protocol.value == "tls" and log.forward_tls_verify is False


# --- BACKLOG #5316: the forwarder's TLS-only settings refuse where nothing would apply them -------

_FORWARD_TLS_ONLY = ["forward_tls_ca_file", "forward_tls_client_cert", "forward_tls_crl_file"]


def _forward_toml(tmp_path: Path, extra: str) -> Path:
    return _write(
        tmp_path / "messagefoundry.toml", f'[logging]\nforward_host = "siem.local"\n{extra}'
    )


def _forward_value(tmp_path: Path, key: str) -> str:
    # The CRL setting refuses a missing file first, so it gets a real one.
    return str(_write(tmp_path / "crl.pem", "x")) if key == "forward_tls_crl_file" else "x.pem"


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
@pytest.mark.parametrize("key", _FORWARD_TLS_ONLY)
def test_a_tls_only_forward_setting_on_a_plaintext_protocol_is_refused(
    tmp_path: Path, protocol: str, key: str
) -> None:
    """udp and tcp read none of the three, so a declared CA, client certificate or CRL would load
    and do nothing. Red under: the refusal removed, where each loads."""
    value = json.dumps(_forward_value(tmp_path, key))
    cfg = _forward_toml(tmp_path, f'forward_protocol = "{protocol}"\n{key} = {value}\n')
    with pytest.raises(ValidationError, match=rf"\[logging\]\.{key} applies only to "):
        load_settings(config_path=cfg, environ={})


@pytest.mark.parametrize("key", ["forward_tls_ca_file", "forward_tls_crl_file"])
def test_a_forward_ca_or_crl_with_verification_off_is_refused(tmp_path: Path, key: str) -> None:
    """forward_tls_verify=false is CERT_NONE: no chain is checked, so the CA and the CRL do nothing.
    Red under: the verify-off arm of the refusal removed."""
    value = json.dumps(_forward_value(tmp_path, key))
    extra = f'forward_protocol = "tls"\nforward_tls_verify = false\n{key} = {value}\n'
    cfg = _forward_toml(tmp_path, extra)
    with pytest.raises(ValidationError, match=rf"\[logging\]\.{key} applies only with "):
        load_settings(config_path=cfg, environ={})


def test_a_forward_client_cert_with_verification_off_still_loads(tmp_path: Path) -> None:
    """The client certificate is still loaded and presented with verification off
    (logging_setup._build_tls_context), so it is not inert there and not refused."""
    extra = (
        'forward_protocol = "tls"\nforward_tls_verify = false\nforward_tls_client_cert = "c.pem"\n'
    )
    log = load_settings(config_path=_forward_toml(tmp_path, extra), environ={}).logging
    assert log.forward_tls_client_cert == "c.pem"


def test_every_tls_only_forward_setting_loads_on_verified_tls(tmp_path: Path) -> None:
    """The control for the refusals above: the same three load together on verified TLS."""
    crl = json.dumps(_forward_value(tmp_path, "forward_tls_crl_file"))
    extra = (
        'forward_protocol = "tls"\nforward_tls_ca_file = "ca.pem"\n'
        f'forward_tls_client_cert = "c.pem"\nforward_tls_crl_file = {crl}\n'
    )
    log = load_settings(config_path=_forward_toml(tmp_path, extra), environ={}).logging
    assert all(getattr(log, key) is not None for key in _FORWARD_TLS_ONLY)


def test_logging_time_sync_requires_peer(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", "[logging]\nrequire_time_sync = true\n")
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_logging_time_sync_fail_closed_requires_require(tmp_path: Path) -> None:
    # fail-closed without require_time_sync is incoherent (nothing to fail on).
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\ntime_sync_fail_closed = true\nntp_peer = "ntp.local"\n',
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_logging_time_sync_parsed(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nrequire_time_sync = true\nntp_peer = "ntp.local"\n'
        "time_sync_max_skew_seconds = 0.5\ntime_sync_fail_closed = true\n",
    )
    log = load_settings(config_path=cfg, environ={}).logging
    assert log.require_time_sync is True and log.ntp_peer == "ntp.local"
    assert log.time_sync_max_skew_seconds == 0.5 and log.time_sync_fail_closed is True


def test_logging_time_sync_skew_threshold_must_be_positive(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nrequire_time_sync = true\nntp_peer = "ntp.local"\ntime_sync_max_skew_seconds = 0\n',
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_logging_time_sync_skew_threshold_must_be_finite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    """NaN passes a bare `<= 0` check, and no offset compares above NaN or infinity, so either
    would silence the skew warning and the fail-closed refusal (BACKLOG #5317). Red under: the
    finiteness check removed, where nan and inf load."""
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[logging]\nrequire_time_sync = true\nntp_peer = "ntp.local"\n'
        f"time_sync_max_skew_seconds = {value}\n",
    )
    with pytest.raises(ValidationError, match=r"time_sync_max_skew_seconds must be a finite"):
        load_settings(config_path=cfg, environ={})
    # The control: the environment spelling reaches the same refusal, and a finite value loads.
    (tmp_path / "empty").mkdir()
    monkeypatch.chdir(tmp_path / "empty")  # no ./messagefoundry.toml for the loader to pick up
    with pytest.raises(ValidationError, match=r"time_sync_max_skew_seconds must be a finite"):
        load_settings(environ={"MEFOR_LOGGING_TIME_SYNC_MAX_SKEW_SECONDS": value})
    finite = load_settings(environ={"MEFOR_LOGGING_TIME_SYNC_MAX_SKEW_SECONDS": "1e9"})
    assert finite.logging.time_sync_max_skew_seconds == 1e9


def test_logging_time_sync_default_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    log = load_settings(environ={}).logging
    assert log.require_time_sync is False and log.ntp_peer is None
    assert log.time_sync_fail_closed is False


def test_invalid_backend_rejected(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\nbackend = "mongodb"\n')
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_settings_model_defaults_are_independent() -> None:
    # Guard against shared-mutable-default surprises across instances.
    a = ServiceSettings()
    b = ServiceSettings()
    assert a.store is not b.store and a.api is not b.api


# --- SQL Server [store] settings (stage 1; backend lands later) --------------


def test_sqlserver_settings_load(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlserver"\nserver = "sql01.hospital.local"\n'
        'database = "MessageFoundry"\nusername = "mefor_svc"\nencrypt = true\n'
        "trust_server_certificate = false\npool_size = 8\n",
    )
    s = load_settings(config_path=cfg, environ={"MEFOR_STORE_PASSWORD": "s3cret"})
    assert s.store.backend is StoreBackend.SQLSERVER
    assert s.store.server == "sql01.hospital.local" and s.store.database == "MessageFoundry"
    assert s.store.auth is SqlAuth.SQL and s.store.username == "mefor_svc"
    assert s.store.password == "s3cret"  # secret comes from env, not the file
    assert s.store.port == 1433  # default
    assert s.store.encrypt is True and s.store.trust_server_certificate is False
    assert s.store.pool_size == 8


def test_sqlserver_missing_server_database_rejected(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", '[store]\nbackend = "sqlserver"\n')
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_sqlserver_sql_auth_requires_username(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlserver"\nserver = "s"\ndatabase = "d"\n',  # auth=sql default, no user
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_sqlserver_integrated_auth_needs_no_username(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlserver"\nserver = "s"\ndatabase = "d"\nauth = "integrated"\n',
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.store.auth is SqlAuth.INTEGRATED and s.store.username is None


def test_sqlserver_env_coercion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    s = load_settings(
        environ={
            "MEFOR_STORE_BACKEND": "sqlserver",
            "MEFOR_STORE_SERVER": "s",
            "MEFOR_STORE_DATABASE": "d",
            "MEFOR_STORE_AUTH": "entra",
            "MEFOR_STORE_PORT": "14330",
            "MEFOR_STORE_ENCRYPT": "false",
        }
    )
    assert s.store.port == 14330  # str -> int
    assert s.store.encrypt is False  # str -> bool
    assert s.store.auth is SqlAuth.ENTRA


@pytest.mark.parametrize(
    "backend_toml",
    ['backend = "sqlserver"\nserver = "s"\ndatabase = "d"\nauth = "integrated"\n', ""],
    ids=["sqlserver", "sqlite"],
)
def test_db_schema_refused_off_postgres(tmp_path: Path, backend_toml: str) -> None:
    # Neither store reads db_schema, so load refuses it rather than let it imply isolation.
    cfg = _write(tmp_path / "messagefoundry.toml", f'[store]\n{backend_toml}db_schema = "mf"\n')
    with pytest.raises(ValidationError, match="db_schema"):
        load_settings(config_path=cfg, environ={})


def test_db_schema_accepted_on_postgres(tmp_path: Path) -> None:
    # Postgres honours it (the pool's search_path), including from MEFOR_STORE_DB_SCHEMA.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n',
    )
    s = load_settings(config_path=cfg, environ={"MEFOR_STORE_DB_SCHEMA": "mefor"})
    assert s.store.backend is StoreBackend.POSTGRES and s.store.db_schema == "mefor"


def test_sqlite_default_unaffected_by_new_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    s = load_settings(environ={})
    assert s.store.backend is StoreBackend.SQLITE
    assert s.store.server is None and s.store.username is None  # SQL Server fields stay unset


# --- [auth] settings --------------------------------------------------------


def test_auth_defaults_required_with_secure_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    s = load_settings(environ={})
    assert s.auth.password_min_length == 15 and s.auth.lockout_threshold == 5  # ASVS-aligned (WP-3)
    assert s.auth.session_idle_timeout_minutes == 30
    assert s.auth.ad_enabled is False and s.auth.kerberos_enabled is False


def test_auth_ad_config_from_file_with_env_secret(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[auth]\nad_enabled = true\nad_server = "ldaps://dc1.example.com:636"\n'
        'ad_domain = "example.com"\nad_user_search_base = "OU=Users,DC=example,DC=com"\n'
        'ad_bind_dn = "CN=svc,OU=Svc,DC=example,DC=com"\n',
    )
    s = load_settings(config_path=cfg, environ={"MEFOR_AUTH_AD_BIND_PASSWORD": "s3cret"})
    assert s.auth.ad_enabled is True
    assert s.auth.ad_server == "ldaps://dc1.example.com:636"
    assert s.auth.ad_user_search_base == "OU=Users,DC=example,DC=com"
    assert s.auth.ad_bind_password == "s3cret"  # secret from env, never the file


def test_auth_ad_enabled_requires_server_and_base(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", "[auth]\nad_enabled = true\n")
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_auth_kerberos_requires_ad(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", "[auth]\nkerberos_enabled = true\n")
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


# --- federated OIDC (ADR 0142, BACKLOG #274) -------------------------------------------------------

_OIDC_AD = (
    '[auth]\nad_enabled = true\nad_server = "ldaps://dc.example.com:636"\n'
    'ad_domain = "example.com"\n'  # the UPN suffix oidc_allowed_username_domains falls back to
    'ad_user_search_base = "OU=Users,DC=example,DC=com"\n'
    'ad_bind_dn = "CN=svc,DC=example,DC=com"\n'
)
_OIDC_BLOCK = (
    "oidc_enabled = true\n"
    'oidc_issuer = "https://idp.example.com"\n'
    'oidc_client_id = "mefor-console"\n'
    'oidc_authorization_endpoint = "https://idp.example.com/authorize"\n'
    'oidc_token_endpoint = "https://idp.example.com/token"\n'
    'oidc_jwks_uri = "https://idp.example.com/jwks"\n'
    'oidc_allowed_endpoints = ["idp.example.com"]\n'
)
_OIDC_ENV = {
    "MEFOR_AUTH_AD_BIND_PASSWORD": "s3cret",
    "MEFOR_AUTH_OIDC_CLIENT_SECRET": "client-s3cret",
    # public_origin was relocated to [security] by ADR 0118; it desugars back into api.public_origin.
    "MEFOR_SECURITY_WEB_CONSOLE_PUBLIC_ADDRESS": "https://ops.example.com",
}


def test_auth_oidc_full_config_from_file_with_env_secret(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK)
    s = load_settings(config_path=cfg, environ=dict(_OIDC_ENV))
    assert s.auth.oidc_enabled is True
    assert s.auth.oidc_issuer == "https://idp.example.com"
    assert s.auth.oidc_client_secret == "client-s3cret"  # secret from env, never the file
    assert s.auth.oidc_scopes == ["openid", "profile"]  # default
    assert s.auth.oidc_require_mfa_claim is True  # secure default


def test_auth_oidc_list_key_from_env_comma_string(tmp_path: Path) -> None:
    """A list key must be settable as one comma-separated env string (the split validator)."""
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK)
    env = dict(_OIDC_ENV) | {"MEFOR_AUTH_OIDC_SCOPES": "openid, profile, email"}
    s = load_settings(config_path=cfg, environ=env)
    assert s.auth.oidc_scopes == ["openid", "profile", "email"]


def test_auth_oidc_disabled_is_default(tmp_path: Path) -> None:
    s = load_settings(config_path=_write(tmp_path / "c.toml", "[auth]\n"), environ={})
    assert s.auth.oidc_enabled is False


@pytest.mark.parametrize(
    ("block", "env", "needle"),
    [
        # enabled without ad_enabled
        ("[auth]\noidc_enabled = true\n", {}, "ad_enabled"),
        # enabled without the pinned endpoints
        (_OIDC_AD + "oidc_enabled = true\n", {"MEFOR_AUTH_AD_BIND_PASSWORD": "s"}, "oidc_issuer"),
        # a non-https endpoint
        (
            _OIDC_AD
            + _OIDC_BLOCK.replace("https://idp.example.com/token", "http://idp.example.com/token"),
            _OIDC_ENV,
            "must be an https URL",
        ),
        # an endpoint host outside the allow-list
        (
            _OIDC_AD + _OIDC_BLOCK.replace('["idp.example.com"]', '["other.example.com"]'),
            _OIDC_ENV,
            "not in oidc_allowed_endpoints",
        ),
        # stripping a UPN suffix with NO suffix source to check it against: refuse rather than strip
        # it unchecked (defence in depth since ADR 0184; BACKLOG #2155).
        (
            _OIDC_AD.replace('ad_domain = "example.com"\n', "") + _OIDC_BLOCK,
            _OIDC_ENV,
            "oidc_allowed_username_domains",
        ),
        # a blank ad_domain is no such source either: its key was the empty suffix, which passed
        # this refusal (BACKLOG #3765). Mutation: test only `self.ad_domain` in the property.
        # Red: DID NOT RAISE.
        (
            _OIDC_AD.replace('ad_domain = "example.com"', 'ad_domain = "   "') + _OIDC_BLOCK,
            _OIDC_ENV,
            "oidc_allowed_username_domains",
        ),
        # a list of only blanks is refused at its field with a real ad_domain set (BACKLOG #5131),
        # as docs/CONFIGURATION.md says. Mutation: drop that refusal. Red: DID NOT RAISE.
        (
            _OIDC_AD + _OIDC_BLOCK + 'oidc_allowed_username_domains = ["   "]\n',
            _OIDC_ENV,
            "oidc_allowed_username_domains",
        ),
        # an MFA gate that can never fire
        (
            _OIDC_AD + _OIDC_BLOCK + "oidc_mfa_amr_values = []\noidc_required_acr_values = []\n",
            _OIDC_ENV,
            "MFA gate that can never match",
        ),
    ],
)
def test_auth_oidc_refusals_name_the_key(
    tmp_path: Path, block: str, env: dict[str, str], needle: str
) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", block)
    with pytest.raises(ValidationError, match=needle):
        load_settings(config_path=cfg, environ=env)


@pytest.mark.parametrize(
    ("extra", "env_extra"),
    [
        ('oidc_acr_values = "phr"\n', {}),
        ('oidc_acr_values = "phr phrh"\n', {}),
        # `[""]` names no real class: the acr arm of the gate would match only an empty-string
        # acr, so a blank entry must not satisfy the refusal either.
        ('oidc_acr_values = "phr"\noidc_required_acr_values = [""]\n', {}),
        # The env route reaches the same field, so it reaches the same refusal.
        ("", {"MEFOR_AUTH_OIDC_ACR_VALUES": "phr"}),
    ],
)
def test_auth_oidc_requested_acr_with_nothing_required_is_refused(
    tmp_path: Path, extra: str, env_extra: dict[str, str]
) -> None:
    """BACKLOG #2032: ``oidc_acr_values`` alone asks the IdP for an assurance class and nothing
    checks the ``acr`` it returns, because the claim gate reads only ``oidc_required_acr_values``.

    The refusal names BOTH keys, so the operator can see which one to set. Before the fix every case
    here loaded clean, with the request sent and the answer unread."""
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK + extra)
    with pytest.raises(ValidationError) as excinfo:
        load_settings(config_path=cfg, environ=dict(_OIDC_ENV) | env_extra)
    text = str(excinfo.value)
    assert "oidc_acr_values" in text
    assert "oidc_required_acr_values names no acr value" in text
    assert "Set oidc_required_acr_values" in text


@pytest.mark.parametrize(
    ("extra", "label"),
    [
        ("", "neither key set"),
        ('oidc_acr_values = "phr"\noidc_required_acr_values = ["phr"]\n', "both keys set"),
        ('oidc_required_acr_values = ["phr"]\n', "only the requirement set"),
        # A blank request names no assurance class ("   ".split() is empty), so no requested class
        # goes unchecked. The refusal keys on a class being named, not on the key being present.
        ('oidc_acr_values = "   "\n', "a blank request"),
    ],
)
def test_auth_oidc_acr_shapes_that_still_load(tmp_path: Path, extra: str, label: str) -> None:
    """The near neighbours of the refusal above. A refusal that fired on these would be reporting
    that ``oidc_acr_values`` exists rather than that nothing checks it."""
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK + extra)
    s = load_settings(config_path=cfg, environ=dict(_OIDC_ENV))
    assert s.auth.oidc_enabled is True, label


def test_auth_oidc_acr_request_is_not_refused_while_oidc_is_off(tmp_path: Path) -> None:
    """With ``oidc_enabled`` off no authorization request is built, so an unchecked request does
    not exist to refuse. The refusal lives in the OIDC validator's enabled branch on purpose."""
    cfg = _write(tmp_path / "messagefoundry.toml", '[auth]\noidc_acr_values = "phr"\n')
    s = load_settings(config_path=cfg, environ={})
    assert s.auth.oidc_enabled is False
    assert s.auth.oidc_acr_values == "phr"


@pytest.mark.parametrize(
    ("secret", "label"),
    [
        ("", "an env var exported with NO value"),
        ("   ", "whitespace only"),
        ("\t\n", "whitespace only, non-space"),
    ],
)
def test_auth_oidc_empty_client_secret_is_refused(tmp_path: Path, secret: str, label: str) -> None:
    """An EMPTY client secret must be refused at config load, not just an absent one.

    The guard used to read ``if self.oidc_client_secret is None``, which is not the shape a missing
    secret usually takes. ``MEFOR_AUTH_OIDC_CLIENT_SECRET=`` in a service wrapper — or an NSSM
    environment entry with an empty value — yields ``""``, and ``"" is not None``, so federated login
    started up "configured" with no client secret and failed later at the token exchange as an IdP
    rejection. Every sibling field in the same validator already used ``if not value``; this one line
    disagreed.

    Reproduced before the fix: ``""`` and ``"   "`` both loaded successfully with
    ``oidc_client_secret == ''``. Mutation: restore ``is None``. Red on all three cases.
    """
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK)
    env = dict(_OIDC_ENV) | {"MEFOR_AUTH_OIDC_CLIENT_SECRET": secret}
    with pytest.raises(ValidationError, match="NON-EMPTY client secret"):
        load_settings(config_path=cfg, environ=env)


def test_auth_oidc_empty_secret_ref_is_refused(tmp_path: Path) -> None:
    """The same emptiness test must apply to the ``_ref`` alternative, or the fix is half a fix.

    An empty ``oidc_client_secret_ref`` would otherwise satisfy the "one of the two is set" guard while
    naming no provider entry at all.
    """
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        _OIDC_AD + _OIDC_BLOCK + 'oidc_client_secret_ref = ""\n',
    )
    env = {k: v for k, v in _OIDC_ENV.items() if k != "MEFOR_AUTH_OIDC_CLIENT_SECRET"}
    with pytest.raises(ValidationError, match="NON-EMPTY client secret"):
        load_settings(config_path=cfg, environ=env)


def test_auth_oidc_a_real_secret_still_loads(tmp_path: Path) -> None:
    """Positive control for the two refusals above.

    Without it, tightening the emptiness test to something that rejects EVERY secret would leave both
    refusal tests green — they only assert that a raise happens.
    """
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK)
    s = load_settings(config_path=cfg, environ=dict(_OIDC_ENV))
    assert s.auth.oidc_client_secret == "client-s3cret"
    # A secret with meaningful surrounding whitespace is NOT rewritten — stripping is for the
    # emptiness test only, because an IdP secret can legitimately contain any byte.
    padded = dict(_OIDC_ENV) | {"MEFOR_AUTH_OIDC_CLIENT_SECRET": " s3cret "}
    assert load_settings(config_path=cfg, environ=padded).auth.oidc_client_secret == " s3cret "


def test_auth_oidc_requires_public_origin(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", _OIDC_AD + _OIDC_BLOCK)
    env = {k: v for k, v in _OIDC_ENV.items() if k != "MEFOR_SECURITY_WEB_CONSOLE_PUBLIC_ADDRESS"}
    # Matches the OPERATOR-FACING key, not the internal field (BACKLOG #1361). The refusal used to say
    # `[api].public_origin`, which ADR 0118 relocated and the loader REJECTS as file or env input -- so
    # doing what it said failed at load. Do not "fix" this back to public_origin: the substring differs
    # (`public_address`), which is exactly why the rename did not red until a full run.
    with pytest.raises(ValidationError, match="web_console_public_address"):
        load_settings(config_path=cfg, environ=env)


def test_auth_oidc_secret_in_file_warns_not_binds(tmp_path: Path) -> None:
    """The client secret must not silently bind from the config file (it is a _FILE_SECRET_KEY)."""
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        _OIDC_AD + _OIDC_BLOCK + 'oidc_client_secret = "in-file"\n',
    )
    env = {k: v for k, v in _OIDC_ENV.items() if k != "MEFOR_AUTH_OIDC_CLIENT_SECRET"}
    # env wins; but even present-in-file it is honoured (with a warning) rather than dropped, matching
    # ad_bind_password behaviour — the guard is the warning + env precedence, asserted elsewhere.
    s = load_settings(config_path=cfg, environ=env)
    assert s.auth.oidc_client_secret == "in-file"


@pytest.mark.parametrize(
    "field",
    [
        "oidc_issuer",
        "oidc_client_id",
        "oidc_authorization_endpoint",
        "oidc_token_endpoint",
        "oidc_jwks_uri",
    ],
)
@pytest.mark.parametrize("blank", ["   ", "\t"])
def test_auth_oidc_whitespace_only_required_field_is_refused(
    tmp_path: Path, field: str, blank: str
) -> None:
    """A whitespace-only required field must be refused, exactly as an empty one already was.

    The `missing` list tested ``if not value``, which catches ``""`` and lets ``"   "`` through,
    while the client-secret guard twenty lines below already stripped before testing — so the
    validator disagreed with itself about what "missing" means. Reproduced before the fix:
    ``oidc_client_id=""`` was refused, while ``"   "`` and ``"\\t"`` both loaded and the value
    survived verbatim.

    Not cosmetic. ``oidc_client_id`` is the expected ``aud``, so the ID Token audience check would
    have compared an incoming claim against whitespace; for the four pinned URLs it deferred the
    failure to the https check, which then reports a SCHEME problem for what is really a missing
    value.

    **The assertion matches the MISSING-VALUE message, not the field name, and that is the whole
    discriminator.** Matching the field name alone passes for the four URLs even with the fix
    reverted, because the downstream https check refuses them too and names the same field — so the
    test would have been green for eight of its ten cases against the unfixed code, measuring
    nothing. Mutation: restore ``if not value``. Red on all ten cases (BACKLOG #1161, ASVS 10.5.4).
    """
    body = (_OIDC_AD + _OIDC_BLOCK).replace(
        {
            "oidc_issuer": 'oidc_issuer = "https://idp.example.com"',
            "oidc_client_id": 'oidc_client_id = "mefor-console"',
            "oidc_authorization_endpoint": (
                'oidc_authorization_endpoint = "https://idp.example.com/authorize"'
            ),
            "oidc_token_endpoint": 'oidc_token_endpoint = "https://idp.example.com/token"',
            "oidc_jwks_uri": 'oidc_jwks_uri = "https://idp.example.com/jwks"',
        }[field],
        f'{field} = "{blank}"',
    )
    cfg = _write(tmp_path / "messagefoundry.toml", body)
    with pytest.raises(ValidationError, match=f"oidc_enabled requires: {field}"):
        load_settings(config_path=cfg, environ=dict(_OIDC_ENV))


def test_auth_oidc_a_real_value_with_surrounding_space_still_loads(tmp_path: Path) -> None:
    """THE CONTROL. Whitespace is stripped for the TEST only — a real value is never rewritten, and
    a padded one must still load with its padding intact. Without this, tightening the test to
    ``.strip()`` could not be told apart from silently normalising every operator value."""
    body = (_OIDC_AD + _OIDC_BLOCK).replace(
        'oidc_client_id = "mefor-console"', 'oidc_client_id = " mefor-console "'
    )
    cfg = _write(tmp_path / "messagefoundry.toml", body)
    s = load_settings(config_path=cfg, environ=dict(_OIDC_ENV))
    assert s.auth.oidc_client_id == " mefor-console "


# --- [cluster] settings (Track B Step 3) ------------------------------------


def test_cluster_defaults_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    s = load_settings(environ={})
    # Off by default → single-node, byte-identical to before the seam existed.
    assert s.cluster.enabled is False
    assert s.cluster.node_id is None
    assert s.cluster.heartbeat_seconds == 10.0
    assert s.cluster.node_timeout_seconds == 30.0
    assert s.cluster.reclaim_interval_seconds == 30.0


def test_cluster_parses_from_file_and_env(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        '[cluster]\nenabled = true\nnode_id = "node-A"\nheartbeat_seconds = 2.5\n',
    )
    s = load_settings(config_path=cfg, environ={"MEFOR_CLUSTER_NODE_TIMEOUT_SECONDS": "7.5"})
    assert s.cluster.enabled is True
    assert s.cluster.node_id == "node-A"
    assert s.cluster.heartbeat_seconds == 2.5
    assert s.cluster.node_timeout_seconds == 7.5  # str env value coerced to float


def test_cluster_enabled_requires_server_db_backend(tmp_path: Path) -> None:
    # SQLite is single-node, so enabling cluster coordination on it is refused (cross-section
    # validator on ServiceSettings). Postgres and SQL Server are the allowed server-DB backends.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlite"\n[cluster]\nenabled = true\n',
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_cluster_enabled_on_postgres_is_ok(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.enabled is True and s.store.backend is StoreBackend.POSTGRES


# --- [store].pool_size default (B13 / ADR 0062) -----------------------------


def test_default_pool_size_is_40(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # B13 / ADR 0062: the unset server-DB pool default is 40 (the higher-N inverted-U optimum; was 5).
    # The single guard against an accidental revert of the default literal.
    monkeypatch.chdir(tmp_path)  # no ./messagefoundry.toml here
    assert load_settings(environ={}).store.pool_size == 40


def test_explicit_pool_size_overrides_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # "Only the unset default moves" — an explicit file value wins, and an env value wins over the file,
    # so no existing config's pool changes under the 5->40 default bump.
    monkeypatch.chdir(tmp_path)
    cfg = _write(tmp_path / "messagefoundry.toml", "[store]\npool_size = 7\n")
    assert load_settings(config_path=cfg, environ={}).store.pool_size == 7  # file wins over default
    # config_path=None picks up ./messagefoundry.toml (pool_size = 7); env must still override it.
    assert load_settings(environ={"MEFOR_STORE_POOL_SIZE": "9"}).store.pool_size == 9


def test_warm_target_at_new_default() -> None:
    # ADR 0062 consequence: the implicit startup warm target scales with the default. At pool_size=40 the
    # unset target is min(39, 20) = 20 (was min(4, 2) = 2 at the old default of 5); an explicit count is
    # still clamped to maxsize-1.
    assert warm_pool_target(40, None) == 20
    assert warm_pool_target(5, None) == 2  # the OLD default's warm target, for contrast
    assert warm_pool_target(40, 4) == 4  # explicit honored: min(4, 39)


def test_cluster_floor_and_default_pool(tmp_path: Path) -> None:
    # The [cluster] pool_size >= 2 floor is untouched by the bump: an explicit pool_size=1 still refuses,
    # and the new default (40) trivially satisfies it.
    bad = _write(
        tmp_path / "bad.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\npool_size = 1\n'
        "[cluster]\nenabled = true\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=bad, environ={})
    ok = _write(
        tmp_path / "ok.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\n",
    )
    s = load_settings(config_path=ok, environ={})
    assert s.store.pool_size == 40 and s.cluster.enabled is True


def test_pool_over_provisioned_warning() -> None:
    # ADR 0062 soft guard (pure policy; the caller skips it on SQLite where there is no pool). The default
    # (40) never warns, at any interface count.
    assert pool_over_provisioned_warning(40, 2) is None
    assert pool_over_provisioned_warning(40, 100) is None
    assert pool_over_provisioned_warning(20, 1) is None  # below the optimum
    # Cliff (>= 80): warns regardless of interface count.
    assert "cliff" in (pool_over_provisioned_warning(80, 200) or "")
    assert pool_over_provisioned_warning(150, 100) is not None
    # Idle over-provision: above the optimum AND well beyond the ~2.5x interface demand.
    assert "over-provisioned" in (pool_over_provisioned_warning(60, 2) or "")  # demand ~5
    # Justified: above the optimum but within the interface demand -> no warning.
    assert pool_over_provisioned_warning(60, 30) is None  # demand ~75 >= 60


def test_cluster_enabled_on_sqlserver_is_ok(tmp_path: Path) -> None:
    # SQL Server backs active-passive HA (the SqlServerCoordinator leadership lease), so cluster
    # coordination is allowed on it too (pool_size >= 2 like any clustered server-DB node).
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "sqlserver"\nserver = "mssql"\ndatabase = "d"\nusername = "u"\n'
        "pool_size = 3\n[cluster]\nenabled = true\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.enabled is True and s.store.backend is StoreBackend.SQLSERVER


def test_cluster_disabled_on_sqlite_is_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The constraint is only on enabled=true; the default SQLite + disabled cluster must load fine.
    monkeypatch.chdir(tmp_path)
    cfg = _write(tmp_path / "messagefoundry.toml", "[cluster]\nenabled = false\n")
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.enabled is False and s.store.backend is StoreBackend.SQLITE


def test_cluster_heartbeat_must_be_positive(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nheartbeat_seconds = 0\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_cluster_node_timeout_must_be_positive(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nnode_timeout_seconds = -1\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_cluster_node_timeout_must_exceed_heartbeat(tmp_path: Path) -> None:
    # A node must beat at least once before it is considered dead; a timeout <= the heartbeat would
    # let Step-4 election mark a live node dead between beats. Refused at config load.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nheartbeat_seconds = 10\nnode_timeout_seconds = 10\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


# --- [cluster] leader election + reclaim (Track B Step 4) -------------------


def test_cluster_reclaim_interval_must_be_positive(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nreclaim_interval_seconds = 0\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_cluster_reclaim_interval_parses(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nreclaim_interval_seconds = 12.5\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.reclaim_interval_seconds == 12.5


def test_cluster_enabled_requires_pool_size_at_least_two(tmp_path: Path) -> None:
    # A clustered node drives concurrent background work (maintenance loop + reclaim sweep + workers)
    # against the pool, so a pool of 1 would serialize everything — refused at config load.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\npool_size = 1\n'
        "[cluster]\nenabled = true\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_cluster_enabled_pool_size_two_is_ok(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\npool_size = 2\n'
        "[cluster]\nenabled = true\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.enabled is True and s.store.pool_size == 2


def test_cluster_disabled_pool_size_one_is_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pool_size>=2 constraint only applies when cluster is enabled; a single-node SQLite deployment
    # with pool_size=1 (the constraint is moot for SQLite anyway) must still load.
    monkeypatch.chdir(tmp_path)
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "[store]\npool_size = 1\n[cluster]\nenabled = false\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.enabled is False and s.store.pool_size == 1


# --- [cluster] leadership lease + self-fence (Workstream A2) -----------------


def test_cluster_lease_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    cfg = _write(tmp_path / "messagefoundry.toml", "")
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.leader_lease_ttl_seconds == 30.0
    assert s.cluster.leader_fence_timeout_seconds == 20.0


def test_cluster_lease_knobs_parse(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\npool_size = 3\n'
        "[cluster]\nenabled = true\nheartbeat_seconds = 5\n"
        "leader_fence_timeout_seconds = 12\nleader_lease_ttl_seconds = 20\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.leader_fence_timeout_seconds == 12.0
    assert s.cluster.leader_lease_ttl_seconds == 20.0


def test_cluster_fence_timeout_must_be_positive(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "[cluster]\nenabled = true\nleader_fence_timeout_seconds = 0\n",
    )
    with pytest.raises(ValidationError):
        load_settings(config_path=cfg, environ={})


def test_cluster_fence_must_be_below_lease_ttl(tmp_path: Path) -> None:
    # The split-brain guard requires fence < TTL (the old leader must stop before the lease can expire).
    # fence == ttl violates it and is refused at config load.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "[cluster]\nenabled = true\nleader_fence_timeout_seconds = 30\nleader_lease_ttl_seconds = 30\n",
    )
    with pytest.raises(ValidationError, match="leader_fence_timeout_seconds"):
        load_settings(config_path=cfg, environ={})


def test_cluster_heartbeat_must_be_below_fence(tmp_path: Path) -> None:
    # heartbeat must be < fence so a single missed renew doesn't fence the leader.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "[cluster]\nenabled = true\nheartbeat_seconds = 20\nleader_fence_timeout_seconds = 20\n"
        "node_timeout_seconds = 40\n",
    )
    with pytest.raises(ValidationError, match="leader_fence_timeout_seconds"):
        load_settings(config_path=cfg, environ={})


# --- [cluster] leader preference / non-promotable standby (ADR 0096) --------


def test_cluster_leader_preference_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Default (no handicap, promotable) — byte-identical to before the knobs existed.
    monkeypatch.chdir(tmp_path)
    s = load_settings(environ={})
    assert s.cluster.acquire_delay_seconds == 0.0
    assert s.cluster.promotable is True


def test_cluster_leader_preference_parses(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nacquire_delay_seconds = 5.0\npromotable = false\n",
    )
    s = load_settings(config_path=cfg, environ={"MEFOR_CLUSTER_ACQUIRE_DELAY_SECONDS": "7.5"})
    assert s.cluster.acquire_delay_seconds == 7.5  # env overrides file
    assert s.cluster.promotable is False


def test_cluster_acquire_delay_must_be_non_negative(tmp_path: Path) -> None:
    # A negative delay would let a node claim BEFORE the lease expires (a two-leader window) — refused.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\nacquire_delay_seconds = -1\n",
    )
    with pytest.raises(ValidationError, match="acquire_delay_seconds"):
        load_settings(config_path=cfg, environ={})


@pytest.mark.parametrize("value", ["3600.5", "86400", "inf", "nan"])
def test_cluster_acquire_delay_has_an_upper_bound(tmp_path: Path, value: str) -> None:
    # BACKLOG #2539: a stepdown pauses the drained node for the longest sibling delay, so a typo of
    # a few extra digits, or a delay that can never be met, would hold that node out for hours or for
    # good. TOML spells the non-finite values `inf` and `nan`.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        f"[cluster]\nenabled = true\nacquire_delay_seconds = {value}\n",
    )
    with pytest.raises(ValidationError, match="between 0 and 3600"):
        load_settings(config_path=cfg, environ={})


def test_cluster_acquire_delay_accepts_the_bound_itself() -> None:
    # The control for the test above: the bound is inclusive, so an hour is still a legal delay.
    assert (
        ClusterSettings(enabled=True, acquire_delay_seconds=3600.0).acquire_delay_seconds == 3600.0
    )


# --- [cluster.vip] engine-managed virtual IP (ADR 0056) ---------------------

_VIP_PG = '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
_VIP_ON = _VIP_PG + "[cluster]\nenabled = true\n[cluster.vip]\nenabled = true\n"
_VIP_USABLE = 'address = "192.0.2.50"\ninterface = "Ethernet0"\n'
_IN_THIS_NETWORK = re.escape("cannot float between nodes: it is in 0.0.0.0/8")


def test_vip_absent_section_is_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # No [cluster.vip] at all: the block is off and resolves no mask, so nothing downstream has
    # anything to act on (AC-6).
    monkeypatch.chdir(tmp_path)
    vip = load_settings(environ={}).cluster.vip
    assert vip.enabled is False
    assert (vip.address, vip.interface, vip.prefix, vip.netmask, vip.mask) == (None,) * 5
    assert vip.gratuitous_arp is True
    assert vip.release_grace_seconds == 2.0


@pytest.mark.parametrize(
    ("body", "refusal"),
    [
        pytest.param(
            "[cluster.vip]\nenabled = true\n" + _VIP_USABLE + "prefix = 24\n",
            r"\[cluster\.vip\]\.enabled requires",
            id="not-clustered-sqlite",
        ),
        pytest.param(
            _VIP_PG + "[cluster.vip]\nenabled = true\n" + _VIP_USABLE + "prefix = 24\n",
            r"\[cluster\.vip\]\.enabled requires",
            id="not-clustered-postgres",
        ),
        pytest.param(
            '[store]\nbackend = "sqlite"\n[cluster]\nenabled = true\n[cluster.vip]\nenabled = true\n'
            + _VIP_USABLE
            + "prefix = 24\n",
            # The existing [cluster] gate refuses this; the VIP block adds no second check for it.
            r"\[cluster\]\.enabled requires \[store\]\.backend",
            id="clustered-on-sqlite",
        ),
        pytest.param(
            _VIP_ON + _VIP_USABLE + 'prefix = 24\nnetmask = "255.255.255.0"\n',
            "not both",
            id="both-mask-forms",
        ),
        pytest.param(_VIP_ON + _VIP_USABLE, "one of prefix or netmask", id="no-mask-form"),
    ],
)
def test_vip_requires_clustered_server_db_and_one_mask_form(
    tmp_path: Path, body: str, refusal: str
) -> None:
    # ADR 0056 AC-8: refuse to LOAD, not fail at the first bind.
    cfg = _write(tmp_path / "messagefoundry.toml", body)
    with pytest.raises(ValidationError, match=refusal):
        load_settings(config_path=cfg, environ={})


@pytest.mark.parametrize(
    ("mask_lines", "wire_mask"),
    [
        ("prefix = 24\n", "255.255.255.0"),
        ('netmask = "255.255.255.0"\n', "255.255.255.0"),
        ("prefix = 32\n", "255.255.255.255"),  # a /32 has no network or broadcast address to refuse
    ],
)
def test_vip_on_a_clustered_server_db_loads_with_one_wire_mask(
    tmp_path: Path, mask_lines: str, wire_mask: str
) -> None:
    # The positive control for the refusals above, and the pin on the wire form: either mask spelling
    # resolves to the one dotted-decimal string the helper's bind request carries.
    cfg = _write(tmp_path / "messagefoundry.toml", _VIP_ON + _VIP_USABLE + mask_lines)
    vip = load_settings(config_path=cfg, environ={}).cluster.vip
    assert vip.enabled is True
    assert (vip.address, vip.interface) == ("192.0.2.50", "Ethernet0")
    assert vip.mask == wire_mask


def test_vip_switched_off_block_is_a_no_op(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # enabled = false is a complete no-op (AC-6): not clustered, SQLite, both mask forms and garbage
    # values still load, and nothing is logged about the VIP.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[cluster.vip]\nenabled = false\naddress = "not-an-address"\ninterface = ""\n'
        'prefix = 99\nnetmask = "0.0.0.255"\nrelease_grace_seconds = -5\n',
    )
    with caplog.at_level("WARNING", logger="messagefoundry.config.settings"):
        s = load_settings(config_path=cfg, environ={})
    assert s.cluster.vip.enabled is False and s.cluster.enabled is False
    assert not any("[cluster.vip]" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize(
    ("lines", "refusal"),
    [
        ('interface = "Ethernet0"\nprefix = 24\n', "address is required"),
        ('address = "192.0.2"\ninterface = "Ethernet0"\nprefix = 24\n', "IPv4 address"),
        ('address = "2001:db8::50"\ninterface = "Ethernet0"\nprefix = 24\n', "IPv4 address"),
        ('address = "127.0.0.1"\ninterface = "Ethernet0"\nprefix = 24\n', "float.*it is loopback"),
        ('address = "169.254.10.10"\ninterface = "Ethernet0"\nprefix = 24\n', "it is link-local"),
        ('address = "224.0.0.251"\ninterface = "Ethernet0"\nprefix = 24\n', "it is multicast"),
        ('address = "255.255.255.255"\ninterface = "Ethernet0"\nprefix = 24\n', "it is reserved"),
        # The whole 0.0.0.0/8 block, not only 0.0.0.0 (BACKLOG #5132).
        ('address = "0.0.0.0"\ninterface = "Ethernet0"\nprefix = 24\n', _IN_THIS_NETWORK),
        ('address = "0.1.2.3"\ninterface = "Ethernet0"\nprefix = 24\n', _IN_THIS_NETWORK),
        ('address = "0.255.255.254"\ninterface = "Ethernet0"\nprefix = 24\n', _IN_THIS_NETWORK),
        ('address = "192.0.2.0"\ninterface = "Ethernet0"\nprefix = 24\n', "network or broadcast"),
        ('address = "192.0.2.255"\ninterface = "Ethernet0"\nprefix = 24\n', "network or broadcast"),
        (_VIP_USABLE + "prefix = 0\n", "prefix must be 1-32"),
        (_VIP_USABLE + "prefix = 33\n", "prefix must be 1-32"),
        (_VIP_USABLE + 'netmask = "255.0.255.0"\n', "netmask must be"),  # not contiguous
        (_VIP_USABLE + 'netmask = "0.0.0.255"\n', "netmask must be"),  # a hostmask, read as /24
        (_VIP_USABLE + 'netmask = "24"\n', "netmask must be"),  # a prefix in the netmask key
        ('address = "192.0.2.50"\nprefix = 24\n', "interface is required"),
        ('address = "192.0.2.50"\ninterface = "   "\nprefix = 24\n', "interface is required"),
        ('address = "192.0.2.50"\ninterface = " Ethernet0"\nprefix = 24\n', "whitespace"),
        ('address = "192.0.2.50"\ninterface = "Ether\\"net0"\nprefix = 24\n', "double quote"),
        ('address = "192.0.2.50"\ninterface = "Ether\\tnet0"\nprefix = 24\n', "non-printable"),
        (
            _VIP_USABLE + "prefix = 24\nrelease_grace_seconds = -1\n",
            r"release_grace_seconds must be >= 0",
        ),
    ],
)
def test_vip_enabled_block_refuses_what_could_not_be_bound(
    tmp_path: Path, lines: str, refusal: str
) -> None:
    cfg = _write(tmp_path / "messagefoundry.toml", _VIP_ON + lines)
    with pytest.raises(ValidationError, match=refusal):
        load_settings(config_path=cfg, environ={})


def test_vip_first_address_past_the_this_network_block_loads(tmp_path: Path) -> None:
    # The boundary control for the 0.0.0.0/8 refusals above (BACKLOG #5132): a check wider than the
    # one block would refuse this too. A /32 has no network address to refuse, so the true first
    # address past the block is the control. Built from its integer, so no routable literal sits in
    # the tree.
    first_past = str(ipaddress.IPv4Address(1 << 24))
    lines = f'address = "{first_past}"\ninterface = "Ethernet0"\nprefix = 32\n'
    cfg = _write(tmp_path / "messagefoundry.toml", _VIP_ON + lines)
    assert load_settings(config_path=cfg, environ={}).cluster.vip.address == first_past


def test_vip_release_grace_must_end_inside_the_fence_timeout(tmp_path: Path) -> None:
    # A grace at the fence timeout (20s by default) could outlast the promoting node's own term.
    base = _VIP_ON + _VIP_USABLE + "prefix = 24\n"
    at_fence = _write(tmp_path / "at.toml", base + "release_grace_seconds = 20\n")
    with pytest.raises(ValidationError, match="release_grace_seconds"):
        load_settings(config_path=at_fence, environ={})
    # Zero is allowed: announce as soon as the node leads.
    zero = _write(tmp_path / "zero.toml", base + "release_grace_seconds = 0\n")
    assert load_settings(config_path=zero, environ={}).cluster.vip.release_grace_seconds == 0.0


def test_vip_default_grace_is_held_to_the_same_bound(tmp_path: Path) -> None:
    # The bound applies to the DEFAULT as well. The block is new and opt-in, so no existing config can
    # break, and a silently accepted default would be the one value nobody chose.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        _VIP_PG
        + "[cluster]\nenabled = true\nheartbeat_seconds = 1\nleader_fence_timeout_seconds = 2\n"
        # The renew clamp must fit this tightened pair's own margin (3 - 2 - a 0.4 fence tick = 0.6),
        # or ClusterSettings._renew_fits_the_margin refuses the config first and this test would be
        # asserting on the wrong refusal. Named here so the fence/TTL values stay the subject.
        + "leader_lease_ttl_seconds = 3\nlease_renew_timeout_seconds = 0.5\n[cluster.vip]\n"
        + "enabled = true\n"
        + _VIP_USABLE
        + "prefix = 24\n",
    )
    with pytest.raises(ValidationError, match="release_grace_seconds"):
        load_settings(config_path=cfg, environ={})


def test_vip_unknown_key_is_refused_by_its_dotted_table(tmp_path: Path) -> None:
    # The loader's unknown-key refusal descends into [cluster.vip]; a typo there would otherwise drop
    # silently. It applies to a switched-off block too, as it does in every section.
    cfg = _write(
        tmp_path / "messagefoundry.toml", '[cluster.vip]\nenabled = false\nadress = "192.0.2.50"\n'
    )
    with pytest.raises(ValueError, match=r"\[cluster\.vip\]\.adress \(did you mean 'address'\?\)"):
        load_settings(config_path=cfg, environ={})


def test_vip_enabled_warns_that_nothing_moves_the_address(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # Configuration only in this build: an operator who switches it on must be told the address will
    # not move, rather than find out at the first failover.
    cfg = _write(tmp_path / "messagefoundry.toml", _VIP_ON + _VIP_USABLE + "prefix = 24\n")
    with caplog.at_level("WARNING", logger="messagefoundry.config.settings"):
        load_settings(config_path=cfg, environ={})
    assert any("[cluster.vip]" in r.getMessage() for r in caplog.records)


# --- [dr] + [cluster] mutual-exclusion guard (ADR 0096 rider) ------


def test_dr_enabled_but_not_activated_with_cluster_is_rejected(tmp_path: Path) -> None:
    # vault BACKLOG #3263. This loaded before. A DR box starts passive (ADR 0048, BACKLOG #5965):
    # it binds no listener and delivers nothing. As a cluster member it could win the lease and
    # serve nothing, and POST /dr/activate would make it a lease-contending DR box that could drive
    # the primary store cross-WAN.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\n[dr]\nenabled = true\n"
        "seed_archive = 'seed.mfbak'\n",
    )
    with pytest.raises(ValidationError, match=r"\[dr\]\.enabled cannot be combined"):
        load_settings(config_path=cfg, environ={})


def test_a_cluster_member_with_dr_off_loads(tmp_path: Path) -> None:
    # The control for the refusal above: the same file with [dr] off loads.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[cluster]\nenabled = true\n[dr]\nenabled = false\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.cluster.enabled is True and s.dr.enabled is False


def test_dr_box_without_cluster_is_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The classic DR posture: a DR box with [cluster] disabled — must load fine.
    monkeypatch.chdir(tmp_path)
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "[dr]\nenabled = true\nseed_archive = 'seed.mfbak'\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.dr.enabled is True and s.cluster.enabled is False


# --- [integrity] startup self-attestation (ADR 0041 D3) + dual-control config_reload (D2) ----


def test_integrity_defaults_are_safe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Safe defaults: attestation ON but alert-only (never blocks startup) — an existing deployment is
    # byte-unchanged. (The check is a no-op off an editable install regardless; see integrity.py.)
    monkeypatch.chdir(tmp_path)
    s = load_settings(environ={})
    assert s.integrity.enabled is True
    assert s.integrity.fail_closed_on_drift is False


def test_integrity_fail_closed_loads_from_file(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        "[integrity]\nenabled = true\nfail_closed_on_drift = true\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.integrity.fail_closed_on_drift is True


def test_config_reload_is_gateable_but_not_a_default_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ADR 0041 D2: config_reload is a VALID gated operation, but NOT enabled by default — turning
    # [approvals] on for replay/purge must not silently start holding every reload (deny-by-default).
    monkeypatch.chdir(tmp_path)
    default = load_settings(environ={})
    assert "config_reload" not in default.approvals.operations
    # ...and it can be opted in explicitly without a validation error.
    cfg = _write(
        tmp_path / "messagefoundry.toml",
        '[approvals]\nenabled = true\noperations = ["config_reload", "connection_purge"]\n',
    )
    s = load_settings(config_path=cfg, environ={})
    assert "config_reload" in s.approvals.operations


# --- [backup] DR backup settings (ADR 0049, #60) ----------------------------


def test_backup_defaults() -> None:
    s = load_settings(environ={})
    b = s.backup
    assert b.enabled is False
    assert b.schedule_at == "02:00"
    assert b.retention_keep == 7
    assert b.snapshot_method == "vacuum_into"
    assert b.verify_after_backup is True
    assert b.full_restore_verify is False
    assert b.config_only_on_server_db is True


def test_backup_env_resolution_via_mefor_backup_prefix(tmp_path: Path) -> None:
    # AC: 'backup' is in _SECTIONS, so MEFOR_BACKUP_* env overrides resolve.
    env = {
        "MEFOR_BACKUP_ENABLED": "true",
        "MEFOR_BACKUP_DESTINATION": str(tmp_path / "nas"),
        "MEFOR_BACKUP_RETENTION_KEEP": "3",
        "MEFOR_BACKUP_SNAPSHOT_METHOD": "online_backup",
    }
    s = load_settings(environ=env)
    assert s.backup.enabled is True
    assert s.backup.destination == str(tmp_path / "nas")
    assert s.backup.retention_keep == 3
    assert s.backup.snapshot_method == "online_backup"


def test_invalid_backup_settings_rejected(tmp_path: Path) -> None:
    # AC-8: enabled with an empty destination is rejected.
    cfg = _write(tmp_path / "a.toml", "[backup]\nenabled = true\ndestination = ''\n")
    with pytest.raises((ValueError, ValidationError)):
        load_settings(config_path=cfg, environ={})

    # An unknown snapshot_method is rejected.
    cfg = _write(
        tmp_path / "b.toml",
        f"[backup]\nenabled = true\ndestination = '{tmp_path.as_posix()}'\nsnapshot_method = 'rsync'\n",
    )
    with pytest.raises((ValueError, ValidationError)):
        load_settings(config_path=cfg, environ={})

    # A non-HH:MM schedule_at is rejected.
    cfg = _write(
        tmp_path / "c.toml",
        f"[backup]\nenabled = true\ndestination = '{tmp_path.as_posix()}'\nschedule_at = '25:99'\n",
    )
    with pytest.raises((ValueError, ValidationError)):
        load_settings(config_path=cfg, environ={})

    # A negative retention_keep is rejected.
    cfg = _write(
        tmp_path / "d.toml",
        f"[backup]\nenabled = true\ndestination = '{tmp_path.as_posix()}'\nretention_keep = -1\n",
    )
    with pytest.raises((ValueError, ValidationError)):
        load_settings(config_path=cfg, environ={})

    # A cloud-URL destination is rejected (no cloud target — no new egress).
    cfg = _write(
        tmp_path / "e.toml",
        "[backup]\nenabled = true\ndestination = 's3://my-bucket/backups'\n",
    )
    with pytest.raises((ValueError, ValidationError)):
        load_settings(config_path=cfg, environ={})


def test_backup_failed_is_a_valid_alert_rule_event_type(tmp_path: Path) -> None:
    cfg = _write(
        tmp_path / "f.toml",
        '[[alerts.rules]]\nevent_type = "backup_failed"\nseverity = "critical"\n',
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.alerts.rules[0].event_type == "backup_failed"


def test_delivery_priority_default_and_dr_section(tmp_path: Path) -> None:
    # [delivery].priority + [dr] load and default as decided (ADR 0048, #61).
    s = load_settings(config_path=_write(tmp_path / "g.toml", ""), environ={})
    assert s.delivery.priority.value == "normal"  # global default
    assert s.dr.enabled is False  # opt-in, no-op by default
    assert s.dr.priority_threshold.value == "critical"  # owner-locked default
    assert s.dr.activation_mode.value == "manual"  # only mode built this slice

    cfg = _write(
        tmp_path / "h.toml",
        "[delivery]\npriority = 'critical'\n"
        "[dr]\nenabled = true\npriority_threshold = 'normal'\n"
        "seed_archive = 'seed.mfbak'\ntakeover_hook = 'echo ok'\ntakeover_timeout_seconds = 5\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.delivery.priority.value == "critical"
    assert s.dr.enabled and s.dr.priority_threshold.value == "normal"
    assert s.dr.takeover_hook == "echo ok"


def test_invalid_priority_and_dr_settings_rejected(tmp_path: Path) -> None:
    # AC-10: an unknown [delivery].priority, an unknown/not-yet-supported [dr] value, an invalid
    # threshold, a blank hook, or a cloud-URL seed all FAIL config load (never a silent default).
    bad_configs = [
        "[delivery]\npriority = 'urgent'\n",  # unknown tier
        "[dr]\npriority_threshold = 'bogus'\n",  # invalid threshold
        # not-yet-supported (deferred) mode; the seed keeps the seed refusal out of the way
        "[dr]\nenabled = true\nseed_archive = 'seed.mfbak'\nactivation_mode = 'auto'\n",
        "[dr]\ntakeover_hook = '   '\n",  # blank-but-present hook
        "[dr]\ntakeover_timeout_seconds = 0\n",  # non-positive timeout
        "[dr]\nseed_archive = 's3://bucket/seed.mfbak'\n",  # cloud seed source
        "[dr]\nseed_dir = 's3://bucket/seeds'\n",  # vault BACKLOG #2581: cloud seed directory
        "[dr]\nseed_dir = 'seeds'\n",  # a relative directory would hang off the working directory
        "[dr]\nrestore_token = 'https://x/token.json'\n",  # BACKLOG #223: cloud restore-token source
    ]
    for i, body in enumerate(bad_configs):
        cfg = _write(tmp_path / f"bad_dr_{i}.toml", body)
        with pytest.raises((ValueError, ValidationError)):
            load_settings(config_path=cfg, environ={})


def test_dr_restore_token_local_path_parses(tmp_path: Path) -> None:
    # BACKLOG #223 / ADR 0102: a LOCAL restore-token path parses (default "" = OFF, byte-identical to
    # #102); a cloud URL is the only rejected form (covered above).
    assert DrSettings().restore_token == ""  # opt-in default OFF
    # A server-DB store: on SQLite no check reads the token, so it is refused (BACKLOG #5965).
    cfg = _write(
        tmp_path / "dr_token.toml",
        '[store]\nbackend = "postgres"\nserver = "pg"\ndatabase = "d"\nusername = "u"\n'
        "[dr]\nenabled = true\nseed_archive = 'seed.mfbak'\nrestore_token = 'D:/dr/restore.token'\n",
    )
    s = load_settings(config_path=cfg, environ={})
    assert s.dr.restore_token == "D:/dr/restore.token"


def test_dr_seed_dir_parses_and_defaults_off(tmp_path: Path) -> None:
    # Vault BACKLOG #2581: "" (the default) means a request may name no archive at all. A local
    # path parses; a cloud URL is the only rejected form (covered above).
    assert DrSettings().seed_dir == ""
    seeds = (tmp_path / "seeds").as_posix()  # absolute on the platform running the test
    cfg = _write(tmp_path / "dr_seed_dir.toml", f"[dr]\nenabled = true\nseed_dir = '{seeds}'\n")
    assert load_settings(config_path=cfg, environ={}).dr.seed_dir == seeds
    # Blank-but-present is refused, as seed_archive's is (BACKLOG #5965). It must never reach the
    # engine as a path, where it would resolve to the working directory.
    with pytest.raises(ValidationError, match=r"\[dr\]\.seed_dir must be a non-blank path"):
        DrSettings(seed_dir="   ")
    # "Absolute" is this platform's. A rooted path with no drive is relative on Windows, and a
    # drive-letter path is a relative name anywhere else.
    other_platform = "/srv/dr/seeds" if os.name == "nt" else "D:/dr/seeds"
    with pytest.raises(ValidationError):
        DrSettings(seed_dir=other_platform)


def test_auth_mfa_secure_defaults_and_totp_skew_validation() -> None:
    # BACKLOG #187 secure-by-default posture: MFA required for the Administrator role, and a STRICT
    # (current-step-only) TOTP verify window out of the box.
    d = AuthSettings()
    assert d.require_mfa is True
    assert d.totp_skew_steps == 0
    # Documented org opt-outs parse.
    assert AuthSettings(require_mfa=False).require_mfa is False
    assert AuthSettings(totp_skew_steps=1).totp_skew_steps == 1
    assert AuthSettings(totp_skew_steps=2).totp_skew_steps == 2
    # The window is bounded 0..2 — a negative or over-wide window is rejected (an over-wide window
    # materially weakens replay resistance).
    for bad in (-1, 3):
        with pytest.raises(ValidationError):
            AuthSettings(totp_skew_steps=bad)


def test_copy_on_send_default_is_on() -> None:
    """ADR 0104 / BACKLOG #230: copy-on-Send is now default-ON — the default-flip gate is satisfied (estate
    scan: 1/152 handlers affected; Message.copy() is copy-on-write, so the common path is zero-copy). A
    default config snapshots each Send at construction; set [pipeline].snapshot_on_send = false to opt out."""
    assert load_settings(environ={}).pipeline.snapshot_on_send is True
    assert (
        load_settings(
            environ={"MEFOR_PIPELINE_SNAPSHOT_ON_SEND": "false"}
        ).pipeline.snapshot_on_send
        is False
    )


# --- ASVS 3.4.1: HSTS must not be emitted for an origin the browser will discard it for -------------


@pytest.mark.parametrize(
    "origin",
    [
        "https://10.20.30.40:8443",
        "https://192.168.1.10",
        "https://[2001:db8::1]",
        "https://[::1]:8443",
    ],
)
def test_an_ip_literal_public_origin_is_refused_under_a_declared_tls_posture(origin: str) -> None:
    """RFC 6797 §8.1.1: a UA **MUST NOT** note an IP-literal host as a Known HSTS Host.

    So for an IP-literal `public_origin` the engine's `Strict-Transport-Security` header is required
    to be DISCARDED by every conforming browser — the console would have no HTTPS-downgrade
    protection while the header, the config and the scorecard all reported the control as present.
    A control that reports success while doing nothing is worse than an absent one, because nothing
    prompts anyone to look.

    Mutation: delete the IP-literal block in `_check_tls_cert_dependency`. Red: DID NOT RAISE.
    """
    with pytest.raises(ValidationError, match="IP literal"):
        ApiSettings(
            public_origin=origin,
            tls_terminated_upstream=True,
            trusted_proxies=["127.0.0.1"],
            serve_ui=True,
        )


def test_a_dns_public_origin_is_accepted_under_a_declared_tls_posture() -> None:
    """The positive control. Without it the refusal above could be over-broad and nothing would say so.

    Mutation: refuse every host rather than only IP literals. Red: this raises."""
    s = ApiSettings(
        public_origin="https://ops.example.com",
        tls_terminated_upstream=True,
        trusted_proxies=["127.0.0.1"],
        serve_ui=True,
    )
    assert s.public_origin == "https://ops.example.com"


def test_an_ip_literal_origin_is_still_fine_with_no_tls_posture_declared() -> None:
    """The boundary that keeps this shippable. A loopback dev flow declares no TLS posture, emits no
    HSTS, and must stay working — the refusal is about a header that would be silently discarded, not
    about IP literals as such.

    Mutation: drop the `tls_terminated_upstream or tls_enabled` condition. Red: this raises, and every
    developer running on 127.0.0.1 is locked out."""
    s = ApiSettings(public_origin="http://127.0.0.1:8765", serve_ui=True)
    assert s.public_origin == "http://127.0.0.1:8765"


@pytest.mark.parametrize("bad", [0, -1, -100])
def test_retry_max_attempts_below_one_is_refused_at_load(bad: int) -> None:  # #1217
    """`0` loaded clean and dead-lettered on the FIRST failure, while READING like "no limit".

    The delivery check is ``item.attempts >= max_attempts`` against a POST-increment count, so a
    configured `0` means give up immediately -- the opposite of what an operator writing `0` in a
    retry field almost certainly intends, and the opposite of what `None` means two lines above it.
    A negative value was equally accepted and equally silent.

    Refused at LOAD rather than clamped, because a silently-corrected setting is a setting the
    operator never learns was wrong.
    """
    with pytest.raises(ValidationError):
        DeliverySettings(retry_max_attempts=bad)


def test_retry_forever_and_the_finite_default_both_survive_the_floor() -> None:  # #1217
    """The negative control, and it guards the two values the floor must NOT touch.

    `None` is retry-forever and is a legitimate, documented posture -- a floor that refused it would
    remove a capability while claiming to add a guard. `100` is the finite default #1051 set, and the
    settings model mirrors `RetryPolicy`'s; a test already guards that sync and the two must move
    together.
    """
    assert DeliverySettings(retry_max_attempts=None).retry_max_attempts is None
    assert DeliverySettings().retry_max_attempts == 100
    assert DeliverySettings(retry_max_attempts=1).retry_max_attempts == 1


# --- BACKLOG #1217 half 2: the "forever" string spelling ------------------------------------
#
# Half 1 (above) floored the operator-facing int|None field. Half 2 is the part that was left
# open: TOML has no null literal and an env var is always a string, so `None` (retry-forever) was
# reachable from code-first Python only. Adopted here absent an owner ruling (see the PR body):
# the string spelling "forever" is coerced to `None`, case-insensitively, everywhere this field is
# populated from text -- the Python constructor, a TOML file, and MEFOR_DELIVERY_RETRY_MAX_ATTEMPTS.


@pytest.mark.parametrize("spelling", ["forever", "Forever", "FOREVER", " forever ", " FoReVeR "])
def test_retry_forever_string_spelling_is_case_and_whitespace_insensitive(
    spelling: str,
) -> None:  # #1217
    """Pins the case decision explicitly, both ways -- accepted here, rejected below for anything
    that isn't this one word."""
    # model_validate: the string is the TOML-shaped input under test, not a typed keyword.
    assert (
        DeliverySettings.model_validate({"retry_max_attempts": spelling}).retry_max_attempts is None
    )


def test_retry_forever_spelling_loads_from_a_toml_file(tmp_path: Path) -> None:  # #1217
    cfg = _write(tmp_path / "retry-forever.toml", '[delivery]\nretry_max_attempts = "forever"\n')
    s = load_settings(config_path=cfg, environ={})
    assert s.delivery.retry_max_attempts is None


def test_retry_forever_spelling_loads_from_the_env_var(tmp_path: Path) -> None:  # #1217
    cfg = _write(tmp_path / "empty.toml", "")
    s = load_settings(config_path=cfg, environ={"MEFOR_DELIVERY_RETRY_MAX_ATTEMPTS": "forever"})
    assert s.delivery.retry_max_attempts is None


@pytest.mark.parametrize("bad", ["sometimes", "never", "always", ""])
def test_retry_max_attempts_still_refuses_a_garbage_string(bad: str) -> None:  # #1217
    """The new spelling is exactly one word -- anything else must still fail closed exactly as it
    did before this item, never silently fall back to a default or to retry-forever."""
    with pytest.raises(ValidationError):
        DeliverySettings.model_validate({"retry_max_attempts": bad})


def test_retry_max_attempts_as_a_quoted_number_still_hits_the_floor() -> None:  # #1217
    """A quoted `"0"` is not the word "forever", so it must fall through to the SAME `ge=1` floor a
    bare `0` hits -- the new validator must not accidentally widen what a string can smuggle past it."""
    with pytest.raises(ValidationError):
        DeliverySettings.model_validate({"retry_max_attempts": "0"})


def test_retry_forever_loads_from_a_file_named_messagefoundry_toml(tmp_path: Path) -> None:  # #1217
    """#1217 review finding 1. The test above proves the `[delivery]` table parses; this one pins the
    FILE the docs send an operator to. The first cut of half 2 named connections.toml, which refuses
    a `[delivery]` table outright (tests/test_retry_cap_default.py drives that refusal), so the
    documented instruction produced a startup error. Uses the real default filename and asserts it is
    the default, so a rename moves the docs and this test together."""
    assert _DEFAULT_FILE == "messagefoundry.toml", (
        "the default settings file was renamed; docs/CONFIGURATION.md, docs/CONNECTIONS.md and "
        "docs/USER-GUIDE.md all name it by hand in the retry-forever passage"
    )
    cfg = _write(tmp_path / _DEFAULT_FILE, '[delivery]\nretry_max_attempts = "forever"\n')
    assert load_settings(config_path=cfg, environ={}).delivery.retry_max_attempts is None


# --- BACKLOG #1997: each CRL setting names ITSELF on a missing or blank path -------------------------

#: (TOML section, key, the name the refusal must carry): every service setting handed to
#: harden_crl_check. [store].ssl_crl_file already had its validator; it is listed so that one table
#: carries the set, which the next test checks against the models' field names.
_CRL_KNOBS = [
    pytest.param("api", "tls_client_crl_file", "[api].tls_client_crl_file", id="api"),
    pytest.param("tls", "crl_file", "[tls].crl_file", id="tls"),
    pytest.param("logging", "forward_tls_crl_file", "[logging].forward_tls_crl_file", id="logging"),
    pytest.param("auth", "oidc_tls_crl_file", "[auth].oidc_tls_crl_file", id="auth"),
    pytest.param("auth", "ad_tls_crl_file", "[auth].ad_tls_crl_file", id="auth-ad"),
    pytest.param("store", "ssl_crl_file", "[store].ssl_crl_file", id="store"),
]


def _toml(section: str, key: str, value: str) -> str:
    # json.dumps writes a valid TOML basic string for any path, backslashes and quotes included.
    return f"[{section}]\n{key} = {json.dumps(value)}\n"


def test_the_crl_table_lists_every_crl_file_field() -> None:
    """A new field named ``*crl_file`` on a top-level section model, added without a row here, fails
    this test. That is at least the naming the existing five share. A CRL setting named otherwise,
    or on a nested sub-table, is not caught, so this is a tripwire and not a proof of coverage."""
    found = {
        (section, key)
        for section, model in _section_models().items()
        for key in model.model_fields
        if key.endswith("crl_file")
    }
    assert found == {(p.values[0], p.values[1]) for p in _CRL_KNOBS}


@pytest.mark.parametrize(("section", "key", "name"), _CRL_KNOBS)
def test_a_missing_crl_path_is_refused_at_load_naming_its_own_setting(
    tmp_path: Path, section: str, key: str, name: str
) -> None:
    """harden_crl_check refuses a missing file too, but only when the hop's context is built, and
    until BACKLOG #299 its refusal began "[tls] crl file" for every caller. That sent an operator
    who mistyped [api].tls_client_crl_file to go and fix [tls].crl_file. The load-time refusal
    names the setting the operator wrote, and since BACKLOG #5111 not the value, which has not
    been shown to be a path."""
    absent = tmp_path / "absent-crl-canary5111.pem"
    cfg = _write(tmp_path / "messagefoundry.toml", _toml(section, key, str(absent)))
    with pytest.raises(ValidationError) as excinfo:
        load_settings(config_path=cfg, environ={})
    assert f"{name} must be the path of an existing file" in str(excinfo.value)
    assert "canary5111" not in str(excinfo.value)


@pytest.mark.parametrize(("section", "key", "name"), _CRL_KNOBS)
@pytest.mark.parametrize("blank", ["", "  "])
def test_a_blank_crl_path_is_refused_at_load_naming_its_own_setting(
    tmp_path: Path, section: str, key: str, name: str, blank: str
) -> None:
    """None is the only spelling of "no CRL". A blank value, such as an environment variable set to
    nothing, reached harden_crl_check on some hops and read as unset on others."""
    cfg = _write(tmp_path / "messagefoundry.toml", _toml(section, key, blank))
    with pytest.raises(ValidationError, match=rf"{re.escape(name)} is set but empty"):
        load_settings(config_path=cfg, environ={})


#: The settings a CRL knob needs beside it to load at all: the client CRL acts only under in-process
#: mTLS (BACKLOG #5315), and the forwarder's only on verified TLS-syslog (BACKLOG #5316).
_CRL_COMPANIONS = {
    "api": 'tls_cert_file = "server.pem"\ntls_client_ca_file = "client-ca.pem"\n',
    "logging": 'forward_host = "siem.local"\nforward_protocol = "tls"\n'
    'forward_tls_ca_file = "siem-ca.pem"\n',
}


@pytest.mark.parametrize(("section", "key", "name"), [p for p in _CRL_KNOBS if p.id != "store"])
def test_an_existing_crl_path_loads_on_each_setting(
    tmp_path: Path, section: str, key: str, name: str
) -> None:
    """The positive control: the same setting with a real file loads, so the refusals above are
    about the path and not the setting. The store is left out because it also needs the postgres
    backend and its server fields; test_hop_refusal_revocation.py covers it."""
    crl = _write(tmp_path / "crl.pem", "placeholder")
    body = _toml(section, key, str(crl)) + _CRL_COMPANIONS.get(section, "")
    cfg = _write(tmp_path / "messagefoundry.toml", body)
    loaded = load_settings(config_path=cfg, environ={})
    assert getattr(getattr(loaded, section), key) == str(crl), name


# --- BACKLOG #5315: the client-CA pin and the client CRL need the client CA they act on --------------


@pytest.mark.parametrize("field", ["tls_client_ca_pin", "tls_client_crl_file"])
def test_a_client_pin_or_crl_without_the_client_ca_is_refused_at_load(
    tmp_path: Path, field: str
) -> None:
    """Without [api].tls_client_ca_file the server asks for no client certificate, so the pin and
    the CRL would load and enforce nothing. Red under: the refusal removed, where both load."""
    value = "ab" * 32 if field == "tls_client_ca_pin" else str(_write(tmp_path / "c.pem", "x"))
    refusal = rf"\[api\]\.{field} requires \[api\]\.tls_client_ca_file"
    with pytest.raises(ValidationError, match=refusal):
        ApiSettings.model_validate({"tls_cert_file": "server.pem", field: value})
    # The control: the same value beside the client CA it acts on loads unchanged.
    loaded = ApiSettings.model_validate(
        {"tls_cert_file": "server.pem", "tls_client_ca_file": "client-ca.pem", field: value}
    )
    assert getattr(loaded, field) == value
