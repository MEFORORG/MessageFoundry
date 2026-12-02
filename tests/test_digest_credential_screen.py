# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""HTTP Digest refuses a user or password urllib cannot answer with (vault BACKLOG #7016).

The rule, and why, is on ``refuse_http_digest_conflicts``. Every credential here is synthetic.
"""

from __future__ import annotations

import urllib.request
from collections.abc import Callable

import pytest

from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    FHIR,
    ConnectionSpec,
    Rest,
    Soap,
    env,
    resolve_env_settings,
)
from messagefoundry.transports import build_destination
from messagefoundry.transports.http_auth import (
    HttpAuthError,
    digest_handler_from_settings,
    refuse_http_digest_conflicts,
    with_http_digest,
)

URL = "https://api.example.invalid/ingest"
_CHALLENGE = {"realm": "r", "nonce": "n", "qop": "auth", "algorithm": "SHA-256"}
# Text only the character refusals carry, so the missing-value refusal ("requires a non-blank
# 'http_auth_user'") cannot pass for one.
_USER_REFUSAL = "http_auth_user cannot be written into an HTTP Digest response"
_PASSWORD_REFUSAL = "http_auth_password holds a character that is not ASCII"


def _settings(user: str, password: str = "synthetic-pw") -> dict[str, object]:
    return {"http_auth": "digest", "http_auth_user": user, "http_auth_password": password}


@pytest.mark.parametrize(
    "user",
    [
        'svc", realm="other',
        "svc\r\nX-Extra: 1",
        "svc\nuser",
        "ends-in\\",
        "tab\tuser",
        "nul\x00user",
        "del\x7fuser",
        "café",
        "svc\ud800",
    ],
)
def test_a_user_the_digest_header_cannot_carry_is_refused(user: str) -> None:
    with pytest.raises(HttpAuthError) as ei:
        refuse_http_digest_conflicts(_settings(user))
    message = str(ei.value)
    assert _USER_REFUSAL in message
    assert user not in message


@pytest.mark.parametrize("password", ["pässword", "pw\ud800"])
def test_a_password_urllib_cannot_hash_is_refused_by_name(password: str) -> None:
    with pytest.raises(HttpAuthError) as ei:
        digest_handler_from_settings(_settings("svc", password), url=URL)
    message = str(ei.value)
    assert _PASSWORD_REFUSAL in message
    assert password not in message


@pytest.mark.parametrize(
    ("user", "password", "refused"),
    [
        (b"svc", "pw", "http_auth_user must be a string, not bytes"),
        ("svc", 1234, "http_auth_password must be a string, not int"),
        (["svc"], "pw", "http_auth_user must be a string, not list"),
        # A TOML boolean or number is not coerced: 1234 is refused, not sent as "1234".
        (True, "pw", "http_auth_user must be a string, not bool"),
        (1234, "pw", "http_auth_user must be a string, not int"),
        # A falsy number or boolean is named as a type too, not reported as missing.
        (False, "pw", "http_auth_user must be a string, not bool"),
        ("svc", 0, "http_auth_password must be a string, not int"),
        ("svc", 0.0, "http_auth_password must be a string, not float"),
    ],
)
def test_a_value_that_is_not_a_string_is_refused_by_setting_type_and_remedy(
    user: object, password: object, refused: str
) -> None:
    s = {"http_auth": "digest", "http_auth_user": user, "http_auth_password": password}
    with pytest.raises(HttpAuthError) as ei:
        refuse_http_digest_conflicts(s)
    message = str(ei.value)
    # The refusal names the setting and its type, and the remedy, never the value.
    assert refused in message
    assert "1234" not in message and "svc" not in message
    for value in (user, password):
        if not isinstance(value, str):
            assert repr(value) not in message
    if refused.startswith("http_auth_password"):
        _assert_the_password_remedy_keeps_it_out_of_files_and_code(message)
        return
    assert "; pass a str. Where env() supplies it, change the value: quote it in the " in message
    assert "environment TOML file, or choose one TOML does not read as a number" in message
    assert "drop an env() cast= that returns a non-string, and give an env() default= a string" in (
        message
    )
    # Vault BACKLOG #7016: no string cast is offered as the fix, since it rewrites a TOML boolean
    # or a float rather than keeping the value as written.
    assert "keeps only a plain decimal integer" not in message


def _assert_the_password_remedy_keeps_it_out_of_files_and_code(message: str) -> None:
    # Vault BACKLOG #7016: the password's remedy never sends a secret to the versioned environment
    # TOML file or to an env() default= in code; it names the variable and, under an NSSM
    # service that refuses that variable, the secrets directory.
    assert "MEFOR_VALUE_<KEY>" in message
    assert "secrets directory (MEFOR_SECRETS_DIRECTORY)" in message
    assert "NSSM" in message
    assert "quote it in the environment TOML" not in message
    assert "default=" not in message
    assert "TOML" not in message


@pytest.mark.parametrize("password", [1234, 0, 0.0, True, b"pw", ["pw"]])
def test_a_password_that_is_not_a_string_names_the_variable_not_the_file(password: object) -> None:
    with pytest.raises(HttpAuthError) as ei:
        refuse_http_digest_conflicts(_settings("svc", password))  # type: ignore[arg-type]
    message = str(ei.value)
    assert f"http_auth_password must be a string, not {type(password).__name__}" in message
    _assert_the_password_remedy_keeps_it_out_of_files_and_code(message)
    assert repr(password) not in message


def test_a_user_of_control_whitespace_is_named_as_unprintable() -> None:
    # str.strip() would read these as blank; the refusal names the character class instead.
    with pytest.raises(HttpAuthError, match=_USER_REFUSAL):
        refuse_http_digest_conflicts(_settings("\x1f"))


def test_a_blank_user_is_refused_as_missing() -> None:
    with pytest.raises(HttpAuthError, match="requires a non-blank 'http_auth_user'"):
        refuse_http_digest_conflicts(_settings("   "))


_HTTP_FACTORIES = [
    (ConnectorType.REST, lambda: Rest(url=URL)),
    (ConnectorType.SOAP, lambda: Soap(url=URL)),
    (ConnectorType.FHIR, lambda: FHIR(url=URL)),
]


def _build(connector: ConnectorType, spec: ConnectionSpec) -> object:
    return build_destination(
        Destination(name="OB_DIGEST", type=connector, settings=spec.settings),
        egress=EgressSettings(deny_by_default=False),
    )


@pytest.mark.parametrize(("connector", "factory"), _HTTP_FACTORIES)
@pytest.mark.parametrize(
    ("user", "password", "refusal"),
    [
        ('svc", realm="other', "synthetic-pw", _USER_REFUSAL),
        ("svc", "pässword", _PASSWORD_REFUSAL),
    ],
)
def test_each_http_destination_refuses_it_at_construction(
    connector: ConnectorType,
    factory: Callable[[], ConnectionSpec],
    user: str,
    password: str,
    refusal: str,
) -> None:
    with pytest.raises(HttpAuthError, match=refusal):
        _build(connector, with_http_digest(factory(), user=user, password=password))


@pytest.mark.parametrize(
    ("user", "values", "refused"),
    [
        # An unquoted number or boolean in the environment TOML file arrives as one.
        (env("digest_user"), {"digest_user": 1234}, True),
        (env("digest_user"), {"digest_user": True}, True),
        # The remedy: quoted, the same value is a string and builds.
        (env("digest_user"), {"digest_user": "1234"}, False),
        # Quoting does not help where the reference's own cast or default makes a number.
        (env("digest_user", cast=int), {"digest_user": "1234"}, True),
        (env("digest_user", default=1234), {}, True),
        (env("digest_user", default="1234"), {}, False),
    ],
)
def test_an_env_value_that_is_not_a_string_is_refused_through_resolution(
    user: object, values: dict[str, object], refused: bool
) -> None:
    spec = with_http_digest(Rest(url=URL), user=user, password=env("digest_pw"))
    settings = resolve_env_settings(spec.settings, {**values, "digest_pw": "pw"})
    destination = Destination(name="OB_DIGEST", type=ConnectorType.REST, settings=settings)
    if not refused:
        assert build_destination(destination, egress=EgressSettings(deny_by_default=False))
        return
    with pytest.raises(HttpAuthError) as ei:
        build_destination(destination, egress=EgressSettings(deny_by_default=False))
    assert "http_auth_user must be a string" in str(ei.value)
    assert "quote it in the environment TOML file" in str(ei.value)


@pytest.mark.parametrize(("connector", "factory"), _HTTP_FACTORIES)
def test_each_http_destination_still_builds_a_printable_principal(
    connector: ConnectorType, factory: Callable[[], ConnectionSpec]
) -> None:
    # The negative control: the screen refuses only what it names.
    spec = with_http_digest(factory(), user="CORP\\svc-mefor", password="synthetic-pw")
    assert _build(connector, spec) is not None


@pytest.mark.parametrize(
    ("user", "password"),
    [
        ("svc-user@example.invalid", "pw with space"),
        ("CORP\\svc-mefor", "synthetic-pw"),
        (" [svc] {a|b} `x` !#$%&'*+", "ctl\x01pw\x7f"),
        ("~", "p"),
    ],
)
def test_printable_ascii_still_answers(user: str, password: str) -> None:
    handler = digest_handler_from_settings(_settings(user, password), url=URL)
    assert handler is not None
    answer = handler.get_authorization(urllib.request.Request(URL), _CHALLENGE)
    assert answer is not None and answer.startswith(f'username="{user}", realm="r"')
