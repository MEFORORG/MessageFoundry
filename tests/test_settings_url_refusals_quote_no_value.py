# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Refusals of a URL-shaped setting name the setting and quote no part of the value (BACKLOG #5109).

A URL can carry a credential in its userinfo, and the text urlsplit reads as the host is the
value's own, so a refusal that quotes either prints whatever the operator pasted. Each case below
puts a canary where the value would carry a secret and checks at least the renderings
``_renderings`` reads.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from pydantic import BaseModel, ValidationError, field_validator

from messagefoundry.config.settings import (
    ApiSettings,
    AuthSettings,
    load_settings,
    settings_error_detail,
)

#: Lower case, and compared case-folded: the origin and a URL's host are lower-cased before a
#: refusal could quote them, so an upper-case canary would miss the leak it is there to catch.
_CANARY = "canarysecret5109"


def _renderings(exc: ValidationError) -> str:
    """At least these renderings of the error, case-folded: ``str``, ``repr``, the JSON, the
    detail the CLI prints, and the ``__context__`` and ``__cause__`` of any exception pydantic
    kept in an error's ``ctx``."""
    parts = [str(exc), repr(exc), exc.json(), settings_error_detail(exc)]
    for err in exc.errors(include_url=False):
        kept = (err.get("ctx") or {}).get("error")
        if isinstance(kept, BaseException):
            parts += [repr(kept), repr(kept.__context__), repr(kept.__cause__)]
    return "\n".join(parts).casefold()


@pytest.mark.parametrize(
    "origin",
    [
        # urlsplit refuses these, and its message quotes the netloc or the bracketed host. U+FF03
        # is a full-width number sign, which NFKC turns into a fragment marker.
        f"https://u:{_CANARY}@h＃x",
        f"https://u:x@[{_CANARY}]",
    ],
    ids=["nfkc-netloc", "bracketed-host"],
)
def test_an_unparsable_public_origin_refuses_without_quoting_it(origin: str) -> None:
    """Mutation: drop the try around urlsplit in ``_normalize_public_origin``. Red: both ids, the
    canary in urlsplit's own message. Mutation: raise inside the handler with ``from None``. Red:
    both ids, the canary on the kept error's ``__context__``."""
    with pytest.raises(ValidationError) as caught:
        ApiSettings(public_origin=origin)
    text = _renderings(caught.value)
    assert "web_console_public_address is not a url that parses" in text
    assert _CANARY not in text


class _FromNoneInsideTheHandler(BaseModel):
    """A test-only model whose refusal is raised inside the handler with ``from None``."""

    url: str

    @field_validator("url")
    @classmethod
    def _refuse(cls, v: str) -> str:
        try:
            urlsplit(v)
        except ValueError:
            raise ValueError("does not parse") from None
        return v


def test_the_renderings_reach_the_kept_errors_context() -> None:
    """The positive control for the chain read in ``_renderings``: urlsplit's error, left on
    ``__context__`` by a ``from None`` inside the handler, is found. Without this, a pydantic that
    stopped keeping the error in ``ctx`` would leave every canary check above green."""
    with pytest.raises(ValidationError) as caught:
        _FromNoneInsideTheHandler(url=f"https://u:x@[{_CANARY}]")
    assert _CANARY in _renderings(caught.value)


def test_an_unparsable_public_origin_from_the_file_refuses_without_quoting_it(
    tmp_path: Path,
) -> None:
    """The operator-facing key, through ``load_settings``, as a deploying site sets it.

    Mutation: drop the try around urlsplit. Red: the canary."""
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text(
        f'[security]\nweb_console_public_address = "https://u:x@[{_CANARY}]"\n', encoding="utf-8"
    )
    with pytest.raises(ValidationError) as caught:
        load_settings(config_path=cfg, environ={})
    text = _renderings(caught.value)
    assert "web_console_public_address is not a url that parses" in text
    assert _CANARY not in text


def test_the_ip_literal_refusal_quotes_no_part_of_the_origin() -> None:
    """The normalized origin keeps userinfo, so quoting it whole printed the password.

    Mutation: append ``self.public_origin!r`` to the refusal. Red: the canary."""
    with pytest.raises(ValidationError) as caught:
        ApiSettings(
            public_origin=f"https://admin:{_CANARY}@192.0.2.5",
            tls_terminated_upstream=True,
            trusted_proxies=["127.0.0.1"],
            serve_ui=True,
        )
    text = _renderings(caught.value)
    assert "web_console_public_address names a host that is an ip literal" in text
    assert _CANARY not in text


def _auth(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ad_enabled": True,
        "ad_server": "ldaps://dc.corp.example",
        "ad_user_search_base": "DC=corp,DC=example",
        "ad_bind_dn": "CN=svc,DC=corp,DC=example",
        "ad_bind_password": "not-a-real-password",
        "ad_domain": "corp.example",
        "oidc_enabled": True,
        "oidc_issuer": "https://idp.example",
        "oidc_client_id": "mefor-console",
        "oidc_client_secret": "not-a-real-secret",
        "oidc_token_endpoint_auth_method": "client_secret_post",
        "oidc_authorization_endpoint": "https://idp.example/authorize",
        "oidc_token_endpoint": "https://idp.example/token",
        "oidc_jwks_uri": "https://idp.example/jwks",
        "oidc_allowed_endpoints": ["idp.example"],
    }
    base.update(over)
    return base


@pytest.mark.parametrize(
    "field",
    ["oidc_issuer", "oidc_authorization_endpoint", "oidc_token_endpoint", "oidc_jwks_uri"],
)
def test_the_allowed_endpoints_refusal_quotes_no_host(field: str) -> None:
    """The host is read from the value, so quoting it prints whatever the operator pasted there.
    An allow-list entry is not checked to be a host, so a pasted URL there is not quoted either.

    Mutation: append ``parts.hostname!r`` to the refusal. Red: every field. Mutation: append
    ``sorted(allowed)``. Red: every field, the second canary."""
    allowed = ["idp.example", f"https://u:{_CANARY}2@idp.example"]
    over = {field: f"https://{_CANARY}.example/x", "oidc_allowed_endpoints": allowed}
    with pytest.raises(ValidationError) as caught:
        AuthSettings.model_validate(_auth(**over))
    text = _renderings(caught.value)
    assert f"[auth].{field} host is not in oidc_allowed_endpoints" in text
    assert _CANARY not in text
