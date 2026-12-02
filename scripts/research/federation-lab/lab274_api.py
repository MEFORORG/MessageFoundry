# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Federation lab helper (BACKLOG #274): the two engine API calls the lab needs that the web console
has no screen for. Run it with the lab venv's python, ``-I``; it uses the engine's own client,
``messagefoundry.apiclient.EngineClient``.

``health`` reads ``GET /health``. ``directory-rows`` signs in as the lab administrator with the
password and an authenticator code in one request, then creates each directory account's mirror row
with ``POST /users/directory`` (ADR 0184: a federated sign-in binds only to a row an administrator
made, so the rows come first), and signs out. The client has no method for that route, so it is
sent through the client's own request path, which keeps its TLS pin and error decoding.

TLS is verified against the certificate the engine minted on first run (``--ca``), never turned off.
The password is read with getpass and the code with input; neither is printed or stored.
"""

from __future__ import annotations

import argparse
import getpass
import sys

import httpx

from messagefoundry.apiclient import ApiError, EngineClient


def health(client: EngineClient) -> int:
    try:
        status = client.health().status
    except (ApiError, httpx.HTTPError) as exc:
        print(f"health: no answer: {type(exc).__name__}: {exc}")
        return 1
    print(f"health: {status}")
    return 0


def directory_rows(client: EngineClient, admin: str, usernames: list[str]) -> int:
    password = getpass.getpass(f"password of the lab administrator {admin}: ")
    code = input("its authenticator code (6 digits): ").strip()
    try:
        signed_in = client.login(admin, password, totp_code=code)
    except ApiError as exc:
        print(f"sign-in refused: HTTP {exc.status} {exc}")
        return 1
    finally:
        del password
    if signed_in.mfa_required or signed_in.must_change_password:
        print(
            "sign-in incomplete: the engine still wants "
            + ("the authenticator code" if signed_in.mfa_required else "a password change")
            + "; finish it in the web console first"
        )
        _logout(client)
        return 1
    failed = 0
    try:
        for name in usernames:
            try:
                client._request("POST", "/users/directory", json={"username": name})
                print(f"row created: {name}")
            except ApiError as exc:
                if exc.status == 409:
                    print(f"row already there: {name}")
                else:
                    failed += 1
                    print(f"row NOT created: {name}: HTTP {exc.status} {exc}")
    finally:
        _logout(client)
    return 1 if failed else 0


def _logout(client: EngineClient) -> None:
    """Sign out; a refused sign-out is reported, not raised over the rows already printed."""
    try:
        client.logout()
    except (ApiError, httpx.HTTPError) as exc:
        print(f"sign-out did not complete: {type(exc).__name__}: {exc}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Federation lab helper (BACKLOG #274)")
    p.add_argument("--base", required=True, help="the engine origin, https://127.0.0.1:<port>")
    p.add_argument("--ca", required=True, help="the engine's minted certificate (PEM)")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("health")
    rows = sub.add_parser("directory-rows")
    rows.add_argument("--admin", required=True)
    rows.add_argument("usernames", nargs="+")
    args = p.parse_args(argv)
    if not args.base.startswith("https://"):
        p.error("--base must be https")
    with EngineClient(args.base, cacert=args.ca, timeout=30.0) as client:
        if args.command == "health":
            return health(client)
        return directory_rows(client, args.admin, args.usernames)


if __name__ == "__main__":
    sys.exit(main())
