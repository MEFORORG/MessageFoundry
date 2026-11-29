# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An ``Ftp(tls=env(...))`` picks its protocol from the resolved value (BACKLOG #5760).

The factory once chose FTPS for any env() ``tls``, so a reference resolving to false could not
select plain FTP. This file imports only names that predate the fix, so it runs, and fails, on the
code before engine PR 2567."""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import load_config
from messagefoundry.pipeline.wiring_runner import _dest_config

_MODULE = """
from messagefoundry import Ftp, env, outbound
outbound("OB_FTP", Ftp(host="ftp.example.org", remote_dir="/in", tls=env("ftp_tls")))
"""


def _protocol(tmp_path: Path, values: dict[str, Any]) -> object:
    (tmp_path / "cfg.py").write_text(textwrap.dedent(_MODULE), encoding="utf-8")
    reg = load_config(tmp_path, allow_empty=True)
    dest = _dest_config(reg.outbound["OB_FTP"], values, None, EgressSettings(deny_by_default=False))
    return dest.settings["protocol"]


@pytest.mark.parametrize("spelling", ["false", "0", "off"])
def test_an_env_tls_resolving_false_selects_plain_ftp(tmp_path: Path, spelling: str) -> None:
    assert _protocol(tmp_path, {"ftp_tls": spelling}) == "ftp"


def test_an_env_tls_resolving_true_selects_ftps(tmp_path: Path) -> None:
    # The control: a true spelling still selects FTPS, before the fix and after it.
    assert _protocol(tmp_path, {"ftp_tls": "true"}) == "ftps"
