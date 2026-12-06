# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8269 (engine PR 3109 findings 24 and 28).

28: an environment name whose ``<name>.toml`` Windows reserves, such as ``nul`` or ``com1``,
passed the ``[ai].environment`` validator and the service's ``is_safe_environment``, and only the
environment file read refused it. The three now apply one rule, on every platform.

24: a blank ``[logging].forward_tls_ca_file`` or ``forward_tls_client_cert`` names no file, but it
was not None, so it counted as set.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from messagefoundry.config.environments import values_file_path
from messagefoundry.config.settings import AiSettings, LoggingSettings, is_valid_environment_name
from messagefoundry.service import is_safe_environment

_RESERVED = ["nul", "NUL", "con", "Con", "prn", "aux", "com1", "COM9", "lpt1"]
_VALID = ["dev", "prod", "staging-2", "site_a.prod", "console", "nullable", "com10"]


@pytest.mark.parametrize("name", _RESERVED)
def test_a_reserved_device_name_is_refused_by_all_three(name: str) -> None:
    assert not is_valid_environment_name(name)
    assert not is_safe_environment(name)
    with pytest.raises(ValidationError, match="device name Windows reserves"):
        AiSettings(environment=name)


@pytest.mark.parametrize("name", _VALID)
def test_an_ordinary_name_is_accepted_by_all_three(name: str) -> None:
    assert is_valid_environment_name(name)
    assert is_safe_environment(name)
    assert AiSettings(environment=name).environment == name


@pytest.mark.parametrize("name", [*_RESERVED, *_VALID, "", "a b", "a/b", "x:y"])
def test_the_predicates_agree(name: str) -> None:
    assert is_valid_environment_name(name) == is_safe_environment(name)


def test_the_environment_file_read_refuses_a_reserved_name(tmp_path: object) -> None:
    with pytest.raises(ValueError, match="device name Windows reserves"):
        values_file_path(str(tmp_path), "environments", "nul")


@pytest.mark.parametrize("field", ["forward_tls_ca_file", "forward_tls_client_cert"])
@pytest.mark.parametrize("blank", ["", "   "])
def test_a_blank_forwarder_tls_file_is_refused(field: str, blank: str) -> None:
    with pytest.raises(ValidationError, match=f"{field} is blank, which names no file"):
        LoggingSettings.model_validate(
            {"forward_host": "siem.example.test", "forward_protocol": "tls", field: blank}
        )
