# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The shipped-default posture lane: ONE posture, and operators may only LOOSEN from it.

Two defaults moved to the hardened value (ADR 0148 GIVEN 1 — the hardened path is the shipped path, so it
is the path every test, CI leg and dogfood instance exercises, not one first met in production):

* ``[store].aad_bind`` ``false`` → **``true``** (ADR 0019, 2026-07-28 amendment) — at-rest values are
  cell-bound (``mfenc:v2``) by default;
* ``[auth].ad_session_recheck_seconds`` ``0`` → **``300``** (ADR 0079, 2026-07-28 amendment) — directory
  revocation propagates by default.

The governing rule is that every deviation from that one posture is VISIBLE: ``security_loosenings()`` +
``GET /security/posture`` + ``docs/SECURITY-LOOSENING.md``. A deviation the registry cannot see is a
second posture by the back door, so these tests are as much about the REGISTRY as about the defaults —
including a completeness floor, because a registry with no floor is exactly the shape that lets a later
switch be added at an insecure value with nothing reporting it.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import re
from collections.abc import Collection
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from messagefoundry.api import create_app
from messagefoundry.auth.oidc.jwks import JwksCache, JwksError
from messagefoundry.auth.reconcile import breaker_tripped
from messagefoundry.auth.service import AuthService
from messagefoundry.config.models import SignatureAlgorithm
from messagefoundry.config.settings import (
    LOCKOUT_THRESHOLD_CEILING,
    AiSettings,
    AlertsSettings,
    ApiSettings,
    ApprovalsSettings,
    AuthSettings,
    BackupSettings,
    CertMonitorSettings,
    EgressSettings,
    SecretRotationSettings,
    SecretsSettings,
    SecuritySettings,
    ServiceSettings,
    StoreBackend,
    StoreSettings,
    _classify_proxy_entries,
    load_settings,
    security_loosenings,
    uvicorn_trusted_hosts,
)
from messagefoundry.config.wiring import env
from messagefoundry.pipeline import Engine


def _ad(**over: object) -> AuthSettings:
    """AD-enabled auth settings with the connection essentials the model requires."""
    base: dict[str, object] = {
        "ad_enabled": True,
        "ad_server": "ldaps://dc.test.invalid",
        "ad_user_search_base": "OU=Staff,DC=test,DC=invalid",
        "ad_bind_dn": "CN=svc-mefor,OU=Service,DC=test,DC=invalid",
        "ad_bind_password": "synthetic",
    }
    base.update(over)
    return AuthSettings(**base)  # type: ignore[arg-type]


def _pairs(
    sec: SecuritySettings | None = None,
    store: StoreSettings | None = None,
    auth: AuthSettings | None = None,
    alerts: AlertsSettings | None = None,
    rotation: SecretRotationSettings | None = None,
    cleartext_hops: tuple[str, ...] = (),
    expiry_hops: tuple[str, ...] = (),
    hostname_hops: tuple[str, ...] = (),
    query_hops: tuple[str, ...] = (),
    db_hops: tuple[str, ...] = (),
    attested_hops: tuple[str, ...] = (),
    revocation_hops: tuple[str, ...] = (),
    path_form_hops: tuple[str, ...] = (),
    ech_hops: tuple[str, ...] = (),
    api: ApiSettings | None = None,
    approvals: ApprovalsSettings | None = None,
    cert_monitor: CertMonitorSettings | None = None,
    backup: BackupSettings | None = None,
    secrets: SecretsSettings | None = None,
) -> list[tuple[str, str]]:
    """The loosening ``(switch, risk)`` pairs for a settings combination (defaults where not
    overridden)."""
    return security_loosenings(
        sec or SecuritySettings(),
        store or StoreSettings(),
        auth or AuthSettings(),
        alerts or AlertsSettings(),
        rotation or SecretRotationSettings(),
        cleartext_hops=cleartext_hops,
        expiry_relaxed_hops=expiry_hops,
        hostname_unchecked_hops=hostname_hops,
        query_credential_hops=query_hops,
        unverified_db_hops=db_hops,
        attested_hops=attested_hops,
        revocation_attested_hops=revocation_hops,
        path_form_fhir_hops=path_form_hops,
        ech_cleartext_sidecar_hops=ech_hops,
        listener_trusted_proxy_hops=(),
        api=api or ApiSettings(),
        approvals=approvals or ApprovalsSettings(),
        cert_monitor=cert_monitor or CertMonitorSettings(),
        backup=backup or BackupSettings(),
        secrets=secrets or SecretsSettings(),
        ai=AiSettings(),
        store_privilege=None,
        audit_chain_unkeyed=None,
        remote_debug=None,
        startup=None,
        service_env=None,
    )


def _names(**kwargs: object) -> list[str]:
    """The loosening SWITCH NAMES for a settings combination; arguments as :func:`_pairs`."""
    return [name for name, _ in _pairs(**kwargs)]  # type: ignore[arg-type]


def _risks(sec: SecuritySettings, auth: AuthSettings) -> dict[str, str]:
    """Switch name -> risk text, for a [security] and [auth] pair with every other input at default."""
    return dict(_pairs(sec=sec, auth=auth))


# --- the shipped defaults themselves ---------------------------------------------------------


def test_shipped_defaults_are_the_hardened_values() -> None:
    """Both flips, pinned at the model. A default that moves back reds here first."""
    settings = ServiceSettings()
    assert settings.store.aad_bind is True
    assert settings.auth.ad_session_recheck_seconds == 300


def test_the_shipped_defaults_are_not_themselves_loosenings() -> None:
    """The whole point: at the shipped defaults the registry reports NOTHING. If a hardened default
    were reported as a deviation, the list would be noise and operators would stop reading it."""
    assert _names() == []


# --- [store].aad_bind ------------------------------------------------------------------------


def test_aad_bind_off_is_a_named_loosening() -> None:
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(aad_bind=False),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "aad_bind" in named
    # The risk text must say what is actually lost — cell binding, i.e. at-rest INTEGRITY binding — not
    # merely that a switch is off. An operator reading the serve warning gets this sentence and nothing
    # else; "aad_bind is false" would tell them nothing they did not already know.
    assert "cell" in named["aad_bind"]


def test_aad_bind_loosening_names_its_no_op_caveat() -> None:
    """It is a genuine no-op without a store key (the identity cipher has no tag to bind), and the risk
    text says so. Reporting it as a live weakness on a keyless dev box would train operators to ignore
    the list — the failure mode a loosening registry can least afford."""
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(aad_bind=False),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "no effect without a store key" in named["aad_bind"]


# --- [auth].ad_session_recheck_seconds -------------------------------------------------------


def test_recheck_zero_with_ad_enabled_is_a_named_loosening() -> None:
    auth = _ad(ad_session_recheck_seconds=0)
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            auth,
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "ad_session_recheck_seconds" in named
    assert "revocation" in named["ad_session_recheck_seconds"]


def test_recheck_zero_without_ad_is_NOT_a_loosening() -> None:
    """CONDITIONAL, like allowed_client_networks. With no directory to reconcile against, 0 is not a
    weaker choice — it is the only meaningful one.

    This is the detector-can-fire half of the guard: a rule that fired on every non-AD deployment would
    be a permanent false positive, and a permanently-true warning is read as noise, not as signal."""
    assert "ad_session_recheck_seconds" not in _names(
        auth=AuthSettings(ad_session_recheck_seconds=0)
    )


def test_recheck_at_the_default_with_ad_enabled_is_not_a_loosening() -> None:
    assert "ad_session_recheck_seconds" not in _names(auth=_ad())


# --- [auth].ad_connect_timeout / ad_receive_timeout (vault BACKLOG #2567) -----------------------

_AD_TIMEOUTS = ["ad_connect_timeout", "ad_receive_timeout"]


@pytest.mark.parametrize("field", _AD_TIMEOUTS)
def test_an_ad_timeout_above_its_default_is_a_named_loosening(field: str) -> None:
    """Each timeout is named alone, with its value and the default, at the load's ceiling and just
    past the default alike."""
    risks = dict(_pairs(auth=_ad(**{field: 3600.0})))
    assert "3600.0 s, above the default of 10 s" in risks[field]
    assert "worker thread" in risks[field]
    assert [n for n in risks if n in _AD_TIMEOUTS] == [field]
    # Only the receive timeout is rounded, and to a WHOLE second: auth/ldap.py applies math.ceil.
    # The text once said "rounded up to 1 s", which reads as a one-second bound.
    assert ("rounded up to a whole second" in risks[field]) is (field == "ad_receive_timeout")
    assert "to 1 s" not in risks[field]
    # A value just past the default is named, and never printed as the default itself. The second
    # is the next float above 10.0, which 15 significant digits would print as "10".
    assert "is 10.0001 s" in dict(_pairs(auth=_ad(**{field: 10.0001})))[field]
    next_up = math.nextafter(10.0, math.inf)
    assert f"is {next_up!r} s" in dict(_pairs(auth=_ad(**{field: next_up})))[field]
    assert repr(next_up) != "10.0"


@pytest.mark.parametrize("field", _AD_TIMEOUTS)
@pytest.mark.parametrize("value", [10.0, 9.99, 0.5])
def test_an_ad_timeout_at_or_below_its_default_is_not_a_loosening(field: str, value: float) -> None:
    """A shorter timeout fails a stalled directory call sooner, which is stricter."""
    assert field not in _names(auth=_ad(**{field: value}))


@pytest.mark.parametrize("field", _AD_TIMEOUTS)
def test_an_ad_timeout_without_ad_is_not_a_loosening(field: str) -> None:
    """CONDITIONAL, like the recheck above: with no directory nothing reads the timeout. The second
    line is the control that the same value fires once AD is on."""
    assert field not in _names(auth=AuthSettings(**{field: 3600.0}))  # type: ignore[arg-type]
    assert field in _names(auth=_ad(**{field: 3600.0}))


# --- [auth].ad_group_search_deadline (vault BACKLOG #3696) -------------------------------------


def test_a_group_search_deadline_above_its_default_is_a_named_loosening() -> None:
    """Named alone, against its own 120 s default rather than the timeouts' 10 s, and only while a
    paged group search runs: AD on, nested groups on and a group search base set. At or below the
    default it is stricter and is not named."""
    field = "ad_group_search_deadline"

    def grouped(**over: object) -> AuthSettings:
        return _ad(ad_group_search_base="OU=Groups,DC=test,DC=invalid", **over)

    risks = dict(_pairs(auth=grouped(**{field: 3600.0})))
    assert "3600.0 s, above the default of 120 s" in risks[field]
    assert "worker thread" in risks[field] and "keeps answering slowly" in risks[field]
    assert [n for n in risks if n.startswith("ad_")] == [field]
    assert "is 120.5 s" in dict(_pairs(auth=grouped(**{field: 120.5})))[field]
    for value in (120.0, 30.0):
        assert field not in _names(auth=grouped(**{field: value}))
    assert field not in _names(auth=AuthSettings(**{field: 3600.0}))  # type: ignore[arg-type]
    # Nor where no paged group search runs: nested groups off, or no group search base.
    assert field not in _names(auth=grouped(**{field: 3600.0, "ad_use_nested_groups": False}))
    assert field not in _names(auth=_ad(**{field: 3600.0}))


# --- [auth].admin_new_ip_step_up (BACKLOG #288) ----------------------------------------------


def test_new_ip_step_up_defaults_on() -> None:
    """BACKLOG #288 (owner ruling 2026-09-26): the mid-session new-address step-up ships ON."""
    assert AuthSettings().admin_new_ip_step_up is True
    assert "admin_new_ip_step_up" not in _names()


def test_new_ip_step_up_off_is_a_named_loosening() -> None:
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(admin_new_ip_step_up=False),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "admin_new_ip_step_up" in named
    assert "new client address" in named["admin_new_ip_step_up"].lower()


# --- [auth] anti-automation limits (BACKLOG #1131; ASVS 6.1.1, 6.3.1, 2.3.2) --------------------
# Owner ruling 2026-09-27 (#2006): a silent weakening of an anti-automation control keeps its ASVS
# cell at partial. E16 named each value the code reads as OFF; a vault re-read then measured near-off
# values that were still silent (a 1e-6 s window, a count of 1e9), so every value LOOSER THAN THE
# SHIPPED DEFAULT is named now (Manager decision 2026-09-30), and a stricter one never is.

#: (field, value that turns it off). Zero is the documented off value; the other arms are the values
#: the code also reads as off (a window that prunes every hit, a lock that ends before now, a
#: threshold past NIST's ceiling, which never arms in practice).
_SIGN_IN_OFF_VALUES = [
    ("login_rate_limit_enabled", False),
    ("login_rate_limit_per_ip", 0),
    ("login_rate_limit_global", 0),
    ("login_rate_limit_window_seconds", 0.0),
    ("lockout_minutes", 0),
    ("lockout_minutes", -5),
    ("lockout_threshold", LOCKOUT_THRESHOLD_CEILING + 1),
    ("lockout_threshold", 1_000_000),
]

#: (field, value looser than its shipped default). Each is named ALONE under its own field. The
#: near-off values the vault measured as silent are here: a 1e-6 s window and counts of 1e9.
_LOOSER_THAN_DEFAULT = [
    ("login_rate_limit_per_ip", 11),
    ("login_rate_limit_per_ip", 1_000_000_000),
    ("login_rate_limit_global", 61),
    ("login_rate_limit_global", 1_000_000_000),
    ("login_rate_limit_window_seconds", 59.9),
    ("login_rate_limit_window_seconds", 1e-6),
    ("lockout_minutes", 14),
    ("lockout_minutes", 1),
    ("lockout_threshold", 6),
    ("lockout_threshold", LOCKOUT_THRESHOLD_CEILING),
    ("lockout_max_minutes", 1439),
    ("lockout_max_minutes", 15),  # equal to lockout_minutes: escalation off
    ("phi_read_rate_limit_enabled", False),
    ("phi_read_rate_limit_per_actor", 0),
    ("phi_read_rate_limit_per_actor", 121),
    ("phi_read_rate_limit_per_actor", 1_000_000_000),
    ("phi_read_rate_limit_window_seconds", 0.0),
    ("phi_read_rate_limit_window_seconds", 59.0),
    ("phi_read_rate_limit_window_seconds", 1e-6),
    ("monitoring_read_rate_limit_enabled", False),
    ("monitoring_read_rate_limit_per_actor", 0),
    ("monitoring_read_rate_limit_per_actor", 601),
    ("monitoring_read_rate_limit_window_seconds", 59.0),
    ("monitoring_read_rate_limit_window_seconds", 1e-6),
    ("admin_write_rate_limit_enabled", False),
    ("admin_write_rate_limit_per_actor", 0),
    ("admin_write_rate_limit_per_actor", 13),
    ("admin_write_rate_limit_per_actor", 1_000_000_000),
    ("admin_write_rate_limit_window_seconds", 14.0),
    ("admin_write_rate_limit_window_seconds", 0.2),  # still above the 0.15 s gap, so it loads
    ("admin_write_min_interval_seconds", 0.0),
    ("admin_write_min_interval_seconds", 0.1),
    ("mfa_verify_min_elapsed_seconds", 0.0),
    ("mfa_verify_min_elapsed_seconds", 0.5),
    ("mfa_verify_min_elapsed_seconds", 1e-6),
    ("max_sessions_per_user", 0),
    ("max_sessions_per_user", 6),
    ("max_sessions_per_user", 1_000_000_000),
    # Vault BACKLOG #2600 step 4: the step-up window, the TOTP skew and the temporary-password life.
    ("step_up_max_age_seconds", 301),
    ("step_up_max_age_seconds", 86_400),
    ("totp_skew_steps", 1),
    ("totp_skew_steps", 2),  # the load refuses anything wider
    ("initial_password_expiry_hours", 73),
    ("initial_password_expiry_hours", 1_000_000),
    ("initial_password_expiry_hours", 0),  # no expiry at all
    ("initial_password_expiry_hours", -1),
    # Vault BACKLOG #2600 step 4, the rest: more standing recovery codes, a shorter password floor.
    ("mfa_recovery_code_count", 11),
    ("mfa_recovery_code_count", 50),  # the load refuses anything above
    ("password_min_length", 14),
    ("password_min_length", 1),
    ("password_min_length", 0),  # no length floor at all
]

#: (field, value at or stricter than its shipped default). None is named. The defaults are listed
#: too, so a direction flipped to ">=" or "<=" reds here.
_STRICTER_OR_DEFAULT = [
    # A negative count or window is refused at load (BACKLOG #5318), and a NaN or infinite window
    # too (vault BACKLOG #2466), so neither has a row here; the refusals are pinned in
    # test_settings_load_bounds.py and _NON_FINITE_WINDOWS below.
    ("login_rate_limit_per_ip", 10),
    ("login_rate_limit_per_ip", 9),
    ("login_rate_limit_per_ip", 1),
    ("login_rate_limit_global", 60),
    ("login_rate_limit_global", 59),
    ("login_rate_limit_window_seconds", 60.0),
    ("login_rate_limit_window_seconds", 61.0),
    ("lockout_minutes", 15),
    ("lockout_minutes", 16),
    # 0 or less locks on the FIRST failure.
    ("lockout_threshold", 5),
    ("lockout_threshold", 4),
    ("lockout_threshold", 0),
    ("lockout_threshold", -1),
    ("lockout_max_minutes", 1440),
    ("lockout_max_minutes", 1441),
    ("phi_read_rate_limit_per_actor", 120),
    ("phi_read_rate_limit_per_actor", 119),
    # The all-users PHI-read count ships OFF, so no value of it is looser.
    ("phi_read_rate_limit_global", 0),
    ("phi_read_rate_limit_global", 1),
    ("phi_read_rate_limit_window_seconds", 60.0),
    ("phi_read_rate_limit_window_seconds", 61.0),
    ("monitoring_read_rate_limit_per_actor", 600),
    ("monitoring_read_rate_limit_per_actor", 599),
    # The all-users monitoring-read count ships OFF, so no value of it is looser.
    ("monitoring_read_rate_limit_global", 0),
    ("monitoring_read_rate_limit_global", 1),
    ("monitoring_read_rate_limit_window_seconds", 60.0),
    ("monitoring_read_rate_limit_window_seconds", 61.0),
    ("admin_write_rate_limit_per_actor", 12),
    ("admin_write_rate_limit_per_actor", 11),
    # A negative admin-write count is refused at load (BACKLOG #3293), so it has no row here.
    ("admin_write_rate_limit_window_seconds", 15.0),
    ("admin_write_rate_limit_window_seconds", 16.0),
    ("admin_write_min_interval_seconds", 0.15),
    ("admin_write_min_interval_seconds", 0.2),
    ("mfa_verify_min_elapsed_seconds", 1.0),
    ("mfa_verify_min_elapsed_seconds", 2.5),
    ("max_sessions_per_user", 5),
    ("max_sessions_per_user", 4),
    ("max_sessions_per_user", 1),
    # 0 or less passes no session and ends every action-bound grant at once.
    ("step_up_max_age_seconds", 300),
    ("step_up_max_age_seconds", 299),
    ("step_up_max_age_seconds", 0),
    ("step_up_max_age_seconds", -1),
    # 0 is the strict default and the floor: the load refuses a negative skew.
    ("totp_skew_steps", 0),
    ("initial_password_expiry_hours", 72),
    ("initial_password_expiry_hours", 71),
    ("initial_password_expiry_hours", 1),
    # 0 mints no recovery code, so an administrator's reset is the only way back: stricter.
    ("mfa_recovery_code_count", 10),
    ("mfa_recovery_code_count", 9),
    ("mfa_recovery_code_count", 0),
    ("password_min_length", 15),
    ("password_min_length", 64),
]
_SIGN_IN_FIELDS = {
    field for field, _ in _SIGN_IN_OFF_VALUES + _LOOSER_THAN_DEFAULT + _STRICTER_OR_DEFAULT
}


def _risk(auth: AuthSettings, switch: str) -> str | None:
    """The risk text ``security_loosenings()`` gives ``switch`` for ``auth``, or None."""
    return dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            auth,
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    ).get(switch)


def test_sign_in_limiter_and_lockout_defaults_are_not_loosenings() -> None:
    """The absent arm, at the shipped defaults: none of the new entries fires."""
    auth = AuthSettings()
    assert auth.login_rate_limit_enabled is True
    assert auth.login_rate_limit_per_ip == 10
    assert auth.login_rate_limit_global == 60
    assert auth.login_rate_limit_window_seconds == 60.0
    assert auth.lockout_minutes == 15
    assert auth.lockout_threshold == 5
    assert auth.lockout_max_minutes == 1440
    assert auth.phi_read_rate_limit_enabled is True
    assert auth.phi_read_rate_limit_per_actor == 120
    assert auth.phi_read_rate_limit_global == 0
    assert auth.phi_read_rate_limit_window_seconds == 60.0
    assert auth.admin_write_rate_limit_enabled is True
    assert auth.admin_write_rate_limit_per_actor == 12
    assert auth.admin_write_rate_limit_window_seconds == 15.0
    assert auth.admin_write_min_interval_seconds == 0.15
    assert auth.max_sessions_per_user == 5
    assert auth.oidc_flow_cache_max == 512
    assert not _SIGN_IN_FIELDS & set(_names())


@pytest.mark.parametrize(("field", "value"), _SIGN_IN_OFF_VALUES)
def test_each_sign_in_off_value_is_a_named_loosening(field: str, value: object) -> None:
    """The present arm: each off value is named, alone, under its own switch."""
    auth = AuthSettings(**{field: value})  # type: ignore[arg-type]
    risk = _risk(auth, field)
    assert risk is not None, f"[auth].{field} = {value!r} turns a sign-in control off, silently"
    # Only the switch that was set: an off value must not also report its siblings, and nothing
    # else in the registry may fire for an [auth]-only change.
    assert _names(auth=auth) == [field]


@pytest.mark.parametrize(("field", "value"), _LOOSER_THAN_DEFAULT)
def test_each_value_looser_than_the_default_is_a_named_loosening(field: str, value: object) -> None:
    """The present arm for a weak but non-zero value, which E16 left silent: named, alone."""
    auth = AuthSettings(**{field: value})  # type: ignore[arg-type]
    assert _risk(auth, field) is not None, f"[auth].{field} = {value!r} is looser, silently"
    assert _names(auth=auth) == [field]


@pytest.mark.parametrize(("field", "value"), _STRICTER_OR_DEFAULT)
def test_a_value_at_or_stricter_than_the_default_is_not_a_loosening(
    field: str, value: object
) -> None:
    """A value that refuses as much as the default, or more, is never named. E16 held
    lockout_minutes = 1 and a threshold of 100 here; both are looser than the default, so both moved
    to the list above."""
    assert _names(auth=AuthSettings(**{field: value})) == []  # type: ignore[arg-type]


def test_a_weak_value_says_looser_than_the_default_and_an_off_value_says_off() -> None:
    """One entry per setting, and its text tells the two cases apart."""
    weak = _risk(AuthSettings(login_rate_limit_per_ip=11), "login_rate_limit_per_ip")
    assert weak is not None
    assert "above the default of 10" in weak
    off = _risk(AuthSettings(login_rate_limit_per_ip=0), "login_rate_limit_per_ip")
    assert off is not None
    assert "no per-address sign-in limit" in off
    short = _risk(
        AuthSettings(login_rate_limit_window_seconds=1e-6), "login_rate_limit_window_seconds"
    )
    assert short is not None
    assert "shorter than the default of 60 s" in short
    flat = _risk(AuthSettings(lockout_max_minutes=15), "lockout_max_minutes")
    assert flat is not None
    assert "escalation is OFF" in flat
    lower = _risk(AuthSettings(lockout_max_minutes=60), "lockout_max_minutes")
    assert lower is not None
    assert "below the default of 1440" in lower
    # NIST is cited only past its own ceiling.
    t_weak = _risk(AuthSettings(lockout_threshold=6), "lockout_threshold")
    assert t_weak is not None
    assert "NIST" not in t_weak
    t_nist = _risk(AuthSettings(lockout_threshold=101), "lockout_threshold")
    assert t_nist is not None
    assert "NIST SP 800-63B" in t_nist


def test_the_step_up_window_entry_quotes_the_window_and_its_default() -> None:
    """Vault BACKLOG #2600 step 4. The text states both numbers and what the window gates."""
    risk = _risk(AuthSettings(step_up_max_age_seconds=3600), "step_up_max_age_seconds")
    assert risk is not None
    assert "3600 s, longer than the default of 300 s" in risk
    assert "action-bound" in risk


@pytest.mark.parametrize("skew", [1, 2])
def test_the_totp_skew_entry_never_quotes_the_configured_value(skew: int) -> None:
    """The entry reaches a log line and stdout, and a ``totp_*`` name reads as a secret source to
    the clear-text-logging query, so the text is a literal. Both loose values get the same text."""
    risk = _risk(AuthSettings(totp_skew_steps=skew), "totp_skew_steps")
    assert risk is not None
    assert risk == _risk(AuthSettings(totp_skew_steps=3 - skew), "totp_skew_steps")
    assert "30 s step" in risk


def test_a_wider_totp_skew_is_refused_at_load_so_it_needs_no_entry() -> None:
    """The control for listing 1 and 2 alone: nothing wider, and nothing negative, loads."""
    for bad in (3, -1):
        with pytest.raises(ValueError, match="totp_skew_steps must be 0, 1, or 2"):
            AuthSettings(totp_skew_steps=bad)


def test_the_temporary_password_entry_tells_off_from_longer_and_quotes_no_value() -> None:
    """At 0 or less nothing expires, and the entry says so and names the lost reminder. Above the
    default the entry quotes the DEFAULT alone, never the configured number."""
    field = "initial_password_expiry_hours"
    off = _risk(AuthSettings(initial_password_expiry_hours=0), field)
    assert off is not None
    assert "NEVER expires" in off
    assert "No reminder" in off
    assert off == _risk(AuthSettings(initial_password_expiry_hours=-7), field)
    longer = _risk(AuthSettings(initial_password_expiry_hours=4321), field)
    assert longer is not None
    assert "longer than the default of 72 hours" in longer
    assert "4321" not in longer
    assert "NEVER" not in longer


@pytest.mark.parametrize(
    ("hours", "deadline"), [(0, None), (-1, None), (72, 259_200.0), (73, 262_800.0)]
)
def test_the_temporary_password_direction_is_the_consumers(
    hours: int, deadline: float | None
) -> None:
    """The direction the entry rests on, read from the consumer: no deadline at 0 or less, and a
    later one for a longer life. The method reads only its settings, so a stand-in carries them."""
    holder = SimpleNamespace(_settings=AuthSettings(initial_password_expiry_hours=hours))
    assert AuthService.initial_credential_deadline(holder, 0.0) == deadline  # type: ignore[arg-type]


# --- vault BACKLOG #2600 step 4, the remaining numeric [auth] knobs ------------------------------


@pytest.mark.parametrize("field", ["mfa_recovery_code_count", "password_min_length"])
def test_the_secret_named_entries_never_quote_the_configured_value(field: str) -> None:
    """``mfa_*`` and ``*password*`` read as secret sources to the clear-text-logging query, and the
    entry reaches a log line and stdout, so its text is a literal: two loose values, one text."""
    loose = (37, 41) if field == "mfa_recovery_code_count" else (7, 3)
    first = _risk(AuthSettings(**{field: loose[0]}), field)  # type: ignore[arg-type]
    assert first is not None
    assert first == _risk(AuthSettings(**{field: loose[1]}), field)  # type: ignore[arg-type]
    assert str(loose[0]) not in first and str(loose[1]) not in first


#: ([security] switch, the [auth] field it desugars into, a longer value). The relocated [auth]
#: spellings are refused at load, so each entry carries the [security] name an operator sets.
_SESSION_LIMITS = [
    ("sign_out_after_idle_minutes", "session_idle_timeout_minutes", 31),
    ("max_session_hours", "session_absolute_hours", 13),
]


@pytest.mark.parametrize(("switch", "field", "longer"), _SESSION_LIMITS)
def test_a_session_limit_above_its_default_is_named_under_its_security_name(
    switch: str, field: str, longer: int
) -> None:
    """Named alone, under the [security] name, with the value and the default. At or below the
    default, down to 1, it is not named; below 1 is refused at load (BACKLOG #5772)."""
    risks = dict(_pairs(auth=AuthSettings(**{field: longer})))  # type: ignore[arg-type]
    assert list(risks) == [switch]
    assert f"is {longer}" in risks[switch]
    assert "above the default of" in risks[switch]
    default = AuthSettings.model_fields[field].default
    for value in (default, default - 1, 1):
        assert _names(auth=AuthSettings(**{field: value})) == []  # type: ignore[arg-type]


@pytest.mark.parametrize(("switch", "field", "longer"), _SESSION_LIMITS)
def test_a_session_limit_set_in_security_reaches_the_registry(
    tmp_path: Path, switch: str, field: str, longer: int
) -> None:
    """The loaded path: the operator sets the [security] key, the desugar copies it into [auth], and
    the registry names it."""
    settings = _load(tmp_path, f"[security]\n{switch} = {longer}\n")
    assert getattr(settings.auth, field) == longer
    assert switch in _names(sec=settings.security, auth=settings.auth)


@pytest.mark.parametrize(
    ("field", "value", "named"),
    [
        ("ad_session_recheck_seconds", 300, False),
        ("ad_session_recheck_seconds", 60, False),
        ("ad_session_recheck_seconds", 301, True),
        ("ad_session_recheck_seconds", 86_400, True),
        ("ad_session_recheck_strikes", 2, False),
        ("ad_session_recheck_strikes", 1, False),
        ("ad_session_recheck_strikes", 3, True),
        ("ad_session_recheck_strikes", 10, True),  # the load refuses anything above
        ("ad_session_recheck_max_users", 200, False),
        ("ad_session_recheck_max_users", 10_000, False),
        ("ad_session_recheck_max_users", 199, True),
        ("ad_session_recheck_max_users", 6, True),
        # A higher brake threshold ends more sessions and keeps none: stricter for revocation.
        ("ad_session_revoke_max", 5, False),
        ("ad_session_revoke_max", 6, False),
        ("ad_session_revoke_max", 150, False),
        ("ad_session_revoke_max", 4, True),
        ("ad_session_revoke_max", 0, True),
        ("ad_session_revoke_max_fraction", 0.34, False),
        ("ad_session_revoke_max_fraction", 0.99, False),  # the load refuses 1.0 while it runs
        ("ad_session_revoke_max_fraction", 0.33, True),
        ("ad_session_revoke_max_fraction", 0.01, True),
        # BACKLOG #3709's page on a run of unreachable passes: a longer run pages later.
        ("ad_reconcile_outage_passes", 3, False),
        ("ad_reconcile_outage_passes", 2, False),
        ("ad_reconcile_outage_passes", 4, True),
        ("ad_reconcile_outage_passes", 100, True),  # the load refuses anything above
    ],
)
def test_a_reconciler_knob_is_named_only_in_its_looser_direction(
    field: str, value: float, named: bool
) -> None:
    """Each is named alone, while the reconciler runs (AD on, a non-zero interval)."""
    assert _names(auth=_ad(**{field: value})) == ([field] if named else [])


@pytest.mark.parametrize(
    ("field", "value", "words"),
    [
        (
            "ad_session_recheck_seconds",
            600,
            "last 5 probes fail, at least 1200 s after its first such probe",
        ),
        ("ad_session_recheck_max_users", 6, "the page about one account the directory keeps"),
        ("ad_session_recheck_seconds", 600, "a failure bounded in time can end before it pages"),
        ("ad_session_recheck_max_users", 6, "a failure bounded in time can end before it pages"),
    ],
)
def test_a_reconciler_loosening_names_the_delay_to_the_unreachable_account_page(
    field: str, value: int, words: str
) -> None:
    """BACKLOG #3709. The page about one account the directory keeps failing for counts that
    account's own probes, so a longer interval or a smaller per-pass budget spaces them further
    apart: that changes which failures that vary over time raise the page, and when, and a
    failure bounded in time can end before it pages.
    The loosening says so."""
    assert words in dict(_pairs(auth=_ad(**{field: value})))[field]


@pytest.mark.parametrize(("run", "window"), [(4, 7), (5, 9), (100, 199)])
def test_the_outage_passes_loosening_names_the_unreachable_account_window(
    run: int, window: int
) -> None:
    """BACKLOG #3709 closing step 6. The per-account page weighs ``run`` of the account's last
    ``2 * run - 1`` probes, and the entry names that window for the configured value. It claims
    no direction the value moves that page in, beyond what holds for every value and pattern.

    RED when: the entry names a window other than ``2 * run - 1``, or claims an ordering such as
    the page waiting longer or coming sooner."""
    text = dict(_pairs(auth=_ad(ad_reconcile_outage_passes=run)))["ad_reconcile_outage_passes"]
    assert f"at {run} of up to its last {window} probes" in text
    assert "a pattern that pages at one value may never page at another" in text
    # The outage page's own floor says "no sooner than", which holds; only the account's part is
    # checked for an ordering claim.
    account = text.split("The same count bounds one account", 1)[1]
    for ordering in ("three probes", "sooner", "waits longer", "every pattern"):
        assert ordering not in account


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ad_session_recheck_strikes", 10),
        ("ad_session_recheck_max_users", 6),
        ("ad_session_revoke_max", 0),
        ("ad_session_revoke_max_fraction", 0.01),
        ("ad_reconcile_outage_passes", 100),
    ],
)
def test_a_reconciler_knob_is_not_named_while_no_reconciler_runs(field: str, value: float) -> None:
    """With AD off nothing reads them, and with the interval at 0 only that off entry is named. The
    last line is the control that the same value fires once the reconciler runs."""
    assert _names(auth=AuthSettings(**{field: value})) == []  # type: ignore[arg-type]
    off = _ad(ad_session_recheck_seconds=0, **{field: value})
    assert _names(auth=off) == ["ad_session_recheck_seconds"]
    assert _names(auth=_ad(**{field: value})) == [field]


@pytest.mark.parametrize(
    ("field", "value", "named"),
    [
        ("oidc_clock_skew_seconds", 60, False),
        ("oidc_clock_skew_seconds", 0, False),
        ("oidc_clock_skew_seconds", 61, True),
        ("oidc_clock_skew_seconds", 300, True),  # the load refuses anything above
        ("oidc_jwks_ttl_seconds", 3600, False),
        ("oidc_jwks_ttl_seconds", 0, False),
        ("oidc_jwks_ttl_seconds", 3601, True),
        ("oidc_jwks_ttl_seconds", 10_000_000, True),
        ("oidc_jwks_min_refetch_seconds", 300, False),
        ("oidc_jwks_min_refetch_seconds", 3600, False),  # no longer than the default TTL
        ("oidc_jwks_min_refetch_seconds", 299, True),
        ("oidc_jwks_min_refetch_seconds", 0, True),  # no amplification bound at all
        ("oidc_jwks_min_refetch_seconds", 3601, True),  # a withdrawn key verifies longer
        ("oidc_flow_ttl_seconds", 300, False),
        ("oidc_flow_ttl_seconds", 30, False),
        ("oidc_flow_ttl_seconds", 301, True),
        ("oidc_flow_ttl_seconds", 1800, True),  # the load refuses anything above
        ("oidc_max_age_seconds", 43_200, False),
        ("oidc_max_age_seconds", 300, False),
        ("oidc_max_age_seconds", 43_201, True),
        ("oidc_max_age_seconds", 86_400, True),  # the load refuses anything above
        # Only ever lowers a session's end below what the token and the absolute cap allow.
        ("oidc_session_max_hours", None, False),
        ("oidc_session_max_hours", 1, False),
        ("oidc_session_max_hours", 1000, False),
    ],
)
def test_an_oidc_knob_is_named_only_in_its_looser_direction(
    field: str, value: int | None, named: bool
) -> None:
    """Each is named alone, while OIDC is on."""
    assert _names(auth=_oidc(**{field: value})) == ([field] if named else [])


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("oidc_clock_skew_seconds", 300),
        ("oidc_jwks_ttl_seconds", 10_000_000),
        ("oidc_jwks_min_refetch_seconds", 0),
        ("oidc_flow_ttl_seconds", 1800),
        ("oidc_max_age_seconds", 86_400),
    ],
)
def test_an_oidc_knob_is_not_named_without_oidc(field: str, value: int) -> None:
    """Nothing reads them with OIDC off. The second line is the control."""
    assert _names(auth=AuthSettings(**{field: value})) == []  # type: ignore[arg-type]
    assert _names(auth=_oidc(**{field: value})) == [field]


def test_the_two_jwks_refetch_entries_say_which_way_they_loosen() -> None:
    """One field, two directions, and the text tells them apart."""
    field = "oidc_jwks_min_refetch_seconds"
    off = _risk(_oidc(**{field: 0}), field)
    fast = _risk(_oidc(**{field: 30}), field)
    slow = _risk(_oidc(**{field: 7200}), field)
    assert off is not None and fast is not None and slow is not None
    assert "no least time" in off
    assert "30 s, shorter than the default of 300 s" in fast
    assert "7200 s, longer than the default JWKS lifetime of 3600 s" in slow
    assert "withdrew" in slow


def test_the_breaker_direction_is_the_consumers() -> None:
    """The direction the breaker entries rest on, read from ``breaker_tripped``: a lower cap or a
    smaller share aborts a wave of revocations the default lets through."""
    wave = {"revoke_count": 4, "probed": 10}
    assert not breaker_tripped(**wave, max_absolute=5, max_fraction=0.34)
    assert breaker_tripped(**wave, max_absolute=3, max_fraction=0.34)
    assert not breaker_tripped(**wave, max_absolute=5, max_fraction=0.01)
    assert breaker_tripped(revoke_count=6, probed=100, max_absolute=5, max_fraction=0.01)
    assert not breaker_tripped(revoke_count=6, probed=100, max_absolute=5, max_fraction=0.34)


def test_a_password_floor_of_zero_says_there_is_none() -> None:
    """At 0 ``PasswordPolicy`` refuses nothing for length, so the entry says off, not shorter.
    Still no configured value in either text. A negative floor is refused at load (BACKLOG #5318)."""
    off = _risk(AuthSettings(password_min_length=0), "password_min_length")
    assert off is not None and "NO length floor" in off
    shorter = _risk(AuthSettings(password_min_length=8), "password_min_length")
    assert shorter is not None and "shorter than the default of 15" in shorter
    assert "NO length floor" not in shorter


def test_the_strike_entry_does_not_claim_to_delay_a_role_change() -> None:
    """``plan_pass`` strikes only the outcomes in ``REVOKE_REASONS``; a role change revokes at once."""
    risk = _risk(_ad(ad_session_recheck_strikes=5), "ad_session_recheck_strikes")
    assert risk is not None
    assert "groups" not in risk and "at least one absent, disabled" in risk


def test_the_interval_entry_says_it_delays_the_outage_page_too() -> None:
    """A run of ``ad_reconcile_outage_passes`` unreachable passes pages, so the interval multiplies
    that page's delay as well as a revocation's (BACKLOG #3709)."""
    risk = _risk(_ad(ad_session_recheck_seconds=600), "ad_session_recheck_seconds")
    assert risk is not None
    assert "at least 3 passes" in risk and "no sooner than 1200 s after the first" in risk


def test_the_outage_entry_quotes_the_run_and_its_delay() -> None:
    """The run length, the default, and the least the run costs at the configured interval: the
    page comes on the tenth pass, nine intervals after the first, and each pass's own run adds to
    that, so the text gives a floor."""
    risk = _risk(_ad(ad_reconcile_outage_passes=10), "ad_reconcile_outage_passes")
    assert risk is not None
    assert "at least 10 passes" in risk and "default of 3" in risk
    assert "no sooner than 2700 s after the first" in risk


def test_a_breaker_threshold_is_not_named_while_the_breaker_cannot_trip() -> None:
    """A budget at or below the cap disarms the breaker, so a low share aborts nothing. The control:
    the same share with an armed breaker is named."""
    dead = _ad(ad_session_revoke_max=1000, ad_session_revoke_max_fraction=0.01)
    assert _names(auth=dead) == []
    assert _names(auth=_ad(ad_session_revoke_max_fraction=0.01)) == [
        "ad_session_revoke_max_fraction"
    ]


def _ad_grouped(**over: object) -> AuthSettings:
    """AD with a paged nested-group search, the only case that reads its deadline."""
    return _ad(ad_group_search_base="OU=Groups,DC=test,DC=invalid", **over)


def _oidc_on(**over: object) -> AuthSettings:
    """:func:`_oidc`, which is defined further down, looked up when called."""
    return _oidc(**over)


#: Every numeric [auth] field the registry names: field -> (settings builder, a value looser than
#: the default, the switch it is named under). A new numeric field reds the census below until
#: someone reads its consumer and adds it here, with a looser value the registry must report, or
#: to the exempt set with a reason. The bool floor cannot see these: it iterates booleans.
_NUMERIC_AUTH_NAMED: dict[str, tuple[Any, object, str]] = {
    "session_idle_timeout_minutes": (AuthSettings, 31, "sign_out_after_idle_minutes"),
    "session_absolute_hours": (AuthSettings, 13, "max_session_hours"),
    "max_sessions_per_user": (AuthSettings, 6, "max_sessions_per_user"),
    "step_up_max_age_seconds": (AuthSettings, 301, "step_up_max_age_seconds"),
    "totp_skew_steps": (AuthSettings, 1, "totp_skew_steps"),
    "mfa_recovery_code_count": (AuthSettings, 11, "mfa_recovery_code_count"),
    "mfa_verify_min_elapsed_seconds": (AuthSettings, 0.5, "mfa_verify_min_elapsed_seconds"),
    "password_min_length": (AuthSettings, 14, "password_min_length"),
    "lockout_threshold": (AuthSettings, 6, "lockout_threshold"),
    "lockout_minutes": (AuthSettings, 14, "lockout_minutes"),
    "lockout_max_minutes": (AuthSettings, 1439, "lockout_max_minutes"),
    "initial_password_expiry_hours": (AuthSettings, 73, "initial_password_expiry_hours"),
    "ad_connect_timeout": (_ad, 11.0, "ad_connect_timeout"),
    "ad_receive_timeout": (_ad, 11.0, "ad_receive_timeout"),
    "ad_group_search_deadline": (_ad_grouped, 121.0, "ad_group_search_deadline"),
    "ad_session_recheck_seconds": (_ad, 301, "ad_session_recheck_seconds"),
    "ad_session_recheck_strikes": (_ad, 3, "ad_session_recheck_strikes"),
    "ad_session_recheck_max_users": (_ad, 199, "ad_session_recheck_max_users"),
    "ad_session_revoke_max": (_ad, 4, "ad_session_revoke_max"),
    "ad_session_revoke_max_fraction": (_ad, 0.33, "ad_session_revoke_max_fraction"),
    "ad_reconcile_outage_passes": (_ad, 4, "ad_reconcile_outage_passes"),
    "oidc_clock_skew_seconds": (_oidc_on, 61, "oidc_clock_skew_seconds"),
    "oidc_jwks_ttl_seconds": (_oidc_on, 3601, "oidc_jwks_ttl_seconds"),
    "oidc_jwks_min_refetch_seconds": (_oidc_on, 299, "oidc_jwks_min_refetch_seconds"),
    "oidc_flow_ttl_seconds": (_oidc_on, 301, "oidc_flow_ttl_seconds"),
    "oidc_callback_min_elapsed_seconds": (_oidc_on, 0.5, "oidc_callback_min_elapsed_seconds"),
    "oidc_flow_cache_max": (_oidc_on, 513, "oidc_flow_cache_max"),
    "oidc_max_age_seconds": (_oidc_on, 43_201, "oidc_max_age_seconds"),
    "login_rate_limit_per_ip": (AuthSettings, 11, "login_rate_limit_per_ip"),
    "login_rate_limit_global": (AuthSettings, 61, "login_rate_limit_global"),
    "login_rate_limit_window_seconds": (AuthSettings, 59.0, "login_rate_limit_window_seconds"),
    "phi_read_rate_limit_per_actor": (AuthSettings, 121, "phi_read_rate_limit_per_actor"),
    "phi_read_rate_limit_window_seconds": (
        AuthSettings,
        59.0,
        "phi_read_rate_limit_window_seconds",
    ),
    "monitoring_read_rate_limit_per_actor": (
        AuthSettings,
        601,
        "monitoring_read_rate_limit_per_actor",
    ),
    "monitoring_read_rate_limit_window_seconds": (
        AuthSettings,
        59.0,
        "monitoring_read_rate_limit_window_seconds",
    ),
    "admin_write_rate_limit_per_actor": (AuthSettings, 13, "admin_write_rate_limit_per_actor"),
    "admin_write_rate_limit_window_seconds": (
        AuthSettings,
        14.0,
        "admin_write_rate_limit_window_seconds",
    ),
    "admin_write_min_interval_seconds": (AuthSettings, 0.1, "admin_write_min_interval_seconds"),
}
_NUMERIC_AUTH_EXEMPT = {
    # Only lowers a session's end: the sign-in takes the earlier of it and the token's expiry.
    "oidc_session_max_hours": "never looser",
    # Ships OFF (0), so no value of it is looser than the default.
    "phi_read_rate_limit_global": "ships off",
    "monitoring_read_rate_limit_global": "ships off",
}


def _is_numeric(annotation: object) -> bool:
    """An int or a float, alone or in a union (``int | None``, ``int | float``). bool is its own
    annotation, so the bool floor's fields stay out."""
    return annotation in (int, float) or any(a in (int, float) for a in get_args(annotation))


def test_every_numeric_auth_field_is_named_or_exempt() -> None:
    numeric = {n for n, f in AuthSettings.model_fields.items() if _is_numeric(f.annotation)}
    assert numeric == set(_NUMERIC_AUTH_NAMED) | set(_NUMERIC_AUTH_EXEMPT)
    assert not set(_NUMERIC_AUTH_NAMED) & set(_NUMERIC_AUTH_EXEMPT)


@pytest.mark.parametrize("field", sorted(_NUMERIC_AUTH_NAMED))
def test_each_census_field_is_named_at_its_looser_value(field: str) -> None:
    """The behavioural arm: a field listed as named must really be named at its looser value, so
    adding a name to the census without a registry entry still reds."""
    build, value, switch = _NUMERIC_AUTH_NAMED[field]
    assert switch in _names(auth=build(**{field: value}))


def _jwk(kid: str) -> dict[str, str]:
    """A synthetic P-256 verification key as a JWK."""
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()

    def b64u(n: int) -> str:
        return base64.urlsafe_b64encode(n.to_bytes(32, "big")).rstrip(b"=").decode("ascii")

    return {"kty": "EC", "crv": "P-256", "kid": kid, "x": b64u(numbers.x), "y": b64u(numbers.y)}


@pytest.mark.parametrize(
    ("ttl", "min_refetch", "served"),
    [(3600, 300, False), (60, 300, False), (60, 4000, True), (4000, 300, True)],
)
def test_the_jwks_direction_is_the_consumers(ttl: int, min_refetch: int, served: bool) -> None:
    """``JwksCache`` keeps verifying with a key the IdP has withdrawn until both its TTL and its
    refetch floor have passed since the last fetch, so either one past 3600 s keeps that key in use
    longer than the defaults allow. Read at 3601 s."""
    old, new = _jwk("old"), _jwk("new")
    bodies = [{"keys": [old, new]}, {"keys": [new]}]  # the second fetch withdraws "old"
    now = [0.0]
    cache = JwksCache(
        lambda: json.dumps(bodies.pop(0)).encode(),
        ttl_seconds=ttl,
        min_refetch_seconds=min_refetch,
        clock=lambda: now[0],
    )
    cache.get_key("old", alg=SignatureAlgorithm.ES256)
    now[0] = 3601.0
    if served:
        cache.get_key("old", alg=SignatureAlgorithm.ES256)
    else:
        with pytest.raises(JwksError):
            cache.get_key("old", alg=SignatureAlgorithm.ES256)


def test_the_near_off_values_the_vault_measured_are_named() -> None:
    """The three measured silent cases, together: each named under its own field."""
    named = _names(
        auth=AuthSettings(
            login_rate_limit_window_seconds=1e-6,
            login_rate_limit_global=1_000_000_000,
            login_rate_limit_per_ip=1_000_000_000,
        )
    )
    assert named == [
        "login_rate_limit_window_seconds",
        "login_rate_limit_per_ip",
        "login_rate_limit_global",
    ]
    # The admin-write window refuses 0 at load, so its near-off value is a tiny positive one; the
    # gap must then be shorter still, so it is named beside it.
    admin = _names(
        auth=AuthSettings(
            admin_write_rate_limit_window_seconds=1e-6, admin_write_min_interval_seconds=0
        )
    )
    assert admin == ["admin_write_rate_limit_window_seconds", "admin_write_min_interval_seconds"]


def test_the_threshold_ceiling_is_nists() -> None:
    """A pin, so an edit to the constant is a visible decision: NIST SP 800-63B-4 section 3.2.2 (5.2.2
    in rev. 3) caps consecutive failed attempts on one account at 100."""
    assert LOCKOUT_THRESHOLD_CEILING == 100


async def test_each_limiter_off_value_reaches_the_built_limiters(engine: Engine) -> None:
    """Ground the entries in AuthService's own wiring rather than in literal limiter arguments, so a
    change to how these settings reach the sign-in and ceremony limiters reds here.

    Each value the registry names must let far more than the default budget through the limiter it
    names, and the default must refuse inside that budget."""
    from messagefoundry.auth.service import AuthService

    def admitted(settings: AuthSettings, *, addresses: int, ceremony: bool = False) -> int:
        service = AuthService(engine.store, settings)
        if ceremony:
            return sum(service.allow_reauth_attempt("user-1") for _ in range(200))
        return sum(service.allow_login_attempt(f"10.0.0.{i % addresses}") for i in range(200))

    default = AuthSettings()
    assert admitted(default, addresses=1) == 10  # the per-address limit
    assert admitted(default, addresses=50) == 60  # the all-clients limit
    assert admitted(default, addresses=1, ceremony=True) == 10  # the per-user ceremony limit

    off = AuthSettings(login_rate_limit_enabled=False)
    assert admitted(off, addresses=1) == 200
    assert admitted(off, addresses=1, ceremony=True) == 200

    no_window = AuthSettings(login_rate_limit_window_seconds=0.0)
    assert admitted(no_window, addresses=1) == 200
    assert admitted(no_window, addresses=1, ceremony=True) == 200

    no_per_ip = AuthSettings(login_rate_limit_per_ip=0)
    assert admitted(no_per_ip, addresses=1) == 60  # only the all-clients limit holds
    assert admitted(no_per_ip, addresses=1, ceremony=True) == 200  # "the same number sets" it

    no_global = AuthSettings(login_rate_limit_global=0)
    assert admitted(no_global, addresses=50) == 200  # a spread spray is never refused

    # The values the registry does NOT name, because each refuses more: none may admit more than
    # the default does. A negative count is refused at load (BACKLOG #5318), so the smallest
    # working count stands in.
    assert admitted(AuthSettings(login_rate_limit_per_ip=1), addresses=1) <= 10
    assert admitted(AuthSettings(login_rate_limit_per_ip=1), addresses=1, ceremony=True) <= 10
    assert admitted(AuthSettings(login_rate_limit_global=1), addresses=50) <= 60


#: The two [auth] windows that were bare floats (vault BACKLOG #2466), and the values no float
#: window may load. The admin-write window already refused them.
_BARE_WINDOWS = ["login_rate_limit_window_seconds", "phi_read_rate_limit_window_seconds"]
_NON_FINITE_WINDOWS = [float("nan"), float("inf"), float("-inf")]


@pytest.mark.parametrize("field", [*_BARE_WINDOWS, "admin_write_rate_limit_window_seconds"])
@pytest.mark.parametrize("value", _NON_FINITE_WINDOWS)
def test_a_non_finite_window_is_refused_at_load(field: str, value: float) -> None:
    """A NaN or +inf window never prunes, so its counts fill once and then refuse for good."""
    with pytest.raises(ValueError, match="finite number"):
        AuthSettings(**{field: value})  # type: ignore[arg-type]


@pytest.mark.parametrize("field", _BARE_WINDOWS)
@pytest.mark.parametrize("text", ["nan", "inf", "-inf", "NaN", "Infinity"])
def test_a_non_finite_window_from_the_environment_is_refused(field: str, text: str) -> None:
    """The same refusal on the env path, where the value arrives as text."""
    with pytest.raises(ValueError, match="finite number"):
        load_settings(environ={f"MEFOR_AUTH_{field.upper()}": text}, default_file=False)


@pytest.mark.parametrize("field", _BARE_WINDOWS)
@pytest.mark.parametrize("value", [0.0, 1e-6, 3600.0, 86400.0])
def test_a_finite_window_still_loads(field: str, value: float) -> None:
    """The control for the refusals around it: a finite value from 0 up to the cap loads. A window
    of 0 stays the named off value it was; a negative one is refused (BACKLOG #5318)."""
    assert getattr(AuthSettings(**{field: value}), field) == value  # type: ignore[arg-type]


@pytest.mark.parametrize("field", [*_BARE_WINDOWS, "admin_write_rate_limit_window_seconds"])
@pytest.mark.parametrize("value", [math.nextafter(86400.0, math.inf), 1e12, 1e300])
def test_a_window_past_one_day_is_refused_at_load(field: str, value: float) -> None:
    """A huge finite window holds every counted attempt for longer than the process lives, which
    is the NaN failure by another spelling. Review round 1 measured 1e12 loading unnamed."""
    with pytest.raises(ValueError, match="less than or equal to 86400"):
        AuthSettings(**{field: value})  # type: ignore[arg-type]
    assert AuthSettings(**{field: 86400.0})  # type: ignore[arg-type]


def test_the_guide_quotes_the_window_cap_the_load_applies() -> None:
    """The guide restates the cap, so it is tied to the constant: moving one reds this."""
    from messagefoundry.config.settings import _RATE_WINDOW_MAX_SECONDS

    guide = (Path(__file__).parents[1] / "docs" / "SECURITY-LOOSENING.md").read_text("utf-8")
    assert f"A window above `{_RATE_WINDOW_MAX_SECONDS:g}` s (one day)" in guide
    assert _RATE_WINDOW_MAX_SECONDS == 24 * 60 * 60


def test_an_unpruned_window_refuses_every_attempt_once_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Why the load refuses NaN and +inf, shown on the limiter those settings build: the count fills
    and never drains, however much time passes. A finite window drains."""
    from types import SimpleNamespace

    from messagefoundry.auth import ratelimit

    # The limiter's own clock only, as its other tests replace it; never the process-wide one.
    clock = [0.0]
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def after_a_long_wait(window: float) -> bool:
        clock[0] = 0.0
        limiter = ratelimit.SlidingWindowRateLimiter(per_key=2, glob=0, window_seconds=window)
        assert [limiter.allow("a") for _ in range(3)] == [True, True, False]
        clock[0] = 1e9
        return limiter.allow("a")

    assert after_a_long_wait(float("nan")) is False
    assert after_a_long_wait(float("inf")) is False
    assert after_a_long_wait(60.0) is True


@pytest.mark.parametrize("escalate", [True, False])
@pytest.mark.parametrize("minutes", [0, -5])
def test_a_zero_lockout_never_refuses_the_next_attempt(minutes: int, escalate: bool) -> None:
    """Ground the lockout entry in next_lockout_state: at 0 or less the lock is set, and the very
    next attempt finds it already lapsed, so the count restarts and no lock is live."""
    from messagefoundry.store.store import next_lockout_state

    locked = next_lockout_state(
        failed_attempts=4,
        locked_until=None,
        lock_cycles=0,
        now=1000.0,
        threshold=5,
        lockout_seconds=minutes * 60,
        max_lockout_seconds=1440 * 60,
        escalate=escalate,
        lockable=True,
    )
    assert locked.just_locked
    assert locked.locked_until is not None
    after = next_lockout_state(
        failed_attempts=locked.attempts,
        locked_until=locked.locked_until,
        lock_cycles=locked.cycles,
        now=1000.001,
        threshold=5,
        lockout_seconds=minutes * 60,
        max_lockout_seconds=1440 * 60,
        escalate=escalate,
        lockable=True,
    )
    # A live lock would keep counting past the threshold; a lapsed one restarts the count.
    assert after.attempts == 1
    assert after.locked_until is None
    assert not after.just_locked


def test_a_disabled_limiter_does_not_also_report_its_zeroed_parts() -> None:
    """With the limiter unbuilt, a zeroed per_ip, global or window changes nothing, so only the
    enable switch is named, as email_tls_verify is not named under a cleartext email_use_tls."""
    named = _names(
        auth=AuthSettings(
            login_rate_limit_enabled=False,
            login_rate_limit_per_ip=0,
            login_rate_limit_global=0,
            login_rate_limit_window_seconds=0.0,
        )
    )
    assert named == ["login_rate_limit_enabled"]


def test_both_zero_counts_are_each_named() -> None:
    named = _names(auth=AuthSettings(login_rate_limit_per_ip=0, login_rate_limit_global=0))
    assert named == ["login_rate_limit_per_ip", "login_rate_limit_global"]


def test_a_short_window_is_named_beside_its_loose_counts() -> None:
    """Only a window of 0 or less stands in for its counts. A merely short one still counts, so a
    loose count beside it is a second, separate loosening."""
    named = _names(
        auth=AuthSettings(login_rate_limit_window_seconds=30.0, login_rate_limit_per_ip=20)
    )
    assert named == ["login_rate_limit_window_seconds", "login_rate_limit_per_ip"]
    off = _names(auth=AuthSettings(login_rate_limit_window_seconds=0.0, login_rate_limit_per_ip=20))
    assert off == ["login_rate_limit_window_seconds"]


def test_a_short_window_over_counts_that_are_all_off_is_not_named() -> None:
    """Review round 2: a window paces only its counts. With every one at 0 it paces nothing, so
    naming it as looser would be a false warning; the zeroed counts are named instead."""
    assert _names(
        auth=AuthSettings(
            login_rate_limit_per_ip=0,
            login_rate_limit_global=0,
            login_rate_limit_window_seconds=1.0,
        )
    ) == ["login_rate_limit_per_ip", "login_rate_limit_global"]
    assert _names(
        auth=AuthSettings(phi_read_rate_limit_per_actor=0, phi_read_rate_limit_window_seconds=1.0)
    ) == ["phi_read_rate_limit_per_actor"]
    assert _names(
        auth=AuthSettings(
            admin_write_rate_limit_per_actor=0, admin_write_rate_limit_window_seconds=1.0
        )
    ) == ["admin_write_rate_limit_per_actor"]
    # One live count is enough for the window to matter again.
    assert _names(
        auth=AuthSettings(login_rate_limit_per_ip=0, login_rate_limit_window_seconds=1.0)
    ) == ["login_rate_limit_window_seconds", "login_rate_limit_per_ip"]
    assert _names(
        auth=AuthSettings(
            phi_read_rate_limit_per_actor=0,
            phi_read_rate_limit_global=50,
            phi_read_rate_limit_window_seconds=1.0,
        )
    ) == ["phi_read_rate_limit_window_seconds", "phi_read_rate_limit_per_actor"]


def test_a_disabled_or_windowless_limiter_does_not_also_report_its_parts() -> None:
    """The PHI-read and admin-write limiters follow the sign-in limiter's rule: with the limiter
    unbuilt, or its window at 0 or less, its parts change nothing and are not named."""
    assert _names(
        auth=AuthSettings(
            phi_read_rate_limit_enabled=False,
            phi_read_rate_limit_per_actor=0,
            phi_read_rate_limit_window_seconds=0.0,
        )
    ) == ["phi_read_rate_limit_enabled"]
    assert _names(
        auth=AuthSettings(
            phi_read_rate_limit_window_seconds=0.0, phi_read_rate_limit_per_actor=1_000_000
        )
    ) == ["phi_read_rate_limit_window_seconds"]
    assert _names(
        auth=AuthSettings(
            admin_write_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=0,
            admin_write_rate_limit_window_seconds=1.0,
            admin_write_min_interval_seconds=0.0,
        )
    ) == ["admin_write_rate_limit_enabled"]


def test_a_lock_that_never_holds_does_not_also_report_its_ceiling() -> None:
    """At lockout_minutes of 0 or less no lock holds, so the ceiling it doubles to changes nothing."""
    named = _names(auth=AuthSettings(lockout_minutes=0, lockout_max_minutes=0))
    assert named == ["lockout_minutes"]


def test_a_ceiling_at_the_default_or_above_is_not_named_even_with_escalation_off() -> None:
    """With lockout_minutes at or above the default ceiling, every lock already lasts at least as
    long as the default's longest, so a flat ceiling there is not looser than the default."""
    assert _names(auth=AuthSettings(lockout_minutes=1440, lockout_max_minutes=1440)) == []
    assert _names(auth=AuthSettings(lockout_minutes=2000, lockout_max_minutes=2000)) == []


def test_escalation_off_above_the_default_lock_names_only_the_ceiling() -> None:
    """A longer-than-default lock with escalation off: the lock is stricter, the ceiling is not."""
    auth = AuthSettings(lockout_minutes=16, lockout_max_minutes=16)
    assert _names(auth=auth) == ["lockout_max_minutes"]
    risk = _risk(auth, "lockout_max_minutes")
    assert risk is not None
    assert "escalation is OFF" in risk


def test_a_short_lock_with_the_default_ceiling_names_only_the_lock() -> None:
    assert _names(auth=AuthSettings(lockout_minutes=1, lockout_max_minutes=1440)) == [
        "lockout_minutes"
    ]


def _oidc(**over: object) -> AuthSettings:
    """OIDC-enabled auth settings with the fields the model requires (it needs AD for roles)."""
    base: dict[str, object] = {
        "ad_enabled": True,
        "ad_server": "ldaps://dc.test.invalid",
        "ad_user_search_base": "OU=Staff,DC=test,DC=invalid",
        "ad_bind_dn": "CN=svc-mefor,OU=Service,DC=test,DC=invalid",
        "ad_bind_password": "synthetic",
        "ad_domain": "test.invalid",  # the UPN suffix the username allow-list falls back to
        "oidc_enabled": True,
        "oidc_issuer": "https://idp.test.invalid",
        "oidc_client_id": "mefor-console",
        "oidc_client_secret": "synthetic",
        "oidc_authorization_endpoint": "https://idp.test.invalid/authorize",
        "oidc_token_endpoint": "https://idp.test.invalid/token",
        "oidc_jwks_uri": "https://idp.test.invalid/jwks",
        "oidc_allowed_endpoints": ["idp.test.invalid"],
    }
    base.update(over)
    return AuthSettings(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("cap", "named"),
    [
        (512, False),  # the default
        (511, False),
        (1, False),  # the least the load accepts (BACKLOG #5318): 0 refused every flow
        (513, True),
        (1_000_000_000, True),  # the value the vault measured as silently lifting the cap
    ],
)
def test_the_oidc_flow_cache_cap_is_named_only_above_its_default(cap: int, named: bool) -> None:
    got = _names(auth=_oidc(oidc_flow_cache_max=cap))
    assert got == (["oidc_flow_cache_max"] if named else [])


@pytest.mark.parametrize(
    ("floor", "named"),
    [
        (1.0, False),  # the default
        (2.5, False),  # stricter; the load keeps it below the flow lifetime
        (0.5, True),
        (1e-6, True),
        (0.0, True),  # off
    ],
)
def test_the_oidc_callback_floor_is_named_only_below_its_default(floor: float, named: bool) -> None:
    got = _names(auth=_oidc(oidc_callback_min_elapsed_seconds=floor))
    assert got == (["oidc_callback_min_elapsed_seconds"] if named else [])


def test_the_oidc_callback_floor_is_not_named_without_oidc() -> None:
    """The flows it floors exist only with OIDC on."""
    assert _names(auth=AuthSettings(oidc_callback_min_elapsed_seconds=0)) == []


def test_a_time_floor_says_off_at_zero_and_looser_below_the_default() -> None:
    off = _risk(AuthSettings(mfa_verify_min_elapsed_seconds=0), "mfa_verify_min_elapsed_seconds")
    assert off is not None
    assert "there is no least time" in off
    weak = _risk(AuthSettings(mfa_verify_min_elapsed_seconds=0.5), "mfa_verify_min_elapsed_seconds")
    assert weak is not None
    assert "shorter than the default of 1 s" in weak


def test_the_second_factor_floor_entry_never_quotes_the_configured_value() -> None:
    """PR 1842: CodeQL reads an mfa_* attribute as a password source, and this entry reaches the
    serve WARNING and stdout, so the configured number must stay out of it. The other floors still
    quote theirs (the control arm), so a text that dropped every value would not pass either."""
    mfa = _risk(AuthSettings(mfa_verify_min_elapsed_seconds=0.37), "mfa_verify_min_elapsed_seconds")
    assert mfa is not None
    assert "0.37" not in mfa
    gap = _risk(
        AuthSettings(admin_write_min_interval_seconds=0.037), "admin_write_min_interval_seconds"
    )
    assert gap is not None
    assert "0.037" in gap


def test_the_oidc_flow_cache_cap_is_not_named_without_oidc() -> None:
    """The cache is built only with OIDC on, so the cap is inert without it."""
    assert _names(auth=AuthSettings(oidc_flow_cache_max=1_000_000_000)) == []


# --- [approvals]: the dual-control dwell floor and expiry ceiling (BACKLOG #2489) -------------------

#: The name the narrowed-list entry carries (vault BACKLOG #3123). Qualified, because a bare
#: ``operations`` says nothing in a list of switches.
_OPS = "approvals.operations"


def _approvals(**over: float) -> ApprovalsSettings:
    """Dual control ON with the default operations held, so its limits are live and the held list
    itself is not a loosening (vault BACKLOG #3123)."""
    return ApprovalsSettings(enabled=True, **over)


def _approval_risks(approvals: ApprovalsSettings) -> dict[str, str]:
    """Switch name -> risk text for an ``[approvals]`` section, every other input at default."""
    return dict(_pairs(approvals=approvals))


@pytest.mark.parametrize(
    ("floor", "named"),
    [
        (2.0, False),  # the default
        (5.0, False),  # stricter
        (1.9, True),
        (1e-6, True),
        (0.0, True),  # off
    ],
)
def test_the_approval_dwell_is_named_only_below_its_default(floor: float, named: bool) -> None:
    got = _names(approvals=_approvals(min_dwell_seconds=floor))
    assert got == (["min_dwell_seconds"] if named else [])


@pytest.mark.parametrize(
    ("hours", "named"),
    [
        (72.0, False),  # the default
        (1.0, False),  # stricter
        (72.5, True),
        (0.0, True),  # never expires
    ],
)
def test_the_approval_expiry_is_named_only_above_its_default(hours: float, named: bool) -> None:
    got = _names(approvals=_approvals(expiry_hours=hours))
    assert got == (["expiry_hours"] if named else [])


def test_the_approval_limits_are_not_named_while_dual_control_holds_nothing() -> None:
    """Dual control ships OFF, so off is the shipped posture and its limits change nothing. The
    third call is the control: the same values with an operation held are named."""
    off = ApprovalsSettings(min_dwell_seconds=0.0, expiry_hours=0.0)
    assert _names(approvals=off) == []
    # The empty list is named for itself (vault BACKLOG #3123). Its limits bind nothing, so they
    # are still not named.
    no_ops = ApprovalsSettings(enabled=True, operations=[], min_dwell_seconds=0.0, expiry_hours=0.0)
    assert _names(approvals=no_ops) == [_OPS]
    held = _approvals(min_dwell_seconds=0.0, expiry_hours=0.0)
    assert _names(approvals=held) == ["min_dwell_seconds", "expiry_hours"]


def test_the_approval_entries_say_off_at_zero_and_quote_a_looser_value() -> None:
    risks = _approval_risks
    off = risks(_approvals(min_dwell_seconds=0.0, expiry_hours=0.0))
    assert "the moment it is made" in off["min_dwell_seconds"]
    assert "never expires" in off["expiry_hours"]
    weak = risks(_approvals(min_dwell_seconds=0.5, expiry_hours=96.0))
    assert "0.5 s after it is made, sooner than the default of 2 s" in weak["min_dwell_seconds"]
    assert "96 h, longer than the default of 72 h" in weak["expiry_hours"]
    # A value just past the default must not print as the default.
    near = risks(_approvals(min_dwell_seconds=1.9999999, expiry_hours=72.0000001))
    assert "1.9999999 s" in near["min_dwell_seconds"]
    assert "72.0000001 h" in near["expiry_hours"]


async def test_posture_route_reports_the_approval_dwell_the_app_was_built_with(
    engine: Engine,
) -> None:
    """The route reads the [approvals] the app's approval gate enforces, not a default. The
    default app is the control."""

    async def switches(approvals: ApprovalsSettings | None = None) -> list[str]:
        app = create_app(engine, allow_no_auth=True, approvals=approvals)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            resp = await client.get("/security/posture")
        assert resp.status_code == 200
        return [entry["switch"] for entry in resp.json()["loosenings"]]

    loose = await switches(_approvals(min_dwell_seconds=0.0, expiry_hours=0.0))
    assert {"min_dwell_seconds", "expiry_hours"} <= set(loose)
    default = await switches()
    assert "min_dwell_seconds" not in default and "expiry_hours" not in default
    # Vault BACKLOG #3123: the same route names a narrowed operations list.
    assert _OPS not in loose and _OPS not in default
    narrowed = await switches(_held(["dead_letter_replay"]))
    assert _OPS in narrowed


# --- [approvals].operations: a default operation left out of dual control (vault BACKLOG #3123) ----

#: What ``[approvals].operations`` holds when the operator writes no list, read off the model.
_DEFAULT_HELD: list[str] = ApprovalsSettings().operations


def _held(operations: list[str], *, enabled: bool = True) -> ApprovalsSettings:
    return ApprovalsSettings(enabled=enabled, operations=operations)


def test_the_default_held_operations_are_the_two_the_next_test_drops() -> None:
    """The next test reads its cases off the model, so an emptied default would leave it with no
    case and still green. This pins the list it reads."""
    assert _DEFAULT_HELD == ["connection_purge", "dead_letter_replay"]


@pytest.mark.parametrize("dropped", _DEFAULT_HELD)
def test_each_default_operation_left_out_of_dual_control_is_named(dropped: str) -> None:
    """Each default operation is dropped in turn. The entry names the dropped one and not the kept
    one, so it comes from the difference and not from the list being short."""
    kept = [op for op in _DEFAULT_HELD if op != dropped]
    assert kept, "a one-item default would make this the empty-list case"
    risks = _approval_risks(_held(kept))
    assert list(risks) == [_OPS]
    assert f"leaves out the default operation {dropped}. " in risks[_OPS]
    assert not any(op in risks[_OPS] for op in kept)
    # Opting config_reload in does not make up for it.
    assert _names(approvals=_held([*kept, "config_reload"])) == [_OPS]


def test_a_dropped_purge_or_replay_is_named_by_its_own_name() -> None:
    """The two cases the row names, written out by hand so they do not lean on the default list."""
    purge = _approval_risks(_held(["dead_letter_replay"]))[_OPS]
    assert "the default operation connection_purge. " in purge and "dead_letter_replay" not in purge
    replay = _approval_risks(_held(["connection_purge"]))[_OPS]
    assert "the default operation dead_letter_replay. " in replay
    assert "connection_purge" not in replay
    # Both dropped with one opt-in operation still held: each is named, and config_reload is not.
    # The names end the sentence, so no later phrase reads as a third operation.
    both = _approval_risks(_held(["config_reload"]))[_OPS]
    assert "the default operations connection_purge, dead_letter_replay. " in both
    assert "config_reload" not in both
    for risk in (purge, replay, both):
        assert "no second approver" in risk


@pytest.mark.parametrize(
    "operations",
    [
        ["connection_purge", "dead_letter_replay"],  # the default, written out
        ["dead_letter_replay", "connection_purge"],  # order is not a narrowing
        ["connection_purge", "connection_purge", "dead_letter_replay"],  # nor is a repeat
        ["connection_purge", "dead_letter_replay", "config_reload"],  # wider is stricter
    ],
)
def test_a_list_holding_every_default_operation_is_not_named(operations: list[str]) -> None:
    assert _names(approvals=_held(operations)) == []


@pytest.mark.parametrize("operations", [[], ["dead_letter_replay"], ["config_reload"]])
def test_a_narrowed_list_is_not_named_while_dual_control_is_off(operations: list[str]) -> None:
    """Dual control ships off, so off is the shipped posture whatever the list holds. The second
    assertion is the control: the same list is named once dual control is on."""
    assert _names(approvals=_held(operations, enabled=False)) == []
    assert _names(approvals=_held(operations)) == [_OPS]


def test_an_empty_list_with_dual_control_on_is_named_as_holding_nothing() -> None:
    """``enabled = true`` with ``operations = []`` loads, and the gate then holds no action at all.
    That is the narrowing in its largest form, and it has its own wording."""
    risk = _approval_risks(_held([]))[_OPS]
    assert "holds no operation" in risk
    assert "leaves out" not in risk
    # The wording belongs to the empty list alone.
    assert "holds no operation" not in _approval_risks(_held(["config_reload"]))[_OPS]


def test_a_narrowed_list_is_named_beside_its_loosened_limits() -> None:
    """One operation still held keeps the dwell and expiry live, so all three are named."""
    loose = ApprovalsSettings(
        enabled=True, operations=["dead_letter_replay"], min_dwell_seconds=0.0, expiry_hours=0.0
    )
    assert _names(approvals=loose) == [_OPS, "min_dwell_seconds", "expiry_hours"]


def test_the_docs_quote_the_default_held_operations() -> None:
    """The guide and the settings reference restate the default list, and the registry follows the
    field. So both are tied to the field here: a default that moves reds this. The last assertion
    of each pair is the control, a longer list the row must not already hold."""
    docs = Path(__file__).parents[1] / "docs"
    quoted = "`[" + ", ".join(f'"{op}"' for op in _DEFAULT_HELD) + "]`"
    longer = quoted.replace("]`", ', "config_reload"]`')
    guide = (docs / "SECURITY-LOOSENING.md").read_text("utf-8")
    rows = {
        "guide": next(
            line for line in guide.splitlines() if line.startswith("| | `[approvals].operations`")
        ),
        "reference": next(
            line
            for line in (docs / "CONFIGURATION.md").read_text("utf-8").splitlines()
            if line.startswith("| `operations` | list[str] |")
        ),
    }
    for where, row in rows.items():
        assert quoted in row, where
        assert longer not in row, where
    entry = guide.split("### `[approvals].operations` without a default operation", 1)[1]
    entry = entry.split("\n### ", 1)[0]
    for op in _DEFAULT_HELD:
        assert f"`{op}`" in entry, op


@pytest.mark.usefixtures("bounded_warn_only_retention", "verified_log_forwarding")
def test_serve_names_a_narrowed_operations_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The serve-time loosening WARNING reads the loaded ``[approvals]``: the entry names the one
    operation this file leaves out, which no default section could produce. The two fixtures stand
    down the start gates this test is not about, as ``tests/test_cli.py`` does for the helper
    borrowed here."""
    from tests.test_cli import _SECURE_ALERTS, _SECURE_RETENTION, _run_secure_serve

    narrowed = (
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS
        + '[approvals]\nenabled = true\noperations = ["dead_letter_replay"]\n'
    )
    rc, _ = _run_secure_serve(tmp_path, monkeypatch, narrowed)
    assert rc == 0
    out = capsys.readouterr().out
    assert f"{_OPS} (" in out and "the default operation connection_purge. " in out


# --- the credential reminders (ASVS 6.4.5; BACKLOG #2227 and #2008 step 4) --------------------


def test_each_reminder_warn_days_zero_is_a_named_loosening() -> None:
    """BACKLOG #2227: each warn_days = 0 turned its reminder off with only a runner debug line."""
    named = dict(
        _pairs(
            cert_monitor=CertMonitorSettings(warn_days=0),
            backup=BackupSettings(),
            rotation=SecretRotationSettings(warn_days=0),
        )
    )
    assert "cert_expiry reminder" in named["cert_monitor.warn_days"]
    assert "periodic secret-rotation reminder off" in named["secret_rotation.warn_days"]
    # Not "however overdue": under enforce the start-time checks still alert, and the text says so.
    assert "start-time expiry checks are the only source" in named["secret_rotation.warn_days"]
    # The control: the shipped leads, and longer ones, name nothing.
    for cert, rotation in ((30, 14), (90, 60)):
        on = _names(
            cert_monitor=CertMonitorSettings(warn_days=cert),
            backup=BackupSettings(),
            rotation=SecretRotationSettings(warn_days=rotation),
        )
        assert "cert_monitor.warn_days" not in on and "secret_rotation.warn_days" not in on


def test_a_reminder_lead_below_its_default_is_a_named_loosening() -> None:
    """As #1131 names a limit looser than its default: a one-day lead leaves no time to renew."""
    named = dict(
        _pairs(
            cert_monitor=CertMonitorSettings(warn_days=29),
            backup=BackupSettings(),
            rotation=SecretRotationSettings(warn_days=1),
        )
    )
    assert "warn_days = 29, shorter than the default of 30" in named["cert_monitor.warn_days"]
    assert "warn_days = 1, shorter than the default of 14" in named["secret_rotation.warn_days"]


def test_a_reminder_interval_above_its_default_is_a_named_loosening() -> None:
    """BACKLOG #2008, #3301: a slow rescan delays a reminder, and a very large value used to load
    with nothing named. The default, and a faster cadence, name nothing; with the reminder off the
    interval is not named on top of the warn_days entry."""
    named = dict(
        _pairs(
            cert_monitor=CertMonitorSettings(check_interval_seconds=1e9),
            backup=BackupSettings(),
            rotation=SecretRotationSettings(check_interval_seconds=86_401.0),
        )
    )
    assert (
        "check_interval_seconds = 1000000000.0, longer than the default of 43200"
        in named["cert_monitor.check_interval_seconds"]
    )
    assert (
        "check_interval_seconds = 86401.0, longer than the default of 86400"
        in named["secret_rotation.check_interval_seconds"]
    )
    # The after-the-deadline clause only where the interval reaches warn_days + 1 days.
    assert "after the deadline itself" in named["cert_monitor.check_interval_seconds"]
    assert "after the deadline itself" not in named["secret_rotation.check_interval_seconds"]
    # The lead counts whole days rounded down, so the window opens warn_days + 1 days before the
    # deadline: 15 days, 1_296_000 s, for warn_days = 14. The clause prints from exactly that value,
    # and a second less prints none.
    clause = (
        ", which is at least the 15 days between the warn window opening and the deadline, "
        "since warn_days = 14 counts whole days, so that reminder can come after the deadline "
        "itself"
    )
    for interval, printed in ((1_296_000.0, True), (1_295_999.0, False)):
        entry = dict(
            _pairs(
                cert_monitor=CertMonitorSettings(warn_days=14, check_interval_seconds=interval),
                backup=BackupSettings(),
                rotation=SecretRotationSettings(),
            )
        )["cert_monitor.check_interval_seconds"]
        assert (clause in entry) is printed, entry
        assert ("after the deadline" in entry) is printed, entry
    # No "; " inside an entry: the serve warning joins whole entries with it.
    assert not any("; " in named[k] for k in named if k.endswith("check_interval_seconds"))
    keys = ("cert_monitor.check_interval_seconds", "secret_rotation.check_interval_seconds")
    for cert, rotation in ((43_200.0, 86_400.0), (60.0, 3_600.0)):
        on = _names(
            cert_monitor=CertMonitorSettings(check_interval_seconds=cert),
            backup=BackupSettings(),
            rotation=SecretRotationSettings(check_interval_seconds=rotation),
        )
        assert not any(k in on for k in keys), on
    off = _names(
        cert_monitor=CertMonitorSettings(warn_days=0, check_interval_seconds=1e9),
        backup=BackupSettings(),
        rotation=SecretRotationSettings(warn_days=0, check_interval_seconds=1e9),
    )
    assert not any(k in off for k in keys), off
    assert "cert_monitor.warn_days" in off and "secret_rotation.warn_days" in off


@pytest.mark.parametrize("section", [CertMonitorSettings, SecretRotationSettings])
@pytest.mark.parametrize("value", [float("nan"), float("inf"), 0.0, -1.0])
def test_a_reminder_interval_that_is_not_a_finite_positive_number_is_refused(
    section: type[CertMonitorSettings] | type[SecretRotationSettings], value: float
) -> None:
    """BACKLOG #2008: see the check_interval_seconds validator in settings.py for why NaN is
    refused; infinity would sleep forever."""
    with pytest.raises(ValueError, match="finite number > 0"):
        section(check_interval_seconds=value)


def test_a_reminder_interval_one_step_past_its_default_does_not_print_as_the_default() -> None:
    """repr round-trips, as the [auth] limits print theirs."""
    value = math.nextafter(43_200.0, math.inf)
    named = dict(
        _pairs(
            cert_monitor=CertMonitorSettings(check_interval_seconds=value),
            backup=BackupSettings(),
            rotation=SecretRotationSettings(),
        )
    )
    assert f"= {value!r}, longer" in named["cert_monitor.check_interval_seconds"]
    assert "= 43200, longer" not in named["cert_monitor.check_interval_seconds"]


def _rules(*rules: dict[str, object]) -> AlertsSettings:
    return AlertsSettings.model_validate({"rules": list(rules)})


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param({"event_type": "any", "mute": True}, id="catch-all-mute"),
        pytest.param({"event_type": "cert_expiry", "transports": []}, id="no-transport"),
        pytest.param(
            {"event_type": "secret_rotation", "escalate": [{"after_count": 2, "transports": []}]},
            id="escalate-tier-to-nowhere",
        ),
        pytest.param(
            {"event_type": "initial_credential_expiring", "connection": "a*", "mute": True},
            id="glob-scoped-mute",
        ),
    ],
)
def test_a_rule_that_can_silence_a_reminder_is_a_named_loosening(rule: dict[str, object]) -> None:
    """BACKLOG #2008 step 4: what ASVS 6.4.5's trigger 1 names. The rule decision sends a matching
    reminder to no transport, after the recipient gate has passed, and nothing said so."""
    named = dict(_pairs(alerts=_rules(rule)))
    assert "rules[0]" in named["alerts.rules"]
    assert "to no transport" in named["alerts.rules"]


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param({"event_type": "connection_stopped", "mute": True}, id="other-event"),
        pytest.param(
            {"event_type": "any", "min_depth": 5, "mute": True}, id="depth-rule-never-matches"
        ),
        pytest.param({"event_type": "any", "transports": ["email"]}, id="routes-somewhere"),
        pytest.param(
            {"event_type": "cert_expiry", "escalate": [{"after_count": 2, "severity": "critical"}]},
            id="tier-keeps-transports",
        ),
    ],
)
def test_a_rule_that_cannot_silence_a_reminder_is_not_named(rule: dict[str, object]) -> None:
    assert "alerts.rules" not in _names(alerts=_rules(rule))


def test_the_silencing_entry_names_each_rule_and_quotes_its_id() -> None:
    """Every silencing rule is named, by position and by its id. The id is operator text, so it is
    quoted with repr and a control character in it never reaches the log raw."""
    named = dict(
        _pairs(
            alerts=_rules(
                {"event_type": "connection_stopped", "mute": True},
                {"event_type": "cert_expiry", "mute": True, "id": "quiet\ncerts"},
                {"event_type": "any", "transports": []},
            )
        )
    )
    risk = named["alerts.rules"]
    assert risk.startswith("2 [[alerts.rules]] entries")
    assert "rules[1] (id 'quiet\\ncerts') matches cert_expiry, " in risk
    assert "rules[2] matches initial_credential_expiring/cert_expiry/secret_rotation" in risk
    assert "\n" not in risk
    # The serve warning joins whole entries with "; ", so the entry must not use it inside itself.
    assert "; " not in risk


def test_the_reminder_event_types_are_rule_targetable_and_emitted() -> None:
    """The silencing check names rules by these types, so each must be one a rule can match and
    one the notifier actually emits. A renamed type would make the check under-report silently."""
    from messagefoundry.config.settings import (
        _ALERT_EVENT_TYPES,
        CREDENTIAL_REMINDER_EVENT_TYPES,
    )
    from messagefoundry.pipeline import alert_sinks

    source = Path(alert_sinks.__file__).read_text(encoding="utf-8")
    for event_type in CREDENTIAL_REMINDER_EVENT_TYPES:
        assert event_type in _ALERT_EVENT_TYPES, event_type
        assert f'"type": "{event_type}"' in source, event_type


async def test_posture_route_reports_the_cert_monitor_the_app_was_given(engine: Engine) -> None:
    """The route reads [cert_monitor] off app.state, where the managed lifespan stashes it. The
    default app is the control."""

    async def switches(cert_monitor: CertMonitorSettings | None) -> list[str]:
        app = create_app(engine, allow_no_auth=True)
        if cert_monitor is not None:
            app.state.cert_monitor_settings = cert_monitor
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            resp = await client.get("/security/posture")
        assert resp.status_code == 200
        return [entry["switch"] for entry in resp.json()["loosenings"]]

    assert "cert_monitor.warn_days" in await switches(CertMonitorSettings(warn_days=0))
    assert "cert_monitor.warn_days" not in await switches(None)


def test_a_zero_flow_cache_cap_refuses_every_flow() -> None:
    """Ground the direction in FlowCache: 0 is stricter, which is why it is not named."""
    from messagefoundry.auth.oidc.flow import FlowCache, FlowCacheFullError, PendingFlow

    flow = PendingFlow(
        state="s",
        nonce="n",
        code_verifier="v",
        return_to="/ui",
        client_ip="10.0.0.1",
        deadline=0.0,
    )
    FlowCache(global_cap=1).put("flow-0", flow)  # the control: a cap of 1 admits one
    for cap in (0, -1):
        with pytest.raises(FlowCacheFullError):
            FlowCache(global_cap=cap).put("flow-1", flow)


async def test_near_off_values_admit_what_the_default_refuses(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ground the near-off entries in AuthService's own limiters. A fake clock steps 1 ms per call,
    so the measurement does not depend on the host's timer resolution; it replaces the name only
    inside the limiter module, never the event loop's clock."""
    import types

    from messagefoundry.auth import ratelimit
    from messagefoundry.auth.service import AuthService

    ticks = iter(range(10**9))
    monkeypatch.setattr(
        ratelimit, "time", types.SimpleNamespace(monotonic=lambda: next(ticks) / 1000)
    )

    def admitted(settings: AuthSettings, leg: str, *, addresses: int = 1) -> int:
        service = AuthService(engine.store, settings)
        calls = {
            "login": lambda i: service.allow_login_attempt(f"10.0.0.{i % addresses}"),
            "ceremony": lambda i: service.allow_reauth_attempt("user-1"),
            "phi": lambda i: service.allow_phi_read("user-1"),
            "admin": lambda i: service.allow_admin_write("user-1"),
        }
        return sum(calls[leg](i) for i in range(200))

    default = AuthSettings()
    assert admitted(default, "login") == 10
    assert admitted(default, "login", addresses=50) == 60
    assert admitted(default, "ceremony") == 10
    assert admitted(default, "phi") == 120
    assert admitted(default, "admin") == 2  # the 0.15 s gap: t = 0 and t = 0.15 of a 0.2 s burst

    tiny = AuthSettings(login_rate_limit_window_seconds=1e-6)
    assert admitted(tiny, "login") == 200
    assert admitted(tiny, "ceremony") == 200
    assert admitted(AuthSettings(login_rate_limit_per_ip=1_000_000_000), "login") == 60
    assert admitted(AuthSettings(login_rate_limit_per_ip=1_000_000_000), "ceremony") == 200
    huge_global = AuthSettings(login_rate_limit_global=1_000_000_000)
    assert admitted(huge_global, "login", addresses=50) == 200
    assert admitted(AuthSettings(phi_read_rate_limit_window_seconds=1e-6), "phi") == 200
    assert admitted(AuthSettings(phi_read_rate_limit_per_actor=1_000_000_000), "phi") == 200
    no_gap = AuthSettings(admin_write_min_interval_seconds=0)
    assert admitted(no_gap, "admin") == 12
    near_off = AuthSettings(
        admin_write_rate_limit_window_seconds=1e-6, admin_write_min_interval_seconds=0
    )
    assert admitted(near_off, "admin") == 200


# --- [api].trusted_proxies covering more than one address (BACKLOG #1131) ----------------------


def _proxied(*entries: str) -> ApiSettings:
    return ApiSettings(tls_terminated_upstream=True, trusted_proxies=list(entries))


@pytest.mark.parametrize("entry", ["0.0.0.0/0", "::/0"])
def test_a_trust_every_peer_proxy_entry_is_a_named_loosening(entry: str) -> None:
    """A prefix of 0 trusts X-Forwarded-For from every peer of its family, as the refused '*' does.
    It still loads (this change names it, it does not refuse it)."""
    api = _proxied("10.0.0.1", entry)
    assert _names(api=api) == ["trusted_proxies"]


@pytest.mark.parametrize("entry", ["10.0.0.1", "10.0.0.1/32", "::1", "::1/128", "fd00::1"])
def test_a_single_host_proxy_entry_is_not_a_loosening(entry: str) -> None:
    """The control for the range arm below: one address is the proxy itself, so nothing is named."""
    assert _names(api=_proxied(entry)) == []


_WHOLE_FAMILY = "which together cover every address of their family"
_RANGE = "each a range of more than one address"


def _proxy_risk(*entries: str) -> str:
    return dict(_pairs(api=_proxied(*entries)))["trusted_proxies"]


def _named(risk: str) -> list[str]:
    """The entries a proxy risk names, in order: each clause's comma-separated list after
    "includes". Read whole, never by substring, since ``10.0.0.1`` is a substring of
    ``10.0.0.16/28`` (BACKLOG #3393). A risk with no clause it can read fails here, so a reworded
    clause cannot make every "not named" check pass on an empty list."""
    clause = rf"includes (.+?), (?:{re.escape(_WHOLE_FAMILY)}|{re.escape(_RANGE)})"
    listed = re.findall(clause, risk)
    assert listed, risk
    return [entry for entries in listed for entry in entries.split(", ")]


@pytest.mark.parametrize(
    "entry",
    [
        "10.0.0.0/31",  # two addresses: the smallest IPv4 range
        "fd00::/127",  # two addresses: the smallest IPv6 range
        "10.0.0.0/30",  # a small pool
        # "10.0.0.1" is a prefix of this entry's text, so the substring check this test once made,
        # "10.0.0.1" not in risk, goes red here on a correct risk. It cannot tell the host from
        # this range (#3393).
        "10.0.0.16/28",
        "10.0.0.0/8",
        "fd00::/8",
    ],
)
def test_a_multi_address_proxy_entry_is_a_named_loosening(entry: str) -> None:
    """BACKLOG #1131: any host inside a trusted range may forge X-Forwarded-For, so every entry
    covering more than one address is named, however small. It still loads (advisory only)."""
    pairs = _pairs(api=_proxied("10.0.0.1", entry))
    assert [name for name, _ in pairs] == ["trusted_proxies"]
    risk = dict(pairs)["trusted_proxies"]
    assert _RANGE in risk and _WHOLE_FAMILY not in risk
    # The range is named; the single-host proxy entry beside it is not blamed.
    assert _named(risk) == [entry]


def test_multi_address_entries_are_read_strictly_and_named_once() -> None:
    assert _classify_proxy_entries(
        ["10.1.2.3/0", "10.0.0.1", "fd00::/127", "10.0.0.0/31", "fd00::/127"]
    ) == ([], ["fd00::/127", "10.0.0.0/31"])


def test_proxy_entries_keep_input_order_across_both_families() -> None:
    """BACKLOG #3393: the docstring said "in order", and IPv4 entries came first whatever the input.
    Red under the per-family order: ``["10.0.0.0/8", "fd00::/8"]``."""
    assert _classify_proxy_entries(["fd00::/8", "10.0.0.0/8"]) == ([], ["fd00::/8", "10.0.0.0/8"])
    risk = _proxy_risk("fd00::/8", "10.0.0.1", "10.0.0.0/8")
    assert _named(risk) == ["fd00::/8", "10.0.0.0/8"]
    # The whole-family list keeps input order too. Red under the per-family order, which put
    # ``0.0.0.0/0`` first.
    low, high = _split("::/0", 1)
    whole = [high, "0.0.0.0/0", low]
    assert _classify_proxy_entries(whole) == (whole, [])


@pytest.mark.parametrize(
    ("entries", "named"),
    [
        (["10.0.0.0/08", "10.0.0.0/8"], "10.0.0.0/08 (also written as 10.0.0.0/8)"),
        (["10.0.0.0/8", "10.0.0.0/08"], "10.0.0.0/8 (also written as 10.0.0.0/08)"),
        (["10.0.0.0/8", "::ffff:10.0.0.0/104"], "10.0.0.0/8 (also written as ::ffff:10.0.0.0/104)"),
        (["::ffff:10.0.0.0/104", "10.0.0.0/8"], "::ffff:10.0.0.0/104 (also written as 10.0.0.0/8)"),
        (
            ["::ffff:a00:0/104", "::ffff:10.0.0.0/104"],
            "::ffff:a00:0/104 (also written as ::ffff:10.0.0.0/104)",
        ),
        # An identical repeat is the same spelling, so there is nothing else to name.
        (["10.0.0.0/8", "10.0.0.0/8"], "10.0.0.0/8"),
    ],
)
def test_one_network_spelled_twice_is_named_once_under_its_first_spelling(
    entries: list[str], named: str
) -> None:
    """BACKLOG #3393: duplicates were removed by spelling, so one network written two ways was
    named twice. A mapped entry names the IPv4 range it maps, since uvicorn is handed both
    spellings of either (BACKLOG #3042). The later spellings ride along in parentheses, since
    uvicorn trusts the network until every one of them is removed."""
    assert _classify_proxy_entries(entries) == ([], [named])


def test_every_later_spelling_of_a_named_network_is_carried_in_the_risk() -> None:
    """BACKLOG #3393: an operator who removes only the named spelling still trusts the network
    under the others, so the risk names them too, in list order, each once.

    Mutation: drop the ``also written as`` suffix. Red: only the first spelling is named."""
    entries = ["10.0.0.0/8", "::ffff:10.0.0.0/104", "10.0.0.0/08", "fd00::/8"]
    risk = _proxy_risk(*entries)
    assert _named(risk) == [
        "10.0.0.0/8 (also written as ::ffff:10.0.0.0/104 and 10.0.0.0/08)",
        "fd00::/8",
    ]


def test_a_respelled_whole_family_entry_is_named_once() -> None:
    """The mapped block and ``0.0.0.0/0`` both trust every IPv4 peer, so the second adds nothing
    but its spelling."""
    assert _classify_proxy_entries(["::ffff:0:0/96", "0.0.0.0/0"]) == (
        ["::ffff:0:0/96 (also written as 0.0.0.0/0)"],
        [],
    )
    assert _classify_proxy_entries(["0.0.0.0/0", "::ffff:0:0/96"]) == (
        ["0.0.0.0/0 (also written as ::ffff:0:0/96)"],
        [],
    )


def test_a_whole_family_and_a_range_in_another_family_each_get_their_wording() -> None:
    risk = _proxy_risk("0.0.0.0/0", "fd00::/8")
    # The serve WARNING separates loosenings with "; ", so one risk must not contain it.
    assert "; " not in risk
    whole, _, rest = risk.partition(". Also, ")
    assert "0.0.0.0/0" in whole and _WHOLE_FAMILY in whole and "fd00::/8" not in whole
    assert "fd00::/8" in rest and _RANGE in rest and "0.0.0.0/0" not in rest


def test_a_range_beside_a_whole_family_entry_of_the_same_family_gets_the_whole_family_wording() -> (
    None
):
    """The family is trusted whole, so a range inside it is named with that wording, as the
    SECURITY-LOOSENING.md section says, and no range clause is added."""
    risk = _proxy_risk("0.0.0.0/0", "10.0.0.0/8")
    assert _WHOLE_FAMILY in risk and _RANGE not in risk
    assert "0.0.0.0/0" in risk and "10.0.0.0/8" in risk


def test_the_trust_every_peer_check_skips_a_host_bits_entry() -> None:
    """A host-bits entry no longer loads (BACKLOG #2488), so this arm moved off ``ApiSettings``. The
    helper still reads entries as uvicorn does, where ``10.1.2.3/0`` is a literal that trusts no
    peer, so it must not be named as covering every address."""
    assert _classify_proxy_entries(["10.1.2.3/0"]) == ([], [])
    assert _classify_proxy_entries(["10.1.2.3/0", "0.0.0.0/0"]) == (["0.0.0.0/0"], [])


def test_the_trust_every_peer_check_reads_entries_with_the_load_s_own_parser() -> None:
    """BACKLOG #3042: one parser serves the load, the allow-list pin and this check. A zoned entry
    loads nowhere, so it is skipped here too."""
    assert _classify_proxy_entries(["fe80::%eth0/64"]) == ([], [])
    assert _classify_proxy_entries(["fe80::%eth0/64", "fd00::/8"]) == ([], ["fd00::/8"])


_MAPPED_BLOCK = ipaddress.ip_network("::ffff:0:0/96")
#: The IPv6 rest of ``::/0`` beside the mapped block: 96 ranges, none of them mapped.
_MAPPED_REST = [str(n) for n in ipaddress.ip_network("::/0").address_exclude(_MAPPED_BLOCK)]


def test_a_mapped_entry_counts_as_the_ipv4_range_it_names() -> None:
    """BACKLOG #3042: a mapped entry loads, and uvicorn is handed both spellings of it, so it trusts
    the IPv4 hosts it names. ``::ffff:0:0/96`` is the whole IPv4 family, and so is a mapped half
    beside a plain one; neither may pass as a narrow IPv6 range.

    Mutation: drop ``_ipv4_meaning`` from ``_classify_proxy_entries``. Red: classed as a range."""
    assert _classify_proxy_entries(["::ffff:0:0/96"]) == (["::ffff:0:0/96"], [])
    # The upper IPv4 half in its mapped spelling, built so no routable literal sits in the file.
    halves = ["0.0.0.0/1", str(ipaddress.IPv6Network(((0xFFFF << 32) | (1 << 31), 97)))]
    assert _classify_proxy_entries(halves) == (halves, [])
    risk = _proxy_risk("::ffff:0:0/96")
    assert _WHOLE_FAMILY in risk and _RANGE not in risk
    # An IPv6 range holding the whole mapped block trusts every IPv4 host's mapped hop, so it is
    # named once, as the whole family; one beside it is still a range.
    assert _classify_proxy_entries(["::/80", "fd00::/8"]) == (["::/80"], ["fd00::/8"])
    assert _classify_proxy_entries(["::fffe:0:0/95"]) == (["::fffe:0:0/95"], [])
    # The IPv6 rest of ::/0 beside the mapped block still covers every IPv6 address.
    whole, ranges = _classify_proxy_entries([*_MAPPED_REST, str(_MAPPED_BLOCK)])
    assert ranges == [] and len(whole) == len(_MAPPED_REST) + 1
    # Control: a narrow mapped range is a range, and a mapped host is neither.
    assert _classify_proxy_entries(["::ffff:10.0.0.0/120", "::ffff:10.0.0.1"]) == (
        [],
        ["::ffff:10.0.0.0/120"],
    )


def test_an_ipv4_entry_s_mapped_twin_completes_the_ipv6_family() -> None:
    """BACKLOG #3393: uvicorn is handed ``0.0.0.0/0``'s mapped twin ``::ffff:0:0/96`` too
    (:func:`uvicorn_trusted_hosts`), so beside the IPv6 rest of ``::/0`` it trusts every IPv6 peer.
    The rest was named as narrow ranges, because the twin never counted toward IPv6's collapse.

    Mutation: drop the twin from IPv6's collapse. Red: the rest is classed as ranges."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    entries = [*_MAPPED_REST, "0.0.0.0/0"]
    # The premise, asked of uvicorn itself: what it is handed trusts a mapped and a plain IPv6 peer.
    # Control: without the IPv4 entry the mapped peer is not trusted.
    trusted = _TrustedHosts(uvicorn_trusted_hosts(entries))
    # One mapped peer in each half of the mapped block, so a twin covering only half is caught.
    assert "::ffff:10.0.0.1" in trusted and "::ffff:203.0.113.9" in trusted
    assert "2001:db8::9" in trusted  # the rest's own peers, for "every IPv6 peer"
    assert "::ffff:203.0.113.9" not in _TrustedHosts(uvicorn_trusted_hosts(_MAPPED_REST))
    assert _classify_proxy_entries(entries) == (entries, [])
    risk = _proxy_risk(*entries)
    assert _WHOLE_FAMILY in risk and _RANGE not in risk
    # Control: an IPv4 range whose twin leaves part of the mapped block out completes nothing.
    narrow = [*_MAPPED_REST, "10.0.0.0/8"]
    assert _classify_proxy_entries(narrow) == ([], narrow)


def _split(network: str, bits: int) -> list[str]:
    """``network`` cut into 2**bits equal ranges. Built rather than written out, so the file carries
    no routable address literal for the forbidden-content scan to stop on."""
    return [str(n) for n in ipaddress.ip_network(network).subnets(prefixlen_diff=bits)]


@pytest.mark.parametrize(
    "entries",
    [
        _split("0.0.0.0/0", 1),
        _split("::/0", 1),
        ["10.0.0.1", *_split("0.0.0.0/0", 2)],
    ],
)
def test_ranges_whose_union_covers_a_family_are_a_named_loosening(entries: list[str]) -> None:
    """Review round 1: two halves trust every peer as surely as one /0 does."""
    risk = _proxy_risk(*entries)
    assert _WHOLE_FAMILY in risk
    # Every range in the union is named, in input order, so a regression naming only one half reds
    # here. The single-host proxy entry adds nothing to the union, so it is not blamed.
    assert _named(risk) == [e for e in entries if ipaddress.ip_network(e).num_addresses > 1]


def test_a_repeated_trust_every_peer_entry_is_named_once() -> None:
    risk = _proxy_risk("::/0", "::/0")
    assert risk.count("::/0") == 1


def test_ranges_that_leave_a_gap_get_the_range_wording_not_the_whole_family_one() -> None:
    quarters = _split("0.0.0.0/0", 2)[:3]
    risk = _proxy_risk(*quarters)
    assert _RANGE in risk and _WHOLE_FAMILY not in risk
    assert all(q in risk for q in quarters)
    # Half of each family is neither family whole. An IPv4 entry does count toward IPv6 as its
    # mapped twin (#3393), but this one's twin covers only half the mapped block.
    halves = (_split("0.0.0.0/0", 1)[0], _split("::/0", 1)[1])
    risk = _proxy_risk(*halves)
    assert _RANGE in risk and _WHOLE_FAMILY not in risk


def test_uvicorn_reads_a_prefix_zero_entry_the_way_the_registry_does() -> None:
    """Ground the discriminator in uvicorn's own parser, which __main__ hands the list verbatim."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    assert "203.0.113.9" in _TrustedHosts(["0.0.0.0/0"])
    assert "2001:db8::9" in _TrustedHosts(["::/0"])
    assert "203.0.113.9" not in _TrustedHosts(["10.1.2.3/0"])
    halves = _TrustedHosts(_split("0.0.0.0/0", 1))
    assert "10.9.9.9" in halves
    assert "203.0.113.9" in halves
    # A /31 and a /127 trust BOTH their addresses, so neither is a single proxy host.
    pair_v4 = _TrustedHosts(["10.0.0.0/31"])
    assert "10.0.0.0" in pair_v4 and "10.0.0.1" in pair_v4
    pair_v6 = _TrustedHosts(["fd00::/127"])
    assert "fd00::" in pair_v6 and "fd00::1" in pair_v6


# --- [api].plaintext_upstream_hop_acknowledged (BACKLOG #1179) --------------------------------
# Owner ruling 2026-09-27 (#2006 question (a)): a silent weakening keeps ASVS 12.3.3 at partial.
# The acknowledgement is therefore a listed loosening, as the #1967 retention acknowledgements are.


def _terminated(*, ack: bool, cert: bool = False) -> ApiSettings:
    """A declared upstream terminator, optionally acknowledged and optionally with an operator cert.

    The cert paths are never opened here: api_tls_source reads only whether one is configured."""
    fields: dict[str, object] = {
        "tls_terminated_upstream": True,
        "trusted_proxies": ["10.0.0.1"],
        "plaintext_upstream_hop_acknowledged": ack,
    }
    if cert:
        fields["tls_cert_file"] = "operator-cert.pem"
        fields["tls_key_file"] = "operator-key.pem"
    return ApiSettings(**fields)  # type: ignore[arg-type]


def test_the_plaintext_hop_acknowledgement_is_a_named_loosening() -> None:
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=_terminated(ack=True),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    risk = named["plaintext_upstream_hop_acknowledged"]
    # What the site gives up, not merely that a switch is set: the hop is plaintext and unprotected.
    assert "PLAINTEXT" in risk
    assert "deploying site's job" in risk
    assert "tls_cert_file" in risk


def test_the_plaintext_hop_acknowledgement_is_not_reported_when_unset() -> None:
    """The negative control. The shipped [api] defaults acknowledge nothing, and a terminator with no
    acknowledgement is not a loosening here: serve REFUSES it, so there is no weakening to report."""
    assert "plaintext_upstream_hop_acknowledged" not in _names()
    assert "plaintext_upstream_hop_acknowledged" not in _names(api=_terminated(ack=False))


def test_the_plaintext_hop_acknowledgement_is_not_reported_when_a_cert_serves_the_hop() -> None:
    """With an operator tls_cert_file the engine serves that hop over TLS (api_tls_source's order), so
    the acknowledgement is inert and reporting it would name a weakening that does not exist."""
    assert "plaintext_upstream_hop_acknowledged" not in _names(api=_terminated(ack=True, cert=True))
    # The control that makes the zero above mean something: the same object without the cert fires.
    assert "plaintext_upstream_hop_acknowledged" in _names(api=_terminated(ack=True))


# --- a plain ldap:// AD bind: refused at every posture (vault BACKLOG #3533 item 1) -------------
#
# It used to be released by [auth].ad_allow_insecure_ldap at [security].enforcement = warn (#2354),
# while verify-off LDAPS was refused with no escape (#3230). Both binds carry the same two passwords,
# so the plain one is refused the same way, and the opt-in is a REMOVED key. Each arm below runs at
# both dial settings: the warn arm is the one the change exists for.


_PLAIN_LDAP_AUTH = """
[auth]
ad_enabled = true
ad_server = "ldap://dc.test.invalid:389"
ad_user_search_base = "OU=Staff,DC=test,DC=invalid"
ad_bind_dn = "CN=svc-mefor,OU=Service,DC=test,DC=invalid"
"""

#: The bind password comes from the env, as the docs say, so no file-secret warning is involved.
_BIND_ENV = {"MEFOR_AUTH_AD_BIND_PASSWORD": "synthetic"}

#: What the load-time refusal says. The pre-#3533 message offered the opt-in instead.
_PLAIN_REFUSED = "refused with no escape"


def _load_plain_ldap(
    tmp_path: Path, enforcement: str, auth: str = _PLAIN_LDAP_AUTH
) -> ServiceSettings:
    path = tmp_path / "messagefoundry.toml"
    path.write_text(f'[security]\nenforcement = "{enforcement}"\n{auth}', encoding="utf-8")
    return load_settings(config_path=path, environ=_BIND_ENV)


@pytest.mark.parametrize("enforcement", ["enforce", "warn"])
@pytest.mark.parametrize(
    "server",
    [
        "ldap://dc.test.invalid:389",
        # A loopback ldap:// (an on-box LDAPS proxy): the cleartext-hop gradient's loopback ALLOW
        # was deliberately not extended to this hop.
        "ldap://127.0.0.1:389",
        # ldap3 dials a scheme-less host on 389 with no TLS, even one whose name starts with "ldaps".
        "ldapsrv01.test.invalid",
    ],
    ids=["remote", "loopback", "bare-host"],
)
def test_a_plain_ldap_bind_is_refused_at_load_at_every_posture(
    tmp_path: Path, enforcement: str, server: str
) -> None:
    auth = _PLAIN_LDAP_AUTH.replace("ldap://dc.test.invalid:389", server)
    with pytest.raises(ValueError, match=_PLAIN_REFUSED) as refused:
        _load_plain_ldap(tmp_path, enforcement, auth)
    assert "cleartext" in str(refused.value)


@pytest.mark.parametrize("enforcement", ["enforce", "warn"])
def test_the_removed_opt_in_is_refused_by_name_at_load(tmp_path: Path, enforcement: str) -> None:
    """Beside an ldaps:// address, where it used to do nothing, the key is refused rather than
    dropped, and the refusal names the key and the decision. Without the removed-key entry, the
    loader would offer a spelling suggestion for a key that is not misspelled."""
    auth = _PLAIN_LDAP_AUTH.replace("ldap://", "ldaps://") + "ad_allow_insecure_ldap = true\n"
    with pytest.raises(
        ValueError, match=r"\[auth\]\.ad_allow_insecure_ldap was REMOVED"
    ) as refused:
        _load_plain_ldap(tmp_path, enforcement, auth)
    assert "cleartext" in str(refused.value)


def test_the_removed_opt_in_is_refused_by_name_when_built_in_code() -> None:
    """A section built in code skips the loader, and ``extra="ignore"`` would drop the key."""
    with pytest.raises(ValueError, match="ad_allow_insecure_ldap was REMOVED"):
        AuthSettings.model_validate({"ad_allow_insecure_ldap": True})


def test_surrounding_whitespace_does_not_hide_an_ldaps_address() -> None:
    """ldap3 strips the address before it reads the scheme, so the engine must too: otherwise a
    padded ldaps:// address reads as plain here and gets ldap3's unverified default TLS there."""
    from messagefoundry.config.settings import is_ldaps_address

    assert is_ldaps_address("  ldaps://dc.test.invalid ")
    assert not is_ldaps_address(" ldap://dc.test.invalid")
    assert not _ad(ad_server=" ldaps://dc.test.invalid:636").plain_ldap_bind


@pytest.mark.parametrize("enforcement", ["enforce", "warn"])
def test_an_ldaps_server_loads_at_either_posture(tmp_path: Path, enforcement: str) -> None:
    """The control for the refusals above: the same config with an ldaps:// address loads."""
    settings = _load_plain_ldap(
        tmp_path, enforcement, _PLAIN_LDAP_AUTH.replace("ldap://", "ldaps://")
    )
    assert settings.auth.plain_ldap_bind is False


def test_the_authenticator_refuses_a_plain_bind_at_every_dial() -> None:
    """The build-time repeat, for a caller that hands LdapAuthenticator an AuthSettings that never
    passed the load-time refusal. AuthSettings refuses a plain bind only while ad_enabled, so these
    build with AD off; the authenticator must not assume the load check ran."""
    from messagefoundry.auth.ldap import LdapAuthenticator, LdapError

    auth = _ad(ad_enabled=False, ad_server="ldap://dc.test.invalid:389")
    for enforcing in (True, False):
        with pytest.raises(LdapError, match="refused, with no escape"):
            LdapAuthenticator(auth, enforcing=enforcing)
    # A bare host that starts with "ldaps" is still a plain bind.
    with pytest.raises(LdapError, match="refused, with no escape"):
        LdapAuthenticator(
            _ad(ad_enabled=False, ad_server="ldapsrv01.test.invalid"), enforcing=False
        )


def test_a_refused_plain_bind_never_resolves_the_bind_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The refusal runs before the secret fetch, so a build about to refuse holds no password."""
    from messagefoundry.auth import ldap as ldap_module

    calls: list[object] = []
    monkeypatch.setattr(ldap_module, "resolve_connector_secret", lambda *a, **k: calls.append(a))
    auth = _ad(ad_enabled=False, ad_server="ldap://dc.test.invalid:389")
    with pytest.raises(ldap_module.LdapError, match="refused, with no escape"):
        ldap_module.LdapAuthenticator(auth, enforcing=False)
    assert calls == []


# --- the cross-field refusal, keyed on model_fields_set ---------------------------------------
#
# These go through load_settings, NOT the constructor. Constructing AuthSettings(...) in Python marks
# every passed field as "set", so a constructor-only test cannot distinguish the shipped default from an
# explicitly-typed 300 — which is the entire distinction the guard turns on. It would pass while proving
# nothing.


def _load(
    tmp_path: Path, toml: str, cli: dict[str, dict[str, object]] | None = None
) -> ServiceSettings:
    path = tmp_path / "messagefoundry.toml"
    path.write_text(toml, encoding="utf-8")
    # environ={} so an ambient MEFOR_* on the developer's box cannot move the posture under the test.
    return load_settings(config_path=path, cli=cli, environ={})


def test_shipped_default_does_not_break_a_non_ad_deployment(tmp_path: Path) -> None:
    """The reason the refusal had to be re-keyed: with a non-zero SHIPPED default, an unconditional
    'requires ad_enabled' rule would fail startup on every deployment that does not use AD."""
    # `local_users` was not an AuthSettings field, so this fixture used to say nothing at all — the very
    # silence the unknown-key refusal now removes. `ad_enabled = false` states "no AD" in a real field.
    settings = _load(tmp_path, "[auth]\nad_enabled = false\n")
    assert settings.auth.ad_session_recheck_seconds == 300
    assert settings.auth.ad_enabled is False


def test_explicit_value_without_ad_still_refuses(tmp_path: Path) -> None:
    """THE test that proves the guard still bites. An operator who typed a value believes directory
    revocation now propagates; a silently-dead security control is worse than one never enabled.

    Note the value is the SAME as the shipped default — so this can only pass if the check keys on
    `model_fields_set` rather than on the value."""
    with pytest.raises(ValueError, match="ad_session_recheck_seconds requires ad_enabled"):
        _load(tmp_path, "[auth]\nad_session_recheck_seconds = 300\n")


def test_explicit_zero_without_ad_loads(tmp_path: Path) -> None:
    """Explicitly disabling the loop on a non-AD box is coherent, not an error — there is nothing to
    reconcile, and the operator has asserted no belief the refusal needs to falsify."""
    settings = _load(tmp_path, "[auth]\nad_session_recheck_seconds = 0\n")
    assert settings.auth.ad_session_recheck_seconds == 0


# --- the CLI bind override, reconciled back into [security] (BACKLOG #1852) --------------------
#
# These pin `_reconcile_effective_bind` in BOTH directions; that helper's docstring carries the defect
# and the reasoning. A fix that simply reported everything would pass the positive arm and be worthless,
# which is what the negative arms below are for.


def _cli_host(host: str) -> dict[str, dict[str, object]]:
    """The exact `cli` shape `serve` builds for `--host` (``__main__``: ``cli["api"]["host"]``)."""
    return {"api": {"host": host}}


def test_off_box_host_override_is_reported_as_a_loosening(tmp_path: Path) -> None:
    """THE defect. With no `[security]` block at all, `--host 0.0.0.0` must name BOTH entries: the bind
    itself, and the empty source-network allow-list that is only a weakness once exposed."""
    settings = _load(tmp_path, "", cli=_cli_host("0.0.0.0"))
    assert settings.api.host == "0.0.0.0"
    assert settings.security.local_access_only is False
    # `listen_address` is documented as the address used once `local_access_only` is false, so leaving
    # it on loopback while the socket is on 0.0.0.0 would have the posture view state a falsehood: an
    # operator reading it would believe the bind is narrower than it is.
    assert settings.security.listen_address == "0.0.0.0"
    names = _names(sec=settings.security)
    assert "local_access_only" in names
    assert "allowed_client_networks" in names


def test_loopback_bind_reports_neither_entry(tmp_path: Path) -> None:
    """The NEGATIVE arm, without which the test above passes on a registry that reports everything
    always. Both an absent `--host` and an explicit loopback one stay quiet."""
    assert _names(sec=_load(tmp_path, "").security) == []
    assert _names(sec=_load(tmp_path, "", cli=_cli_host("127.0.0.1")).security) == []


def test_declared_off_box_posture_survives_a_loopback_bind(tmp_path: Path) -> None:
    """The reconciliation is ONE-WAY. An operator may declare `local_access_only = false` and leave
    `listen_address` at its loopback default; the effective bind is then loopback, and reconciling in
    that direction would SUPPRESS a deviation they declared. The registry must keep reporting it."""
    settings = _load(tmp_path, "[security]\nlocal_access_only = false\n")
    assert settings.api.is_loopback is True
    assert settings.security.local_access_only is False
    assert settings.security.listen_address == "127.0.0.1"
    names = _names(sec=settings.security)
    assert "local_access_only" in names
    assert "allowed_client_networks" in names


def test_off_box_override_still_honours_a_declared_client_allowlist(tmp_path: Path) -> None:
    """The allow-list entry is exposure-GATED, not unconditional: an operator who exposed the bind AND
    listed the networks that may reach it has the guard-rail, so only the bind itself is reported.
    Without this arm the exposure gate could be replaced by an unconditional append and nothing would
    notice."""
    settings = _load(
        tmp_path,
        '[security]\nallowed_client_networks = ["10.20.0.0/16"]\n',
        cli=_cli_host("0.0.0.0"),
    )
    names = _names(sec=settings.security)
    assert "local_access_only" in names
    assert "allowed_client_networks" not in names


# --- registry completeness --------------------------------------------------------------------


def test_every_security_bool_at_its_insecure_value_is_reported() -> None:
    """A COMPLETENESS FLOOR for the registry, which otherwise has none.

    Nothing else asserts that `security_loosenings()` can SEE every switch. Under "one posture, loosen
    only", a registry with no floor is the leak-gate-blindness shape: a switch added later at an insecure
    value would simply never be reported, and the green list would keep saying "no deviations".

    Scope, stated honestly: this covers the BOOLEAN `[security]` switches whose insecure value is the
    negation of their default — the mechanical majority. Non-boolean knobs (timeouts, day counts) and the
    deliberately-conditional entries have their own targeted tests above and below; they are listed here
    as exemptions so the exemption itself is visible rather than an accident of the loop."""
    #: Bools this floor deliberately does NOT require, each with the reason it is exempt.
    exempt = {
        # `audit_all_authorization_decisions` USED TO SIT HERE, and its removal is the point of BACKLOG
        # #1277 rather than a tidy-up. The reason it carried was "turning it ON is the hardening move,
        # not the loosening" — true only while the default was `false`. The default is `true` now, so
        # `false` is the insecure value and the loop below requires the registry to name it.
        # ADR 0152: these ASSERT / REQUIRE a host property rather than giving one up. Neither is a
        # loosening at either value; both are documented as such.
        "memory_encryption_operator_declared",
        "require_memory_encryption_declaration",
        # BACKLOG #1182: the opt-in static-credential refusal TIGHTENS. Its opt-outs are what the
        # registry names (as `static_credential_accepted`), and only while it is on.
        "require_nonstatic_credentials",
        # ADR 0143: disabling the console SHRINKS attack surface — the opposite of a loosening.
        "serve_web_console",
        # The data-class lever has its own entry keyed on the derived posture, not a plain negation.
        "handles_real_patient_data",
        "production_instance",
    }
    for field, info in SecuritySettings.model_fields.items():
        if field in exempt or not isinstance(info.default, bool):
            continue
        flipped = SecuritySettings(**{field: not info.default})
        assert field in _names(sec=flipped), (
            f"[security].{field} at its insecure value ({not info.default}) is NOT named by "
            "security_loosenings(). Add it to the registry, or add it to this test's `exempt` set "
            "with the reason it is not a loosening — silence is not an option."
        )


#: Every per-connection parameter name the connection-factory census below classifies, mapped to the
#: reader that reports it. #333 step 7: the `[security]`/`[store]`/`[auth]` floors iterate
#: `model_fields`, so a CONNECTION-scoped deviation is outside their reach BY CONSTRUCTION — which is
#: exactly why `cleartext_accepted` needed a hand-written entry, why `tls_allow_expired` and the
#: generic-ODBC hop had none for as long as they did, and why nothing would have caught the next one.
_CONNECTION_DEVIATIONS_REPORTED = {
    "cleartext_accepted": "accepted_cleartext_hops",
    "tls_allow_expired": "expiry_relaxed_hops",
    # Owner ruling 2026-09-24: the hop attestation got a factory surface, so it is reported.
    "tls_hop_attested": "attested_secure_hops",
    "tls_revocation_attested": "revocation_attested_hops",
    # ASVS 12.3.2 re-read, 2026-10-01. CORRECTED: this was exempt below as "gated by the same ADR
    # 0092 hop cell", which was false -- that cell keys on cleartext and verify-off, never on the
    # name check, so the flag was accepted with no line on any surface.
    "tls_check_hostname": "hostname_unchecked_hops",
}

#: Per-connection parameters the readers do NOT report, each with the reason. Same discipline as the
#: `[store]`/`[auth]` exemption sets: the gap is a written decision a new parameter cannot silently
#: join, not an accident of a regex.
_CONNECTION_DEVIATIONS_EXEMPT = {
    # Not switches — the reason string beside a declaration, and TLS key/cert material or paths.
    "cleartext_reason": "the reason text for cleartext_accepted, not a second switch",
    "tls_hop_attested_reason": "the reason text for tls_hop_attested, not a second switch",
    "tls_cert_file": "material/path, not a posture switch",
    "tls_key_file": "material/path, not a posture switch",
    "tls_key_password": "material/path, not a posture switch",
    "tls_ca_file": "material/path, not a posture switch",
    # BACKLOG #1142, slice 3. A TIGHTENING, like tls_ciphers below: a set pin refuses any other
    # bytes, and the one thing it relaxes (an unreadable ACL or path loads, with a warning and a
    # pinned=true audit row) is reported by that row rather than by a posture reader.
    "tls_ca_pin": "SHA-256 of tls_ca_file: a tightening; its escape writes an audit row",
    # BACKLOG #1005 added this one. It is exempt for BOTH of the reasons already used above, and
    # stating only the first would be the weaker half: it is a material PATH like tls_ca_file
    # beside it, AND its ABSENCE is GATED rather than reported -- check_inbound_revocation refuses
    # an mTLS listener with no CRL on an enforcing PHI instance, the same way the ADR 0092 hop cell
    # gates tls/tls_verify below. A reader that merely reported "no CRL configured" would be strictly
    # weaker than the refusal that already exists.
    "tls_crl_file": "material/path; its absence is gated by #1005's posture-keyed revocation refusal",
    # ADR 0188. A TIGHTENING, which is why it is exempt rather than reported: setting it applies the
    # strict AEAD allow-list to that one hop, and leaving it unset is the shipped posture every other
    # connection already has. A reader that reported it would be reporting operators who hardened.
    "tls_ciphers": "opt-in AEAD allow-list on one hop -- a tightening, not a deviation to report",
    # BACKLOG #4907. A TIGHTENING, like tls_ciphers and tls_ca_pin above: setting it refuses a
    # verified MLLP sender whose certificate names no listed subject under its issuing CA, and
    # leaving it unset is the shipped posture of every mTLS listener.
    "tls_client_subjects": "opt-in MLLP sender allowlist -- a tightening, not a deviation to report",
    # Not TLS at all — the regex matches the word 'verify' in an HL7 ACK correlation check.
    "verify_ack_control_id": "HL7 ACK control-id correlation, unrelated to transport TLS",
    # Verify-off and TLS-off are GATED rather than reported: the ADR 0092 posture-keyed cell refuses
    # them on a production-PHI hop unless attested, and ADR 0153's cleartext_accepted is the declared
    # escape that IS reported. A connection-scoped verify-off READER is owed work (it would report the
    # connectors' tls_verify=false the way this pass reports tls_allow_expired), recorded here rather
    # than done silently — #333 scoped itself to the expiry flag and the generic-ODBC hop.
    "tls": "TLS-off is gated by the ADR 0092 hop cell; the declared escape (cleartext_accepted) is reported",
    "use_tls": "same as tls",
    "tls_verify": "verify-off is gated by the ADR 0092 hop cell; a connection-scoped reader is owed",
    "verify_tls": "same as tls_verify",
    "encrypt": "SQL Server preset only — _build_dsn's posture-keyed weakened-TLS refusal gates it",
    # ADR 0173 made tls_revocation_attested authorable; it is REPORTED above, by
    # revocation_attested_hops. Its reason rides in the reader's output, so it is not a second switch.
    "tls_revocation_attested_reason": "the reason text for tls_revocation_attested, not a switch",
}


def test_every_per_connection_tls_parameter_is_reported_or_exempt() -> None:
    """The CONNECTION-scoped completeness floor (#333 step 7).

    The floors above iterate `SecuritySettings` / `StoreSettings` / `AuthSettings` `model_fields`, and a
    per-connection deviation lives in none of those — it is a keyword argument on a connection factory
    that lands in `spec.settings`. So this floor censuses the FACTORIES instead: every parameter whose
    name is TLS-shaped must be either reported by one of the connection-scoped readers or exempt with a
    written reason. A new one is a test failure rather than a re-audit three months later."""
    import inspect
    import re

    from messagefoundry.config import wiring

    shaped = re.compile(r"tls|ssl|cleartext|verify|insecure|encrypt", re.IGNORECASE)
    census: dict[str, list[str]] = {}
    for name in wiring.__all__:
        obj = getattr(wiring, name, None)
        if not callable(obj):
            continue
        try:
            sig = inspect.signature(obj)
        except (
            TypeError,
            ValueError,
        ):  # builtins / C-level callables have no introspectable signature
            continue
        params = [p for p in sig.parameters if shaped.search(p)]
        if params:
            census[name] = params

    # LIVE POSITIVE CONTROL. A census that silently stopped seeing anything — a renamed `__all__`, an
    # import that started failing, a regex typo — would make every assertion below vacuously true. This
    # is the blindness guard: name factories that certainly carry these parameters and require them.
    assert {"MLLP", "Rest", "FHIR", "Soap", "Ftp", "DICOM"} <= set(census), sorted(census)
    for factory in ("MLLP", "Rest", "FHIR", "Soap", "Ftp", "DICOM"):
        assert "tls_allow_expired" in census[factory], (factory, census[factory])

    classified = set(_CONNECTION_DEVIATIONS_REPORTED) | set(_CONNECTION_DEVIATIONS_EXEMPT)
    unclassified = {p for params in census.values() for p in params} - classified
    assert not unclassified, (
        f"per-connection parameter(s) {sorted(unclassified)} are TLS-shaped and are neither reported "
        "by a connection-scoped reader nor exempt with a reason. Report them (extend "
        "config.wiring's readers and security_loosenings), or add them to "
        "_CONNECTION_DEVIATIONS_EXEMPT with the reason — silence is not an option. "
        f"Scanned {len(census)} factories: "
        + "; ".join(f"{k}({', '.join(v)})" for k, v in sorted(census.items()))
    )


def test_the_reported_connection_deviations_are_actually_wired() -> None:
    """The other half of the floor: the map above claims parameters are REPORTED, and a claim that
    nothing executes is exactly what this lane exists to prevent. Drive each through its reader AND
    through `security_loosenings`, so "reported" means reported."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        accepted_cleartext_hops,
        attested_secure_hops,
        build_outbound_connection,
        expiry_relaxed_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_EXPIRED",
            ConnectionSpec(
                type=ConnectorType.MLLP,
                settings={"host": "h", "port": 1, "tls_allow_expired": True},
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_CLEAR",
            ConnectionSpec(type=ConnectorType.TCP, settings={"host": "h", "port": 2}),
            cleartext_accepted=True,
            cleartext_reason="vendor firmware predates TLS",
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_ATTESTED",
            ConnectionSpec(type=ConnectorType.TCP, settings={"host": "h", "port": 3}),
            tls_hop_attested=True,
            tls_hop_attested_reason="TLS terminates at the site's stunnel sidecar",
        )
    )
    assert _CONNECTION_DEVIATIONS_REPORTED["tls_allow_expired"] == "expiry_relaxed_hops"
    assert _CONNECTION_DEVIATIONS_REPORTED["tls_hop_attested"] == "attested_secure_hops"
    assert _CONNECTION_DEVIATIONS_REPORTED["cleartext_accepted"] == "accepted_cleartext_hops"
    names = _names(
        expiry_hops=tuple(n for n, _ in expiry_relaxed_hops(reg)),
        cleartext_hops=tuple(n for n, _ in accepted_cleartext_hops(reg)),
        attested_hops=tuple(n for n, _ in attested_secure_hops(reg)),
    )
    assert "tls_allow_expired" in names and "cleartext_accepted" in names
    assert "tls_hop_attested" in names


def test_the_hostname_check_flag_is_actually_wired() -> None:
    """ASVS 12.3.2: driven through its reader AND through `security_loosenings`, with a default
    connection beside it as the control that must not appear."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        hostname_unchecked_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_NAMELESS",
            ConnectionSpec(
                type=ConnectorType.MLLP,
                settings={"host": "h", "port": 1, "tls": True, "tls_check_hostname": False},
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_CHECKED",
            ConnectionSpec(type=ConnectorType.MLLP, settings={"host": "h", "port": 2, "tls": True}),
        )
    )
    assert _CONNECTION_DEVIATIONS_REPORTED["tls_check_hostname"] == "hostname_unchecked_hops"
    hops = tuple(n for n, _ in hostname_unchecked_hops(reg))
    assert hops == ("OB_NAMELESS",)
    risks = dict(_pairs(hostname_hops=hops))
    assert "OB_NAMELESS" in risks["tls_check_hostname"]
    assert "OB_CHECKED" not in risks["tls_check_hostname"]
    assert "tls_check_hostname" not in _names()  # control: nothing declared, nothing named


def test_the_url_query_credential_is_actually_wired() -> None:
    """ASVS 14.2.1: driven through its reader AND through `security_loosenings`, with a benign query
    beside it as the control that must not appear."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        query_credential_hops,
    )

    reg = Registry()
    for name, url in (
        ("OB_SIGNED", "https://h.example.invalid/x?sig=SYNTHETIC"),
        ("OB_BENIGN", "https://h.example.invalid/x?fmt=json"),
    ):
        reg.add_outbound(
            build_outbound_connection(
                name, ConnectionSpec(type=ConnectorType.REST, settings={"url": url})
            )
        )
    hops = tuple(n for n, _ in query_credential_hops(reg))
    assert hops == ("OB_SIGNED",)
    risk = dict(_pairs(query_hops=hops))["url_query_credential"]
    assert "OB_SIGNED" in risk and "OB_BENIGN" not in risk and "SYNTHETIC" not in risk
    assert "url_query_credential" not in _names()  # control: nothing declared, nothing named


def _fhir_update_registry() -> Any:
    """A graph with one path-form ``FHIR()`` update and one transaction-form update beside it."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import ConnectionSpec, Registry, build_outbound_connection

    reg = Registry()
    for name, extra in (("OB_PATH", {"update_url_form": "path"}), ("OB_TXN", {})):
        settings = {"url": "https://fhir.example.org/fhir", "interaction": "update", **extra}
        reg.add_outbound(
            build_outbound_connection(
                name, ConnectionSpec(type=ConnectorType.FHIR, settings=settings)
            )
        )
    return reg


def test_the_fhir_path_form_update_is_actually_wired() -> None:
    """Vault BACKLOG #2571: driven through its reader AND through ``security_loosenings``. The
    transaction-form connection beside it is the control that must not be named."""
    from messagefoundry.config.wiring import path_form_fhir_updates

    hops = tuple(name for name, _ in path_form_fhir_updates(_fhir_update_registry()))
    assert hops == ("OB_PATH",)
    risk = dict(_pairs(path_form_hops=hops))["update_url_form"]
    assert "OB_PATH" in risk and "OB_TXN" not in risk
    assert "request URL" in risk
    assert "update_url_form" not in _names()  # control: nothing declared, nothing named


async def test_posture_route_names_a_fhir_path_form_update(engine: Engine) -> None:
    """``GET /security/posture`` reads the path-form set off the live graph. A graph holding only
    a transaction-form update names nothing, so the entry comes from the connection's setting."""
    engine.add_registry(_fhir_update_registry())
    body = await _posture_body(engine)
    entry = next(
        e
        for e in body["loosenings"]  # type: ignore[union-attr]
        if e["switch"] == "update_url_form"
    )
    assert "OB_PATH" in entry["risk"] and "OB_TXN" not in entry["risk"]


async def test_posture_route_does_not_name_a_transaction_form_update(engine: Engine) -> None:
    """The control for the test above, on a graph with the path-form connection removed."""
    reg = _fhir_update_registry()
    del reg.outbound["OB_PATH"]
    engine.add_registry(reg)
    body = await _posture_body(engine)
    assert "update_url_form" not in [e["switch"] for e in body["loosenings"]]  # type: ignore[index,union-attr]
    assert body["loosenings_scope"] is None


def _fhir_env_form_registry(*, deployed: bool = True, **over: object) -> Any:
    """One update ``OB_ENV`` whose ``update_url_form`` is ``env("epic_form")``, with ``over`` merged
    into the factory's keywords."""
    from messagefoundry.config.wiring import FHIR, Registry, build_outbound_connection

    keywords: dict[str, Any] = {
        "interaction": "update",
        "update_url_form": env("epic_form"),
        **over,
    }
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_ENV", FHIR(url="https://fhir.example.org/fhir", **keywords), deployed=deployed
        )
    )
    return reg


_POSSIBLY = "possibly: an env() value this reading could not resolve"


@pytest.mark.parametrize(
    ("over", "deployed", "note"),
    [
        # An env() form on an update: possibly the path form, so named with the marker.
        ({}, True, _POSSIBLY),
        # ...on an if-match, which the path form applies to as well.
        ({"interaction": "create", "conditional": "if-match"}, True, _POSSIBLY),
        # A default is not what this reading resolves without values: the key may be set.
        ({"update_url_form": env("epic_form", default="transaction")}, True, _POSSIBLY),
        # A create rules the path form out whatever the form resolves to: the build refuses it.
        ({"interaction": "create"}, True, None),
        # A literal path form beside an env() interaction cannot be ruled out: named possibly.
        ({"update_url_form": "path", "interaction": env("kind")}, True, _POSSIBLY),
        # A not-deployed connection with an env() form is never built, so it is skipped...
        ({}, False, None),
        # ...but a literal path form is read with no values, so an env() beside it marks it possibly...
        ({"update_url_form": "path", "interaction": env("kind")}, False, _POSSIBLY),
        # ...and a not-deployed literal path form is still read, as before.
        ({"update_url_form": "path"}, False, ""),
        # The control: a literal transaction form is never named.
        ({"update_url_form": "transaction"}, True, None),
    ],
    ids=[
        "env-update",
        "env-if-match",
        "env-with-default",
        "env-create",
        "env-interaction",
        "dark-env",
        "dark-env-interaction",
        "dark-literal",
        "literal-transaction",
    ],
)
def test_the_path_form_reader_names_an_env_form(
    over: dict[str, object], deployed: bool, note: str | None
) -> None:
    """Vault BACKLOG #2571: each arm of the reader with no env values, as ``messagefoundry check``
    reads it. ``note`` is ``None`` when the connection is left off, ``""`` when it is named plain,
    and the marker when it is named possibly."""
    from messagefoundry.config.wiring import UNRESOLVED_UPDATE_URL_FORM, path_form_fhir_updates

    assert _POSSIBLY == UNRESOLVED_UPDATE_URL_FORM
    found = dict(path_form_fhir_updates(_fhir_env_form_registry(deployed=deployed, **over)))
    assert found.get("OB_ENV") == note


@pytest.mark.parametrize(
    ("values", "over", "listed"),
    [
        ({"epic_form": "path"}, {}, True),
        # The control: the same connection resolving to the transaction form is not named.
        ({"epic_form": "transaction"}, {}, False),
        # The interaction resolves to a create, which the build refuses with the path form.
        ({"epic_form": "path", "kind": "create"}, {"interaction": "kind"}, False),
        ({"epic_form": "path", "kind": "update"}, {"interaction": "kind"}, True),
        # A Bundle interaction rules the path form out whatever the conditional: the build refuses
        # a conditional beside it, and a Bundle without one is not an update.
        (
            {"epic_form": "path", "kind": "transaction", "c": "if-match"},
            {"interaction": "kind", "conditional": "c"},
            False,
        ),
    ],
    ids=[
        "resolves-path",
        "resolves-transaction",
        "resolves-create",
        "resolves-update",
        "resolves-bundle",
    ],
)
def test_the_path_form_reader_resolves_an_env_form_with_the_values(
    values: dict[str, str], over: dict[str, str], listed: bool
) -> None:
    """With the instance's values the reader reads an ``env()`` as the build does: a form that
    resolves to path is named plain, and one the build would not send in the path form is not."""
    from messagefoundry.config.wiring import path_form_fhir_updates

    reg = _fhir_env_form_registry(**{k: env(v) for k, v in over.items()})
    found = dict(path_form_fhir_updates(reg, env_values=values))
    assert found == ({"OB_ENV": ""} if listed else {})


@pytest.mark.parametrize(
    ("values", "risk"),
    [
        ({"epic_form": "path"}, "OB_ENV) — each such update"),
        ({}, "OB_ENV (possibly: an env() value"),
        ({"epic_form": "transaction"}, None),
    ],
    ids=["resolves-path", "unresolved", "resolves-transaction"],
)
async def test_posture_route_names_an_env_path_form_update(
    tmp_path: Path, values: dict[str, str], risk: str | None
) -> None:
    """Vault BACKLOG #2571: ``GET /security/posture`` resolves an ``env()`` form against the
    values the graph was built with. One that resolves to path is named plain, one with no value is
    named with the marker, and one that resolves to the transaction form, the control, names
    nothing."""
    eng = await Engine.create(
        tmp_path / "posture.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
        env_values=values,
    )
    try:
        eng.add_registry(_fhir_env_form_registry())
        body = await _posture_body(eng)
    finally:
        await eng.stop()
    entries = {e["switch"]: e["risk"] for e in body["loosenings"]}  # type: ignore[index,union-attr]
    if risk is None:
        assert "update_url_form" not in entries
    else:
        assert risk in entries["update_url_form"]
        assert "A name marked possibly" in entries["update_url_form"]


def _ech_sidecar_registry(*, named: bool = True) -> Any:
    """REST outbounds through an ECH sidecar. ``OB_ECH_HTTP`` and ``OB_ECH_ENV`` are named, and
    are left out when ``named`` is false; the https sidecar, the switched-off key and the plain REST
    beside them are the controls."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        env,
    )

    url = {"url": "https://partner.example.org/ingest"}
    shapes: dict[str, dict[str, object]] = {
        "OB_ECH_HTTPS": {"ech_egress": True, "ech_sidecar": "https://127.0.0.1:8123"},
        "OB_ECH_OFF": {"ech_egress": False, "ech_sidecar": "http://127.0.0.1:8123"},
        # The build refuses an off-host sidecar, so no hop to it is ever made.
        "OB_ECH_REMOTE": {"ech_egress": True, "ech_sidecar": "http://sidecar.example.org:8123"},
        "OB_PLAIN": {},
    }
    if named:
        shapes["OB_ECH_HTTP"] = {"ech_egress": True, "ech_sidecar": "HTTP://127.0.0.1:8123"}
        shapes["OB_ECH_ENV"] = {"ech_egress": True, "ech_sidecar": env("ECH_SIDECAR")}
    reg = Registry()
    for name, extra in shapes.items():
        reg.add_outbound(
            build_outbound_connection(
                name, ConnectionSpec(type=ConnectorType.REST, settings={**url, **extra})
            )
        )
    return reg


def test_the_ech_cleartext_sidecar_is_actually_wired() -> None:
    """ADR 0139: driven through its reader AND through ``security_loosenings``. The https sidecar,
    the switched-off key, the off-host sidecar the build refuses and the plain REST connection are
    the controls that must not be named."""
    from messagefoundry.config.wiring import UNRESOLVED_ECH_SIDECAR, ech_cleartext_sidecar_hops

    found = ech_cleartext_sidecar_hops(_ech_sidecar_registry())
    assert found == [
        ("OB_ECH_ENV", UNRESOLVED_ECH_SIDECAR),
        ("OB_ECH_HTTP", "an http:// sidecar"),
    ]
    risk = dict(_pairs(ech_hops=tuple(name for name, _ in found)))["ech_sidecar"]
    assert "OB_ECH_HTTP" in risk and "OB_ECH_ENV" in risk
    for control in ("OB_ECH_HTTPS", "OB_ECH_OFF", "OB_ECH_REMOTE", "OB_PLAIN"):
        assert control not in risk
    assert "CLEARTEXT" in risk and "every request header" in risk
    assert "ech_sidecar" not in _names()  # control: nothing declared, nothing named


@pytest.mark.parametrize(
    ("value", "listed"),
    [("http://127.0.0.1:8123", True), ("https://127.0.0.1:8123", False)],
    ids=["resolves-http", "resolves-https"],
)
def test_the_ech_reader_resolves_an_env_sidecar_with_the_values(value: str, listed: bool) -> None:
    """With the instance's values the reader reads an env() sidecar as the build does: one that
    resolves to http is named as an http sidecar, and one that resolves to https, the control, is
    not named at all."""
    from messagefoundry.config.wiring import ech_cleartext_sidecar_hops

    found = dict(
        ech_cleartext_sidecar_hops(_ech_sidecar_registry(), env_values={"ech_sidecar": value})
    )
    assert ("OB_ECH_ENV" in found) is listed
    if listed:
        assert found["OB_ECH_ENV"] == "an http:// sidecar"


@pytest.mark.parametrize(
    ("extra", "deployed", "listed"),
    [
        # An env() ech_egress beside a literal https sidecar: the sidecar alone rules it out.
        ({"ech_egress": "ENV", "ech_sidecar": "https://127.0.0.1:8123"}, True, False),
        # ...and beside a literal http one it is possibly on.
        ({"ech_egress": "ENV", "ech_sidecar": "http://127.0.0.1:8123"}, True, True),
        # A literal ech_egress=False rules out an env() sidecar.
        ({"ech_egress": False, "ech_sidecar": "ENV"}, True, False),
        # A not-deployed connection with an env() value is never built, so it is skipped...
        ({"ech_egress": True, "ech_sidecar": "ENV"}, False, False),
        # ...and its control: the same connection deployed is listed as possibly.
        ({"ech_egress": True, "ech_sidecar": "ENV"}, True, True),
        # A not-deployed literal http sidecar is still read, as the DATABASE readers read one.
        ({"ech_egress": True, "ech_sidecar": "http://127.0.0.1:8123"}, False, True),
    ],
    ids=[
        "env-egress-https",
        "env-egress-http",
        "off-env-sidecar",
        "dark-env",
        "deployed-env",
        "dark-literal",
    ],
)
def test_the_ech_reader_branches(extra: dict[str, object], deployed: bool, listed: bool) -> None:
    """Each arm of the reader with no env values, as ``messagefoundry check`` reads it. ``"ENV"``
    stands for an env() reference."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        ech_cleartext_sidecar_hops,
        env,
    )

    settings = {
        "url": "https://partner.example.org/ingest",
        **{key: env(key) if value == "ENV" else value for key, value in extra.items()},
    }
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_X", ConnectionSpec(type=ConnectorType.REST, settings=settings), deployed=deployed
        )
    )
    assert bool(ech_cleartext_sidecar_hops(reg)) is listed


async def test_posture_route_names_an_http_ech_sidecar(engine: Engine) -> None:
    """``GET /security/posture`` reads the set off the live graph."""
    engine.add_registry(_ech_sidecar_registry())
    body = await _posture_body(engine)
    entry = next(
        e
        for e in body["loosenings"]  # type: ignore[union-attr]
        if e["switch"] == "ech_sidecar"
    )
    assert "OB_ECH_HTTP" in entry["risk"] and "OB_ECH_HTTPS" not in entry["risk"]
    # The engine was built with no env values, so the env() sidecar is listed with the marker.
    assert "OB_ECH_ENV (possibly:" in entry["risk"]


async def test_posture_route_does_not_name_an_https_ech_sidecar(engine: Engine) -> None:
    """The control for the test above: with the http sidecar and the env() one removed, the https
    sidecar beside them names nothing."""
    engine.add_registry(_ech_sidecar_registry(named=False))
    body = await _posture_body(engine)
    assert "ech_sidecar" not in [e["switch"] for e in body["loosenings"]]  # type: ignore[index,union-attr]
    assert body["loosenings_scope"] is None


def test_the_expiry_entry_no_longer_promises_the_hostname_unconditionally() -> None:
    """CORRECTED (ASVS 12.3.2 re-read): the entry said the hostname match is "still fully verified"
    for every listed hop. It now conditions that on the hop leaving the name check on."""
    risk = dict(_pairs(expiry_hops=("OB_X",)))["tls_allow_expired"]
    assert "hostname match and key usage are still fully verified" not in risk
    assert "tls_check_hostname=false" in risk


def test_the_expiry_entry_no_longer_claims_the_whole_chain_is_verified() -> None:
    """CORRECTED 2026-11-03 (vault BACKLOG #5089): the entry said "the chain signature and key usage
    are still fully verified". The relaxation also skips at least the other chain certificates'
    validity periods and a CRL's own window, and the entry now says so."""
    risk = dict(_pairs(expiry_hops=("OB_X",)))["tls_allow_expired"]
    assert "still fully verified" not in risk
    assert "validity periods of the intermediates and the trust anchor" in risk
    assert "a CRL's own validity window" in risk


def test_the_revocation_attestation_is_actually_wired() -> None:
    """Another REPORTED entry, driven the same way as the ones above: through its reader AND through
    `security_loosenings`. ADR 0173 made the pair authorable on an outbound, so the reader must see it
    there and the registry must name it."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        revocation_attested_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_ATTESTED",
            ConnectionSpec(type=ConnectorType.REST, settings={"url": "https://c.example.org/"}),
            tls_revocation_attested=True,
            tls_revocation_attested_reason="partner PKI runs OCSP at the edge",
        )
    )
    assert _CONNECTION_DEVIATIONS_REPORTED["tls_revocation_attested"] == "revocation_attested_hops"
    names = _names(revocation_hops=tuple(n for n, _ in revocation_attested_hops(reg)))
    assert "tls_revocation_attested" in names


# --- the API surface: GET /security/posture reports store + auth deviations --------------------


#: ``_posture_body`` reaches the route through the ``allow_no_auth`` open mode, and the route names
#: that mode (vault BACKLOG #3062). So the quiet posture here is that one entry and nothing else. A
#: signed-in read was tried instead: it needs a service whose test settings are themselves loosened,
#: and the route reads its [auth] limits off that service (vault BACKLOG #3215), so it would name
#: them too.
_HARNESS_ONLY = ["allow_no_auth"]


async def _posture_body(engine: Engine, **state: object) -> dict[str, object]:
    app = create_app(engine, allow_no_auth=True)
    for key, value in state.items():
        setattr(app.state, key, value)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        resp = await client.get("/security/posture")
    assert resp.status_code == 200
    body: dict[str, object] = resp.json()
    return body


@pytest.fixture
async def engine(tmp_path: Path):
    eng = await Engine.create(
        tmp_path / "posture.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def test_posture_route_reports_the_store_deviation(engine: Engine) -> None:
    body = await _posture_body(engine, store_settings=StoreSettings(aad_bind=False))
    switches = [entry["switch"] for entry in body["loosenings"]]  # type: ignore[index,union-attr]
    assert "aad_bind" in switches


async def test_posture_route_reports_the_auth_deviation(engine: Engine) -> None:
    body = await _posture_body(engine, auth_settings=_ad(ad_session_recheck_seconds=0))
    switches = [entry["switch"] for entry in body["loosenings"]]  # type: ignore[index,union-attr]
    assert "ad_session_recheck_seconds" in switches


@pytest.mark.usefixtures("remote_debugging_off")  # the process reading, pinned: see the fixture
async def test_posture_route_reports_the_plaintext_hop_acknowledgement(engine: Engine) -> None:
    """BACKLOG #1179: the route reads [api] off the resolved settings serve stashes (#1989)."""
    body = await _posture_body(
        engine, static_credential_settings=ServiceSettings(api=_terminated(ack=True))
    )
    switches = [entry["switch"] for entry in body["loosenings"]]  # type: ignore[index,union-attr]
    assert "plaintext_upstream_hop_acknowledged" in switches
    # Negative control: the same stash without the acknowledgement's plaintext hop reports nothing.
    quiet = await _posture_body(
        engine, static_credential_settings=ServiceSettings(api=_terminated(ack=True, cert=True))
    )
    assert [e["switch"] for e in quiet["loosenings"]] == _HARNESS_ONLY  # type: ignore[index,union-attr]


@pytest.mark.usefixtures("remote_debugging_off")
async def test_posture_route_reports_only_the_harness_entry_at_the_shipped_defaults(
    engine: Engine,
) -> None:
    """The route must be quiet on a default instance, or its signal is worthless.

    Quiet here is one entry, not none: the harness reaches the route through the open mode,
    and the route names that mode (``_HARNESS_ONLY``).

    Default SETTINGS, on an interpreter started with remote debugging off. A default launch through
    the console script leaves it on, and the route then names it: see
    ``tests/test_remote_debug_guard.py``."""
    body = await _posture_body(engine)
    assert [e["switch"] for e in body["loosenings"]] == _HARNESS_ONLY  # type: ignore[index,union-attr]


# --- the ONE connection-scoped deviation (ADR 0153) --------------------------------------------


def test_cleartext_accepted_is_a_named_loosening() -> None:
    """ADR 0153's per-connection declaration MUST surface in the same registry as the settings
    switches. It is a deviation from the one shipped posture, and a deviation the registry cannot see is
    a second posture by the back door."""
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=("OB_LEGACY", "OB_LAB"),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "cleartext_accepted" in named
    risk = named["cleartext_accepted"]
    # It must NAME the connections. "some connections cross a cleartext hop" is not actionable — an
    # operator has to know WHICH, because the remedy is per-connection.
    assert "OB_LEGACY" in risk and "OB_LAB" in risk
    assert "2 connection(s)" in risk


def test_no_declared_hops_is_not_a_loosening() -> None:
    assert "cleartext_accepted" not in _names(cleartext_hops=())
    assert "tls_allow_expired" not in _names(expiry_hops=())
    assert "generic_odbc_tls_unenforced" not in _names(db_hops=())
    assert "tls_revocation_attested" not in _names(revocation_hops=())


# --- the two OTHER connection-scoped deviations (#333) -----------------------------------------


def test_expiry_relaxation_is_a_named_loosening() -> None:
    """#333(a). ``tls_allow_expired`` reached NO reporting surface: it was absent from
    ``config/settings.py``, ``api/app.py``, ``checks.py`` and ``__main__.py``, so an auditor querying
    ``GET /security/posture`` got a list that said nothing about it. The one thing that fired was a
    construction log line, and a log line emitted once at startup is not what anyone reads later."""
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=("OB_PARTNER_ADT", "OB_LAB_ORU"),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "tls_allow_expired" in named
    risk = named["tls_allow_expired"]
    assert "OB_PARTNER_ADT" in risk and "OB_LAB_ORU" in risk
    # BOTH halves. Omitting the mitigation would overstate it into verify-off (ADR 0094 ORs exactly one
    # flag); omitting the risk would leave an operator thinking a lapsed bridge closes itself.
    assert "EXPIRED" in risk
    assert "nothing that expires the relaxation" in risk
    assert "hostname" in risk and "chain" in risk


def test_generic_odbc_unenforced_tls_is_a_named_loosening() -> None:
    """#333(b). ADR 0092 accepted the generic-ODBC delegation on the strength of ONE mitigation —
    "construction logs it". That mitigation was defeatable (the detector was value-blind), anonymous,
    and lived in a log stream rather than any surface a reviewer reads. This is the surface."""
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=("OB_PG_RESULTS", "inbound:IB_PG_ORDERS"),
            attested_hops=(),
            revocation_attested_hops=(),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "generic_odbc_tls_unenforced" in named
    risk = named["generic_odbc_tls_unenforced"]
    assert "OB_PG_RESULTS" in risk and "inbound:IB_PG_ORDERS" in risk
    # The DSN credential rides the same hop as the rows; an operator weighing the risk needs both.
    assert "credential" in risk and "plaintext" in risk
    # Since BACKLOG #1178 these hops are gated. The text must say an enforcing instance refuses them,
    # or an operator reading it would add an attestation to "fix" a hop the engine already blocks.
    assert "An enforcing instance refuses each one" in risk
    assert "the weakened-TLS refusal does not apply" not in risk


def test_revocation_attestation_is_a_named_loosening() -> None:
    """ADR 0173's per-connection attestation suppresses a posture-keyed REFUSAL, so it is a declared
    departure from the one shipped posture and belongs in the same registry. The construction-time
    WARNING was its only report, and a log line is not the surface anyone queries later."""
    named = dict(
        security_loosenings(
            SecuritySettings(),
            StoreSettings(),
            AuthSettings(),
            AlertsSettings(),
            SecretRotationSettings(),
            cleartext_hops=(),
            expiry_relaxed_hops=(),
            hostname_unchecked_hops=(),
            query_credential_hops=(),
            unverified_db_hops=(),
            attested_hops=(),
            revocation_attested_hops=("OB_PARTNER", "inbound:IB_LAB"),
            path_form_fhir_hops=(),
            ech_cleartext_sidecar_hops=(),
            listener_trusted_proxy_hops=(),
            api=ApiSettings(),
            approvals=ApprovalsSettings(),
            cert_monitor=CertMonitorSettings(),
            backup=BackupSettings(),
            secrets=SecretsSettings(),
            ai=AiSettings(),
            store_privilege=None,
            audit_chain_unkeyed=None,
            remote_debug=None,
            startup=None,
            service_env=None,
        )
    )
    assert "tls_revocation_attested" in named
    risk = named["tls_revocation_attested"]
    assert "OB_PARTNER" in risk and "inbound:IB_LAB" in risk
    assert "2 connection(s)" in risk
    # BOTH halves: the refusal it lifts, and the cleartext/verify-off refusals it never lifts. Either
    # half alone would mislead an operator weighing the attestation.
    assert "revocation" in risk and "outside the engine" in risk
    assert "never lifts a cleartext or verify-off refusal" in risk
    # It must NOT claim a verified chain: authoring checks only the flag/reason pair, so an attested
    # hop may verify nothing, and a mitigation resting on that premise would be false (SDS-3.7).
    assert "chain" not in risk


def test_revocation_attested_hops_walks_all_three_tables() -> None:
    """The pair is authorable on inbound(), outbound() AND FhirLookup() (ADR 0173), so the reader must
    walk all three. Reading only outbound -- the shape its expiry sibling has -- would report an attested
    mTLS listener and an attested SMART lookup as absent. Each table also carries an UNattested entry,
    so a reader that listed every connection would fail here too."""
    from messagefoundry.config import wiring
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        FhirLookup,
        Registry,
        build_inbound_connection,
        build_outbound_connection,
        revocation_attested_hops,
    )

    mllp = {
        "port": 15099,
        "tls": True,
        "tls_cert_file": "c",
        "tls_key_file": "k",
        "tls_ca_file": "ca",
    }
    rest = {"url": "https://c.example.org/"}
    reg = Registry()
    reg.add_inbound(
        build_inbound_connection(
            "IB_PLAIN", ConnectionSpec(type=ConnectorType.MLLP, settings=dict(mllp)), router="r"
        )
    )
    reg.add_inbound(
        build_inbound_connection(
            "IB_LAB",
            ConnectionSpec(type=ConnectorType.MLLP, settings=dict(mllp, port=15100)),
            router="r",
            tls_revocation_attested=True,
            tls_revocation_attested_reason="site CA publishes a CRL the edge enforces",
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_PLAIN", ConnectionSpec(type=ConnectorType.REST, settings=dict(rest))
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_PARTNER",
            ConnectionSpec(type=ConnectorType.REST, settings=dict(rest)),
            tls_revocation_attested=True,
            tls_revocation_attested_reason="partner PKI runs OCSP at the edge",
        )
    )
    prev = wiring._active
    wiring._active = reg
    try:
        FhirLookup("quiet", url="https://fhir.example.org/fhir")
        FhirLookup(
            "epic",
            url="https://fhir.example.org/fhir",
            tls_revocation_attested=True,
            tls_revocation_attested_reason="token endpoint sits behind an OCSP-checking proxy",
        )
    finally:
        wiring._active = prev
    assert revocation_attested_hops(reg) == [
        ("OB_PARTNER", "partner PKI runs OCSP at the edge"),
        ("fhir_lookup:epic", "token endpoint sits behind an OCSP-checking proxy"),
        ("inbound:IB_LAB", "site CA publishes a CRL the edge enforces"),
    ]


def test_expiry_relaxed_hops_reads_the_graph() -> None:
    """The shared reader. The flag lands in ``spec.settings`` (six outbound factories take it), NOT in a
    typed ``OutboundConnection`` field like ``cleartext_accepted`` — so a reader copied from its sibling
    without noticing that would report every graph as clean."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        expiry_relaxed_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_STRICT",
            ConnectionSpec(
                type=ConnectorType.MLLP,
                settings={"host": "a.example", "port": 1, "tls_allow_expired": False},
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_BRIDGE",
            ConnectionSpec(
                type=ConnectorType.MLLP,
                settings={"host": "b.example", "port": 2, "tls_allow_expired": True},
            ),
        )
    )
    assert expiry_relaxed_hops(reg) == [("OB_BRIDGE", "b.example:2")]


def test_expiry_relaxed_hops_never_leaks_a_url_credential() -> None:
    """These labels land in ``GET /security/posture``. A REST/SOAP/FHIR outbound's peer is a ``url``,
    which can carry ``user:password@`` userinfo — the exact hole #1207 closed on the metadata
    serializers. An unresolved ``env()`` shows its KEY, never a resolved value, for the same reason."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        build_outbound_connection,
        env,
        expiry_relaxed_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_REST",
            ConnectionSpec(
                type=ConnectorType.REST,
                settings={
                    "url": "https://svc:hunter2@api.example/ingest",
                    "tls_allow_expired": True,
                },
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_ENV",
            ConnectionSpec(
                type=ConnectorType.MLLP,
                settings={"host": env("partner_host"), "port": 7, "tls_allow_expired": True},
            ),
        )
    )
    peers = dict(expiry_relaxed_hops(reg))
    assert "hunter2" not in peers["OB_REST"]
    # BACKLOG #1182: the label keeps scheme, host and port only, so the user and the path go too.
    assert peers["OB_REST"] == "https://api.example"
    assert peers["OB_ENV"] == "env(partner_host):7"


def test_unverified_generic_db_hops_walks_inbound_as_well_as_outbound() -> None:
    """``accepted_cleartext_hops`` reads outbound + FHIR lookups; a ``DatabasePoll`` INBOUND crosses the
    same generic hop, in the same dialect, with the same credential in the same DSN. Reading only
    outbound would report a live unenforced hop as absent — the failure this whole registry exists to
    prevent."""
    from messagefoundry.config.wiring import (
        Database,
        DatabasePoll,
        Registry,
        build_inbound_connection,
        build_outbound_connection,
        unverified_generic_db_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_PG_OK",
            Database(
                server="ok.example",
                dialect="generic",
                odbc_driver="PostgreSQL Unicode",
                statement="INSERT INTO t (a) VALUES (:a)",
                odbc_params={"SSLmode": "verify-full"},
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_PG_BARE",
            Database(
                server="bare.example",
                dialect="generic",
                odbc_driver="PostgreSQL Unicode",
                statement="INSERT INTO t (a) VALUES (:a)",
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_PG_CERT_ONLY",
            Database(
                server="cert.example",
                dialect="generic",
                odbc_driver="PostgreSQL Unicode",
                statement="INSERT INTO t (a) VALUES (:a)",
                odbc_params={"sslcert": "client.pem"},
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_SQLSERVER",
            Database(
                server="ss.example",
                database="MFDB",
                statement="INSERT INTO t (a) VALUES (:a)",
            ),
        )
    )
    reg.add_inbound(
        build_inbound_connection(
            "IB_PG_ORDERS",
            DatabasePoll(
                server="poll.example",
                dialect="generic",
                odbc_driver="PostgreSQL Unicode",
                poll_statement="SELECT 1",
                odbc_params={"SSLmode": "disable"},
            ),
            router="R",
        )
    )
    hops = dict(unverified_generic_db_hops(reg))
    # The sqlserver dialect is NOT here: it keeps the byte-identical posture-keyed refusal, so it is
    # gated rather than merely reported, and listing it would be noise.
    assert set(hops) == {"OB_PG_BARE", "OB_PG_CERT_ONLY", "inbound:IB_PG_ORDERS"}
    assert "no TLS keyword" in hops["OB_PG_BARE"]
    # BACKLOG #2483: a certificate path sets no mode, so it is reported beside the bare hop.
    assert "no TLS mode has a usable value" in hops["OB_PG_CERT_ONLY"]
    # The value-blind detector fixed in step 1 is what makes this arm real: `SSLmode=disable` used to
    # read as "the operator has taken TLS ownership".
    assert "SSLmode=disable" in hops["inbound:IB_PG_ORDERS"]


def test_unverified_generic_db_hops_reads_an_env_dialect_as_possibly_generic() -> None:
    """An ``env()`` dialect is resolved only at build, where a generic value meets the gate. This
    reader sees the unresolved graph, so it used to compare the reference's text with ``generic``,
    never match, and leave the hop off ``check`` and the posture while the build refused it, or, on a
    non-enforcing instance, built it with only a WARNING. It now reads such a dialect as possibly
    generic and names the reference, never its value."""
    from messagefoundry.config.wiring import (
        Database,
        DatabasePoll,
        Registry,
        build_inbound_connection,
        build_outbound_connection,
        env,
        unverified_generic_db_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_ENV_BARE",
            Database(
                server="bare.example",
                dialect=env("db_dialect"),  # type: ignore[arg-type]
                odbc_driver="PostgreSQL Unicode",
                statement="INSERT INTO t (a) VALUES (:a)",
            ),
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_ENV_OK",
            Database(
                server="ok.example",
                dialect=env("db_dialect"),  # type: ignore[arg-type]
                odbc_driver="PostgreSQL Unicode",
                statement="INSERT INTO t (a) VALUES (:a)",
                odbc_params={"SSLmode": "verify-full"},
            ),
        )
    )
    reg.add_inbound(
        build_inbound_connection(
            "IB_ENV_POLL",
            DatabasePoll(
                server="poll.example",
                dialect=env("poll_dialect"),  # type: ignore[arg-type]
                odbc_driver="PostgreSQL Unicode",
                poll_statement="SELECT 1",
                odbc_params={"SSLmode": "disable"},
            ),
            router="R",
        )
    )
    hops = dict(unverified_generic_db_hops(reg))
    # A mode the classifier clears is cleared whatever the dialect resolves to.
    assert set(hops) == {"OB_ENV_BARE", "inbound:IB_ENV_POLL"}
    assert "env(db_dialect)" in hops["OB_ENV_BARE"]
    assert "no TLS keyword" in hops["OB_ENV_BARE"]
    assert "env(poll_dialect)" in hops["inbound:IB_ENV_POLL"]
    assert "SSLmode=disable" in hops["inbound:IB_ENV_POLL"]

    # The control: the build resolves the same reference, and a generic value meets the gate there.
    from messagefoundry.config.models import ConnectorType, Destination
    from messagefoundry.config.tls_policy import HopPosture, InsecureHopRefused, active_hop_posture
    from messagefoundry.config.wiring import resolve_env_settings
    from messagefoundry.transports.database import DatabaseDestination

    spec = reg.outbound["OB_ENV_BARE"].spec
    resolved = resolve_env_settings(spec.settings, {"db_dialect": "generic"})
    built = Destination(name="OB_ENV_BARE", type=ConnectorType.DATABASE, settings=resolved)
    with active_hop_posture(HopPosture(enforcing=True)), pytest.raises(InsecureHopRefused):
        DatabaseDestination(built)


def test_db_readers_resolve_an_env_dialect_when_given_values() -> None:
    """Both DATABASE inventories read an ``env()`` dialect the way the build does once they are given
    the values: generic is read as generic, sqlserver as sqlserver. With no value they say the dialect
    is unresolved rather than guess one arm, and the static-credential reason stays a fixed sentence."""
    from messagefoundry.config.wiring import (
        Database,
        Registry,
        build_outbound_connection,
        env,
        static_credential_db_hops,
        unverified_generic_db_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_ENV",
            Database(
                server="db.example",
                dialect=env("d"),  # type: ignore[arg-type]
                auth="integrated",
                odbc_driver="PostgreSQL Unicode",
                username="svc",
                password=env("pw"),
                statement="INSERT INTO t (a) VALUES (:a)",
            ),
        )
    )
    # Generic: auth is not read, so the username/password is a static credential, and no mode is set.
    assert [n for n, _ in static_credential_db_hops(reg, env_values={"d": "generic"})] == ["OB_ENV"]
    tls = dict(unverified_generic_db_hops(reg, env_values={"d": "generic"}))
    assert tls["OB_ENV"].startswith("no TLS keyword")
    # SQL Server: integrated auth is delegated, and the preset is not a generic hop.
    assert static_credential_db_hops(reg, env_values={"d": "sqlserver"}) == []
    assert unverified_generic_db_hops(reg, env_values={"d": "sqlserver"}) == []
    # No value: neither arm is assumed. The generic arm would be static, so the hop is listed, and
    # the reason is fixed text that names no operator-typed key.
    unresolved = dict(static_credential_db_hops(reg))
    assert "unresolved env()" in unresolved["OB_ENV"] and "env(d)" not in unresolved["OB_ENV"]
    assert "possibly generic" in dict(unverified_generic_db_hops(reg))["OB_ENV"]


def test_the_tls_reader_resolves_an_env_driver_as_the_build_does() -> None:
    """BACKLOG #5053. The classifier judges a TLS keyword by the driver family, so the posture
    reader resolves an ``env()`` ``odbc_driver`` as it resolves an ``env()`` dialect: a psqlODBC
    name with ``SSLmode=verify-full`` is delegated, as the build delegates it. With no value, or
    on a connection that is not deployed (ADR 0111 AC-1, where the cast never runs), the hop is
    listed under a reason that says the name was not read, and a no-TLS value is still named."""
    from messagefoundry.config.wiring import (
        UNRESOLVED_DRIVER_REASON,
        Database,
        Registry,
        build_outbound_connection,
        env,
        unverified_generic_db_hops,
    )

    cast_ran: list[str] = []

    def driver_cast(value: object) -> str:
        cast_ran.append(str(value))
        return str(value)

    def outbound(name: str, *, deployed: bool) -> None:
        reg.add_outbound(
            build_outbound_connection(
                name,
                Database(
                    server="db.example.invalid",
                    dialect="generic",
                    odbc_driver=env(f"{name.lower()}_driver", cast=driver_cast),  # type: ignore[arg-type]
                    odbc_params={"SSLmode": "verify-full"},
                    statement="INSERT INTO r (a) VALUES (:a)",
                ),
                deployed=deployed,
            )
        )

    reg = Registry()
    outbound("OB_LIVE", deployed=True)
    outbound("OB_DARK", deployed=False)
    values = {"ob_live_driver": "PostgreSQL Unicode", "ob_dark_driver": "PostgreSQL Unicode"}
    resolved = dict(unverified_generic_db_hops(reg, env_values=values))
    assert "OB_LIVE" not in resolved
    # The dark connection's driver is never resolved, so it is listed as unread, not as unplaced.
    assert resolved["OB_DARK"].startswith(UNRESOLVED_DRIVER_REASON)
    assert cast_ran == ["PostgreSQL Unicode"], "only the deployed connection's value is resolved"
    # The control: the same live hop under a family that does not read that spelling is listed.
    mysql = {**values, "ob_live_driver": "MySQL ODBC 8.0 Unicode Driver"}
    listed = dict(unverified_generic_db_hops(reg, env_values=mysql))
    assert listed["OB_LIVE"].startswith("a TLS mode is set that this driver does not read")
    # A value off the generic driver allowlist is refused at build whatever its TLS, so it is not
    # a TLS loosening and this reader leaves it to refused_generic_db_drivers (BACKLOG #5041).
    refused = dict(
        unverified_generic_db_hops(reg, env_values={**values, "ob_live_driver": "MySQL"})
    )
    assert "OB_LIVE" not in refused
    # No values: the driver is unresolved, so the hop is listed rather than guessed clear, and the
    # reason says the name was not read rather than that it cannot be placed.
    unread = dict(unverified_generic_db_hops(reg))["OB_LIVE"]
    assert unread.startswith(UNRESOLVED_DRIVER_REASON)
    # A no-TLS value never depended on the driver, so a dark connection still reports it.
    reg.add_outbound(
        build_outbound_connection(
            "OB_DARK_OFF",
            Database(
                server="db.example.invalid",
                dialect="generic",
                odbc_driver=env("ob_dark_off_driver", cast=driver_cast),  # type: ignore[arg-type]
                odbc_params={"SSLmode": "disable"},
                statement="INSERT INTO r (a) VALUES (:a)",
            ),
            deployed=False,
        )
    )
    off = dict(unverified_generic_db_hops(reg, env_values=values))["OB_DARK_OFF"]
    assert off.startswith("TLS is explicitly not required: SSLmode=disable")


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        # At risk on every family: the reason they all give, never "possibly delegated".
        ({}, "no TLS keyword is set in odbc_params"),
        ({"sslcert": "client.pem"}, "a TLS keyword is set in odbc_params, but no TLS mode"),
        ({"SSLmode": "on"}, "no TLS mode is set in odbc_params that any driver family"),
        # Some family counts the mode set, so the hop is possibly delegated.
        ({"SSLmode": "verify-full"}, "possibly delegated"),
        ({"Encrypt": "yes"}, "possibly delegated"),
    ],
)
def test_an_unread_env_driver_is_possibly_delegated_only_where_a_family_clears_it(
    params: dict[str, str], expected: str
) -> None:
    """Review of BACKLOG #5053. An unresolved ``env()`` ``odbc_driver`` was labelled possibly
    delegated whatever ``odbc_params`` held, so a hop with no TLS keyword, at risk on every driver,
    read as one whose risk depended on the driver."""
    from messagefoundry.config.wiring import (
        Database,
        Registry,
        build_outbound_connection,
        env,
        unverified_generic_db_hops,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_UNREAD",
            Database(
                server="db.example.invalid",
                dialect="generic",
                odbc_driver=env("ob_unread_driver"),  # type: ignore[arg-type]
                odbc_params=params,
                statement="INSERT INTO r (a) VALUES (:a)",
            ),
        )
    )
    assert expected in dict(unverified_generic_db_hops(reg))["OB_UNREAD"]


def test_db_readers_never_resolve_a_not_deployed_env_dialect() -> None:
    """ADR 0111 AC-1: a ``deployed=False`` connection's ``env()`` values are never resolved on any
    path. Both DATABASE readers resolved the dialect before anything skipped the connection, so an
    operator's ``cast`` ran on a dark connection and the hop was listed as an active loosening of a
    connection the engine never builds. A deployed twin is the control: same values, resolved, listed."""
    from messagefoundry.config.wiring import (
        Database,
        DatabasePoll,
        Registry,
        build_inbound_connection,
        build_outbound_connection,
        env,
        static_credential_db_hops,
        unverified_generic_db_hops,
    )

    cast_ran: list[str] = []

    def dialect_cast(value: object) -> str:
        cast_ran.append(str(value))
        return str(value)

    def outbound(name: str, *, deployed: bool) -> None:
        reg.add_outbound(
            build_outbound_connection(
                name,
                Database(
                    server="db.example.invalid",
                    dialect=env(f"{name.lower()}_dialect", cast=dialect_cast),  # type: ignore[arg-type]
                    odbc_driver="PostgreSQL Unicode",
                    username="svc",
                    password=env("pw"),
                    statement="INSERT INTO r (a) VALUES (:a)",
                ),
                deployed=deployed,
            )
        )

    reg = Registry()
    outbound("OB_DARK", deployed=False)
    reg.add_inbound(
        build_inbound_connection(
            "IB_DARK",
            DatabasePoll(
                server="poll.example.invalid",
                dialect=env("ib_dark_dialect", cast=dialect_cast),  # type: ignore[arg-type]
                odbc_driver="PostgreSQL Unicode",
                poll_statement="SELECT 1",
                username="svc",
            ),
            router="r",
            deployed=False,
        )
    )
    values = {"ob_dark_dialect": "generic", "ib_dark_dialect": "generic", "pw": "x"}
    assert unverified_generic_db_hops(reg, env_values=values) == []
    assert static_credential_db_hops(reg, env_values=values) == []
    assert unverified_generic_db_hops(reg) == []  # nor read as possibly generic with no values
    assert static_credential_db_hops(reg) == []
    assert cast_ran == [], "a not-deployed connection's env() cast must never run"

    # The control: a deployed twin with the same kind of value is resolved and listed by both.
    outbound("OB_LIVE", deployed=True)
    values["ob_live_dialect"] = "generic"
    tls = unverified_generic_db_hops(reg, env_values=values)
    static = static_credential_db_hops(reg, env_values=values)
    assert [n for n, _ in tls] == ["OB_LIVE"] and [n for n, _ in static] == ["OB_LIVE"]
    # Resolved, not read as unresolved: the reasons are the generic arm's own.
    assert tls[0][1].startswith("no TLS keyword")
    assert static[0][1].startswith("generic-ODBC hop")
    assert cast_ran and set(cast_ran) == {"generic"}


def test_accepted_cleartext_hops_reads_the_graph() -> None:
    """The single shared reader — `messagefoundry check` and the API posture route both use it, so the
    two can never report different accepted sets."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import (
        ConnectionSpec,
        Registry,
        accepted_cleartext_hops,
        build_outbound_connection,
    )

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_PLAIN", ConnectionSpec(type=ConnectorType.TCP, settings={"host": "x", "port": 1})
        )
    )
    reg.add_outbound(
        build_outbound_connection(
            "OB_LEGACY",
            ConnectionSpec(type=ConnectorType.TCP, settings={"host": "y", "port": 2}),
            cleartext_accepted=True,
            cleartext_reason="vendor firmware predates TLS",
        )
    )
    assert accepted_cleartext_hops(reg) == [("OB_LEGACY", "vendor firmware predates TLS")]


async def test_posture_route_reports_declared_cleartext_hops(engine: Engine) -> None:
    """The surface the owner named explicitly. The route reads the LIVE graph off the engine's registry
    runner, so a reload is reflected rather than a startup snapshot going stale."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import ConnectionSpec, Registry, build_outbound_connection

    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "OB_LEGACY",
            ConnectionSpec(type=ConnectorType.TCP, settings={"host": "127.0.0.1", "port": 5099}),
            cleartext_accepted=True,
            cleartext_reason="vendor firmware predates TLS",
        )
    )
    engine.add_registry(reg)
    body = await _posture_body(engine)
    entry = next(
        e
        for e in body["loosenings"]  # type: ignore[union-attr]
        if e["switch"] == "cleartext_accepted"
    )
    assert "OB_LEGACY" in entry["risk"]


def test_declared_fhir_lookup_read_hops_are_named_too() -> None:
    """A ``FhirLookup`` is a connection that crosses a PHI-bearing read hop, and the read executor
    honours the declaration — so if this reader skipped ``registry.fhir_lookups`` a live cleartext hop
    would cross while `check`, `security_loosenings()` and `GET /security/posture` all reported the
    accepted set as EMPTY. That is precisely "a deviation the registry cannot see"."""
    from messagefoundry.config import wiring
    from messagefoundry.config.wiring import FhirLookup, Registry, accepted_cleartext_hops

    reg = Registry()
    prev = wiring._active
    wiring._active = reg
    try:
        FhirLookup("quiet", url="https://fhir.example.org/fhir")
        FhirLookup(
            "legacy",
            url="http://fhir.example.org/fhir",
            cleartext_accepted=True,
            cleartext_reason="on-prem facade has no TLS listener",
        )
    finally:
        wiring._active = prev
    assert accepted_cleartext_hops(reg) == [
        ("fhir_lookup:legacy", "on-prem facade has no TLS listener")
    ]


def test_fhir_lookup_declaration_is_load_validated() -> None:
    """The factory is the ONE authoring surface, so the flag/reason coherence rule must fire there.

    Before this, the only way to declare it on a lookup was mutating ``spec.settings`` by hand — an
    escape with no validation and nothing for the registry to name."""
    from messagefoundry.config import wiring
    from messagefoundry.config.wiring import FhirLookup, Registry, WiringError

    reg = Registry()
    prev = wiring._active
    wiring._active = reg
    try:
        with pytest.raises(WiringError, match="requires cleartext_reason"):
            FhirLookup("x", url="http://f.example.org/fhir", cleartext_accepted=True)
        with pytest.raises(WiringError, match="without cleartext_accepted"):
            FhirLookup("y", url="http://f.example.org/fhir", cleartext_reason="why")
        with pytest.raises(WiringError, match="must be non-empty"):
            FhirLookup(
                "z",
                url="http://f.example.org/fhir",
                cleartext_accepted=True,
                cleartext_reason="   ",
            )
    finally:
        wiring._active = prev


def test_every_store_and_auth_bool_is_reported_or_exempt() -> None:
    """The completeness floor, extended over the two OTHER sections this registry reaches into.

    The floor above covers ``[security]`` only. Without this one, the registry's reach into
    ``[store]``/``[auth]`` would be exactly the leak-gate-blindness shape one section over: a green
    "no deviations" that has never looked. The exemption set below is the honest part — it enumerates
    the switches that are NOT reported today, so the gap is a written decision rather than an
    accident, and a NEW switch in either section cannot silently join it."""
    #: Not reported by security_loosenings() today. Each is gated elsewhere; extending the registry
    #: over them is real work with its own SECURITY-LOOSENING.md entries, and is recorded as owed
    #: rather than done silently here. A new field in either section reds this test until it is
    #: either reported or added here with a reason.
    exempt_store = {
        # Not security switches at all — FIFO-claim performance levers and pool knobs.
        "fifo_claim_fold_reset",
        "fifo_claim_proc",
        "fifo_claim_prepared",
        "multi_subnet_failover",
        "warm_pool",
        # HARDENINGS at their non-default value (turning them ON tightens), so a flip is not a loosening.
        "require_encryption",
        "require_managed_identity",
        # #1008 / ADR 0199: turning it ON adds a REFUSAL on an unobservable store principal and makes
        # the over-grant refusal outrank [security].allow_over_granted_store_principal. The
        # deviation it acts on IS reported — as the OBSERVATION passed in `store_privilege`, not as
        # this switch — so it stays visible either way, and reporting the switch would make a
        # hardening read as a weakening.
        "require_least_privilege",
        # Security-relevant and gated ELSEWHERE, not by this registry. Extending it over them is real
        # work with its own SECURITY-LOOSENING.md entries — recorded as owed, not done silently.
        "encrypt",  # the keyless-PHI serve gate refuses it in its own right
        "trust_server_certificate",  # the store refuses it at every posture (vault BACKLOG #3533 item 2)
        "allow_unencrypted_phi",  # reported via [security].allow_unencrypted_phi (ADR 0118 move)
        # secure_delete left this set when vault BACKLOG #2619 began naming it; the loop below now
        # pins that it is reported, and its own tests pin the file-backed condition.
        #
        # REPORTED, so not an owed gap (vault BACKLOG #2983): named as
        # `store.vault_revocation_attested`, with its section, because [secrets] has a field of
        # the same name. This loop's lone flip cannot build it: the flag refuses to load without
        # its reason. tests/test_vault_revocation_attestation.py pins the entry.
        "vault_revocation_attested",
    }
    exempt_auth = {
        # Vault BACKLOG #2600 re-read this set. require_action_step_up and the three
        # password_check_* screens left it: each ships ON, nothing refuses it off, and the
        # registry now names it. What stays is below, each with its reason.
        #
        # Sign-in pathways, each shipped OFF. Turning one on adds a way to sign in, which is a
        # deployment's topology and has its own load-time requirements. Not a weakening of a
        # control that shipped on.
        "ad_enabled",
        "kerberos_enabled",
        "oidc_enabled",
        # Ships ON. Off, a directory user gets the roles of their DIRECT groups only, so it
        # resolves fewer grants, never more.
        "ad_use_nested_groups",
        # Ships ON. The claim it trims is a hint and not the account key (ADR 0184), so neither
        # value changes which account a login reaches.
        "oidc_username_strip_domain",
        # Ships ON, and off it DOES remove a control: the push notice of account-security events.
        # Gated elsewhere: with no notice channel, serve refuses under enforcement = enforce unless
        # [alerts].security_notifications_required = false, and it logs that waiver. Not named by
        # the registry, which is an owed gap and is recorded as one.
        "notify_security_events",
        # Composition rules, each shipped OFF. Turning one on ADDS a requirement.
        "password_require_uppercase",
        "password_require_lowercase",
        "password_require_digit",
        "password_require_symbol",
        # HARDENINGS, each shipped OFF (vault BACKLOG #5511): turning one on checks the hop's CRL
        # file against the server's whole chain, not only the leaf, so a flip tightens. Neither
        # loads alone: each needs the hop's CRL file and CA file, so this loop's lone flip could
        # not build it either.
        "ad_tls_crl_check_chain",
        "oidc_tls_crl_check_chain",
        # Security-relevant and gated ELSEWHERE, not by this registry — same owed note as [store].
        # Not reported through THIS field: it is the desugared copy of [security].require_mfa, which
        # a loaded config reports and the [security] floor covers. Off, it is also refused at exposure
        # by the __main__ gates. An embedder that builds AuthSettings itself is not reported.
        "require_mfa",
        "ad_tls_verify",  # refused at LdapAuthenticator construction (vault BACKLOG #3230)
        # Gated by no serve-time refusal of its own: off, it mints every OIDC session with no factor
        # met, and while require_mfa is on that session owes an engine factor at the access gate.
        "oidc_require_mfa_claim",
        # phi_read_rate_limit_enabled and admin_write_rate_limit_enabled left this set when
        # BACKLOG #1131 (E17) began naming them; the loop below now pins that they are reported.
    }
    for model, exempt, section in (
        (StoreSettings, exempt_store, "store"),
        (AuthSettings, exempt_auth, "auth"),
    ):
        unreported = _unreported_bools(model, exempt, section)
        assert unreported == [], (
            f"[{section}] bool(s) {unreported} at the non-default value are NOT named by "
            "security_loosenings(). Add each to the registry, or add it to this test's exemption "
            "set with the reason — silence is not an option."
        )
        # The two controls the [api] floor has, against THESE exemption sets. An exemption must
        # still name a bool field, or it exempts nothing and reads as a decision. And the floor
        # must still fire with the real set in place, or a set that swallowed every field passes.
        bools = {f for f, info in model.model_fields.items() if isinstance(info.default, bool)}
        assert exempt <= bools, f"[{section}] exemptions name no bool field: {exempt - bools}"

        class _WithANewSwitch(model):  # type: ignore[misc,valid-type]
            made_up_allow_anonymous_stats: bool = False

        assert _unreported_bools(_WithANewSwitch, exempt, section) == [
            "made_up_allow_anonymous_stats"
        ]


def _unreported_bools(model: type[Any], exempt: Collection[str], section: str) -> list[str]:
    """The bools of ``model`` that, flipped alone from their default, are neither named by
    ``security_loosenings()`` nor in ``exempt``. ``section`` is the :func:`_pairs` keyword the
    model is passed as. Takes the model so a control can add a field to a subclass."""
    return [
        field
        for field, info in model.model_fields.items()
        if field not in exempt
        and isinstance(info.default, bool)
        and field not in _names(**{section: model(**{field: not info.default})})
    ]


@pytest.mark.parametrize(
    ("store", "named"),
    [
        (StoreSettings(secure_delete=False), True),
        (StoreSettings(secure_delete=False, path=":memory:"), False),
        (
            StoreSettings(
                backend=StoreBackend.SQLSERVER,
                server="s",
                database="d",
                username="u",
                secure_delete=False,
            ),
            False,
        ),
        (StoreSettings(), False),
    ],
)
def test_secure_delete_off_is_named_on_a_file_backed_sqlite_store(
    store: StoreSettings, named: bool
) -> None:
    """Vault BACKLOG #2619: off, a purge leaves the old bytes in the SQLite file. An in-memory store
    has no file to keep them in, and a server backend ignores the switch, so neither is named, and
    the shipped value is not either. The first case is the control that the entry exists."""
    pairs = dict(_pairs(store=store))
    assert ("secure_delete" in pairs) is named
    if named:
        assert "NOT overwritten in the SQLite file" in pairs["secure_delete"]


@pytest.mark.parametrize(
    ("switch", "words"),
    [
        ("require_action_step_up", "session-wide step-up window"),
        ("password_check_breached", "breached"),
        ("password_check_context", "context words"),
        ("password_check_username", "username"),
    ],
)
def test_auth_switches_that_ship_on_are_named_when_off(switch: str, words: str) -> None:
    """Vault BACKLOG #2600: each of these left the [auth] floor's exemption set. Off it is named,
    and at the shipped value it is not."""
    assert switch not in _names()
    assert AuthSettings.model_fields[switch].default is True
    risk = dict(_pairs(auth=AuthSettings(**{switch: False})))[switch]
    assert words in risk


@pytest.mark.parametrize(
    ("model", "section"), [(StoreSettings, "store"), (AuthSettings, "auth"), (ApiSettings, "api")]
)
def test_each_bool_floor_fires_on_an_unlisted_bool(model: type[Any], section: str) -> None:
    """The control that makes an empty result mean something, for all three floors: a made-up bool
    that the registry does not name and nobody exempted is the one field the floor returns. Every
    real bool is exempted here, so the answer does not depend on which of them are reported."""

    class _WithANewSwitch(model):  # type: ignore[misc]
        made_up_allow_anonymous_stats: bool = False

    real = {f for f, info in model.model_fields.items() if isinstance(info.default, bool)}
    assert _unreported_bools(_WithANewSwitch, real, section) == ["made_up_allow_anonymous_stats"]


#: ``[api]`` bools the floor below does not require, each with its reason (vault BACKLOG #2385).
_API_BOOLS_EXEMPT = {
    # The desugared copy of [security].serve_web_console, which the [security] floor exempts for the
    # same reason: turning the console off SHRINKS the surface.
    "serve_ui": "surface-reducing when flipped",
    # A topology declaration, not a weakening by itself, and its lone flip does not load (it needs
    # trusted_proxies). The plaintext hop it can create is named through the acknowledgement below.
    "tls_terminated_upstream": "topology declaration; its plaintext hop is named by the next entry",
    # REPORTED, so not an owed gap: named only beside a terminator with no operator certificate, and
    # its lone flip is refused at load. The plaintext-hop section above pins it (#1179).
    "plaintext_upstream_hop_acknowledged": "reported, conditional on the topology",
}


def test_every_api_bool_is_reported_or_exempt() -> None:
    """The completeness floor over ``[api]`` (vault BACKLOG #2385).

    The two floors above reach ``[security]``, ``[store]`` and ``[auth]``. The registry takes ``api``
    too, and nothing looked at its bools, so a new one could ship at an insecure value unnamed."""
    assert _unreported_bools(ApiSettings, _API_BOOLS_EXEMPT, "api") == [], (
        "an [api] bool at its non-default value is NOT named by security_loosenings(). Add it to "
        "the registry, or to _API_BOOLS_EXEMPT with the reason -- silence is not an option."
    )


def test_the_api_floor_fires_with_its_real_exemptions() -> None:
    """The same control as above, run against the real ``[api]`` exemption list, so an exemption
    that swallowed every field would red here."""

    class _ApiWithANewSwitch(ApiSettings):
        made_up_allow_anonymous_stats: bool = False

    unreported = _unreported_bools(_ApiWithANewSwitch, _API_BOOLS_EXEMPT, "api")
    assert unreported == ["made_up_allow_anonymous_stats"]


def test_no_api_exemption_outlives_its_field() -> None:
    """An exemption for a field that is gone, or is no longer a bool, would exempt nothing and read
    as a decision. Each one must still name a bool ``[api]`` field."""
    bools = {f for f, info in ApiSettings.model_fields.items() if isinstance(info.default, bool)}
    assert set(_API_BOOLS_EXEMPT) <= bools


def test_an_api_tls_floor_below_1_3_is_a_named_loosening() -> None:
    """BACKLOG #8725: the shipped floor is 1.3, so an operator's 1.2 is named, with what a 1.2
    handshake gives up. The default names nothing."""
    assert ApiSettings().tls_min_version == "1.3"
    assert "tls_min_version" not in _names()
    risk = dict(_pairs(api=ApiSettings(tls_min_version="1.2")))["tls_min_version"]
    assert "TLS 1.2" in risk
    assert "server certificate unencrypted" in risk
    assert "cannot speak TLS 1.3" in risk


def test_an_api_tls_floor_is_not_named_where_the_engine_serves_no_tls() -> None:
    """Behind a declared terminator with no operator certificate the engine serves plaintext, so
    the floor governs no hop and the acknowledgement names that hop instead. The control: the same
    terminator with an operator certificate serves TLS, and the floor is named again."""
    plaintext = _terminated(ack=True).model_copy(update={"tls_min_version": "1.2"})
    assert plaintext.serves_plaintext_upstream_hop
    assert "tls_min_version" not in _names(api=plaintext)
    served = _terminated(ack=False, cert=True).model_copy(update={"tls_min_version": "1.2"})
    assert "tls_min_version" in _names(api=served)


def test_exposed_api_docs_are_a_named_loosening() -> None:
    """``[api].expose_docs`` was the one ``[api]`` bool the new floor found unnamed. The text says
    what is served and that it asks for no sign-in, and the default names nothing."""
    assert "expose_docs" not in _names()
    risk = dict(_pairs(api=ApiSettings(expose_docs=True)))["expose_docs"]
    assert "/openapi.json" in risk
    assert "NO sign-in" in risk


async def test_posture_route_reports_docs_an_embedder_turned_on(engine: Engine) -> None:
    """The docs routes are built from ``create_app``'s own argument. An app built with it on and no
    settings stashed serves them, so the posture route reads the app and not the [api] default."""

    async def switches(**kwargs: bool) -> list[str]:
        app = create_app(engine, allow_no_auth=True, **kwargs)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            served = (await client.get("/openapi.json")).status_code == 200
            body = (await client.get("/security/posture")).json()
        names = [entry["switch"] for entry in body["loosenings"]]
        assert served is ("expose_docs" in names)  # the read-out matches what is served
        return names

    assert "expose_docs" in await switches(expose_docs=True)
    assert "expose_docs" not in await switches()


async def test_posture_route_reads_the_docs_switch_off_the_app_in_both_directions(
    engine: Engine,
) -> None:
    """What the app serves wins over a stashed ``[api]`` value it was not built with. Settings that
    say the docs are on, beside an app built with them off, report nothing: nothing is served."""
    stashed = ServiceSettings(api=ApiSettings(expose_docs=True))
    body = await _posture_body(engine, static_credential_settings=stashed)
    assert "expose_docs" not in [e["switch"] for e in body["loosenings"]]  # type: ignore[index,union-attr]

    # The other direction: settings that say the docs are OFF, beside an app built with them ON.
    # The docs are served, so the read-out names them.
    app = create_app(engine, allow_no_auth=True, expose_docs=True)
    app.state.static_credential_settings = ServiceSettings(api=ApiSettings(expose_docs=False))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        assert (await client.get("/openapi.json")).status_code == 200
        named = [e["switch"] for e in (await client.get("/security/posture")).json()["loosenings"]]
    assert "expose_docs" in named


def test_the_backup_cleartext_flag_is_named_and_its_default_is_not() -> None:
    """``[backup].allow_unencrypted = true`` lets a keyless instance write a cleartext archive, so
    the registry names it (vault BACKLOG #2302). The control is the shipped default, which names
    nothing: an entry that fired on every ``[backup]`` section would pass the first half alone."""
    assert BackupSettings.model_fields["allow_unencrypted"].default is False
    assert "backup.allow_unencrypted" not in _names()
    assert "backup.allow_unencrypted" not in _names(backup=BackupSettings(allow_unencrypted=False))
    risk = dict(_pairs(backup=BackupSettings(allow_unencrypted=True)))["backup.allow_unencrypted"]
    assert "CLEARTEXT" in risk
    assert "PHI" in risk
    # Named with a store key too, though it relaxes nothing there (BACKLOG #5818): on record
    # before the key is ever removed.
    keyed = _names(
        store=StoreSettings(encryption_key="k" * 44),
        backup=BackupSettings(allow_unencrypted=True),
    )
    assert "backup.allow_unencrypted" in keyed
    # No other [backup] setting at a non-default value produces this entry.
    assert "backup.allow_unencrypted" not in _names(
        backup=BackupSettings(retention_keep=0, verify_after_backup=False)
    )


async def test_posture_route_reports_the_backup_cleartext_flag(engine: Engine) -> None:
    """``GET /security/posture`` reads the stashed ``[backup]`` section, and an app with none
    stashed is read at the shipped default, which names nothing."""
    body = await _posture_body(engine, backup_settings=BackupSettings(allow_unencrypted=True))
    assert "backup.allow_unencrypted" in [e["switch"] for e in body["loosenings"]]  # type: ignore[index,union-attr]
    control = await _posture_body(engine)
    assert "backup.allow_unencrypted" not in [e["switch"] for e in control["loosenings"]]  # type: ignore[index,union-attr]


def test_the_guide_says_the_backup_cleartext_flag_is_reported() -> None:
    """The guide's row and entry for the flag name the registry entry, and no longer say it is
    unreported. Reads two places in one document; it does not prove the prose is right elsewhere."""
    guide = (Path(__file__).parents[1] / "docs" / "SECURITY-LOOSENING.md").read_text("utf-8")
    row = next(line for line in guide.splitlines() if line.startswith("| | `[backup].allow_un"))
    assert "Not reported yet" not in row
    assert "`backup.allow_unencrypted`" in row
    entry = guide.split("### `[backup].allow_unencrypted = true`", 1)[1].split("\n### ", 1)[0]
    assert "not yet" not in entry
    assert "`backup.allow_unencrypted`" in entry
    assert "`encrypted: false`" in entry


async def test_posture_route_declares_its_scope_when_no_graph_is_loaded(engine: Engine) -> None:
    """An engine with no registry runner cannot see the connection-scoped declarations, so it SAYS so.

    Reporting a settings-only list with no marker is the failure this whole lane exists to prevent:
    a subset that reads as the whole posture. `security show` carries the same marker for the same
    reason, and this pins that the route does not quietly differ from it."""
    body = await _posture_body(engine)
    assert body["loosenings_scope"] is not None
    assert "cleartext_accepted" in str(body["loosenings_scope"])
    assert "update_url_form" in str(body["loosenings_scope"])


async def test_posture_route_scope_is_none_once_a_graph_is_loaded(engine: Engine) -> None:
    """The complementary arm — the marker must CLEAR, or it degrades into permanent noise."""
    from messagefoundry.config.wiring import Registry

    engine.add_registry(Registry())
    body = await _posture_body(engine)
    assert body["loosenings_scope"] is None


async def test_managed_app_stashes_auth_settings_for_the_registry(tmp_path: Path) -> None:
    """Drive the REAL wiring: `create_managed_app` must stash `auth_settings` on app.state, or the
    route silently falls back to `AuthSettings()` defaults and the auth deviation is never reported.

    The targeted route test above sets `app.state.auth_settings` by hand, so it cannot fail if the
    stash regresses. This one goes through the lifespan, which is the only thing that proves the
    production path is wired."""
    from messagefoundry.api import create_managed_app
    from messagefoundry.auth import Role
    from tests.test_api_auth import _DEFAULT_PEER, _add, _auth, _login

    app = create_managed_app(
        db_path=tmp_path / "managed_posture.db",
        poll_interval=0.05,
        # Settings always build an auth service now (vault BACKLOG #2825), so the route is read with
        # a session. Notices off skips the ADR 0167 deliverability gate on the empty store.
        auth_settings=_ad(
            ad_session_recheck_seconds=0, require_mfa=False, notify_security_events=False
        ),
        egress_settings=EgressSettings(deny_by_default=False),
        # Vault BACKLOG #2302: the same lifespan must stash [backup]. The section stays
        # disabled, so no backup runs; only the flag is read.
        backup_settings=BackupSettings(allow_unencrypted=True),
    )
    transport = httpx.ASGITransport(app=app, client=_DEFAULT_PEER)
    async with (
        httpx.AsyncClient(transport=transport, base_url="http://t") as client,
        app.router.lifespan_context(app),
    ):
        await _add(app.state.auth, "root", Role.ADMINISTRATOR)
        signed_in = await _login(client, "root")
        assert signed_in.status_code == 200, signed_in.text
        resp = await client.get("/security/posture", headers=_auth(signed_in.json()["token"]))
    assert resp.status_code == 200, resp.text
    switches = [entry["switch"] for entry in resp.json()["loosenings"]]
    assert "ad_session_recheck_seconds" in switches
    assert "backup.allow_unencrypted" in switches


@pytest.mark.parametrize("skew", [1, 0], ids=["loosened", "control"])
async def test_an_embedders_attached_service_supplies_the_auth_limits(
    engine: Engine, skew: int
) -> None:
    """Vault BACKLOG #3215: ``create_app(engine, auth=service)`` stashes no ``[auth]`` settings, so
    the route read the defaults and named none of the embedder's loosened limits. It now reads the
    limits off the attached service, which is what enforces them. The control keeps
    ``totp_skew_steps`` at its default and must not name it, so the loosened arm is not reporting
    a stash it found elsewhere. Both arms loosen other limits the sign-in needs; only this one is
    asserted."""
    from messagefoundry.auth import Role
    from tests.test_api_auth import _DEFAULT_PEER, _add, _auth, _login

    service = AuthService(
        engine.store,
        AuthSettings(totp_skew_steps=skew, require_mfa=False, admin_write_min_interval_seconds=0),
    )
    await service.initialize()
    app = create_app(engine, auth=service)
    assert getattr(app.state, "auth_settings", None) is None, (
        "control: the embedder path stashes none"
    )
    await _add(service, "root", Role.ADMINISTRATOR)
    transport = httpx.ASGITransport(app=app, client=_DEFAULT_PEER)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        signed_in = await _login(client, "root")
        assert signed_in.status_code == 200, signed_in.text
        resp = await client.get("/security/posture", headers=_auth(signed_in.json()["token"]))
    assert resp.status_code == 200, resp.text
    switches = [entry["switch"] for entry in resp.json()["loosenings"]]
    assert ("totp_skew_steps" in switches) is (skew > 0)


async def test_the_settings_an_auth_service_hands_out_are_a_deep_copy(engine: Engine) -> None:
    """Vault BACKLOG #3215, review finding 7: ``AuthService.settings`` is read by the posture route,
    and the section is not frozen. Setting a field, or appending to a list field, on what it
    returns must leave the limits the service enforces unchanged. A shallow copy shared the lists.
    The same holds for the object passed to the constructor, which the managed lifespan also
    stashes as ``app.state.auth_settings``: the service keeps its own copy."""
    given = AuthSettings()
    service = AuthService(engine.store, given)
    before = list(service.settings.oidc_signing_algorithms)
    for target in (service.settings, given):
        target.oidc_signing_algorithms.append("HS256")
        target.totp_skew_steps = 2
        assert target.oidc_signing_algorithms == [*before, "HS256"], "control: it did change"
        assert service.settings.oidc_signing_algorithms == before
        assert service.settings.totp_skew_steps == 0


async def test_an_auth_service_builds_its_directory_bind_from_its_own_copy(engine: Engine) -> None:
    """Vault BACKLOG #3215: the copy the service takes at construction also feeds what it builds,
    the directory authenticator included. Built from the caller's object, a write through the
    stash the managed lifespan keeps would still reach the live AD bind."""
    given = _ad()
    service = AuthService(engine.store, given)
    ldap = service._ldap
    assert ldap is not None, "control: AD settings build a directory authenticator"
    given.ad_server = "ldaps://elsewhere.test.invalid"
    assert ldap._s.ad_server == "ldaps://dc.test.invalid"
