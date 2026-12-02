# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``messagefoundry check-privileges`` — what each backend hop's identity holds, and what it should
hold (BACKLOG #305 part E2 and its Vault and LDAP probes, ASVS 13.2.2).

**Three hops are probed; two are printed.** The store principal is probed through the same
:mod:`~messagefoundry.store.privilege` probe the startup preflight runs. Each Vault token the engine
is configured to use is probed with a token self-lookup and a capabilities read, and the AD bind
account with an LDAP "Who am I?" and a read of its own groups (:mod:`messagefoundry.privilege_probes`
does that I/O; this module judges what it returns). SMTP and the OIDC identity provider have no
read-only self-inspection: an SMTP relay reports nothing about an account's rights, and the engine
has no read of the client registration at the IdP. For those this module prints the identity the
engine presents and the minimal privilege it needs, and reports ``not_probed`` with the reason.

**The LDAP probe proves identity and administrative-group membership, not rights.** Delegated
directory ACLs are not read, and the hop's detail says so even when it reads clean.

**The states are distinct on purpose.** ``unobservable`` (a probe that should have run and could not)
and ``not_probed`` (a hop with no probe at all) are different findings with different exit codes, the
same split the preflight draws between ``UNOBSERVABLE`` and ``NOT_APPLICABLE``.

**Nothing printed is a secret or PHI.** Identities are principal names, DNs, usernames, env-var
NAMES, Vault policy names and client ids, never a password, token, accessor or key; the store detail
has already been through the preflight's redactor.

**This module does no I/O of its own, and it is not pure.** The judging functions read only their
arguments. :func:`settings_hops` and :func:`ldap_hop` CALL the probes they are handed, and the real
probes make network calls and an LDAP bind, so do not call them on an event loop or a hot path.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING, Literal

from messagefoundry.config.settings import (
    SchemaManagement,
    SecurityEnforcement,
    ServiceSettings,
    SqlAuth,
    StoreBackend,
    StorePrivilegeStatus,
    StoreSettings,
)
from messagefoundry.controlchars import CONTROL_CATEGORIES
from messagefoundry.store.privilege import (
    OVER_GRANT_OPT_OUT,
    SQLSERVER_DOCUMENTED_DATABASE_ROLES,
    SQLSERVER_RUNTIME_DATABASE_ROLES,
    PreflightOutcome,
    StorePrivilegeReport,
    preflight_outcome,
    refusal_reason,
)
from messagefoundry.terminal_text import escape_for_terminal

if TYPE_CHECKING:
    from messagefoundry.auth.ldap import BindAccountReading
    from messagefoundry.privilege_probes import VaultTokenReading

__all__ = [
    "EXIT_CLEAN",
    "EXIT_OVER_PRIVILEGED",
    "EXIT_SETTINGS",
    "EXIT_UNOBSERVABLE",
    "VAULT_ADMIN_PATHS",
    "VAULT_OVER_GRANT_OPT_OUT",
    "VAULT_REFUSING_CLASS",
    "HopPrivilege",
    "HopState",
    "VaultConsumer",
    "VaultKind",
    "printable",
    "administrative_group",
    "exit_code_for",
    "ldap_hop",
    "render_text",
    "serve_verdict",
    "settings_hops",
    "store_hop",
    "transit_key_paths",
    "vault_consumers",
    "vault_admin_paths",
    "vault_hop",
    "vault_hops",
    "vault_preflight_outcome",
    "vault_refusal_reason",
]

#: Every probe that ran found nothing beyond the documented grant. Hops with no probe do not count.
EXIT_CLEAN = 0
#: The service settings did not load, so nothing was probed.
EXIT_SETTINGS = 1
#: A probe OBSERVED a privilege beyond the documented grant. Wins over :data:`EXIT_UNOBSERVABLE`.
EXIT_OVER_PRIVILEGED = 3
#: A probe that should have run could not observe the principal (connect failure, NULL reads).
#: Not 2: argparse spends 2 on a usage error, and a job keying on the code must not read one as this.
EXIT_UNOBSERVABLE = 4


class HopState(str, Enum):  # noqa: UP042 - the repo's str-enum convention (see config.settings)
    """What the command could say about one hop."""

    CLEAN = "clean"
    OVER_GRANTED = "over_granted"
    UNOBSERVABLE = "unobservable"
    NOT_APPLICABLE = "not_applicable"
    NOT_PROBED = "not_probed"
    NOT_CONFIGURED = "not_configured"


#: The two states that fail the run read loud; every other state prints its value in words.
_LOUD_LABEL: dict[HopState, str] = {
    HopState.OVER_GRANTED: "OVER-GRANTED",
    HopState.UNOBSERVABLE: "COULD NOT OBSERVE",
}


@dataclass(frozen=True, slots=True)
class HopPrivilege:
    """One backend hop: who the engine presents, what that identity should hold, and what was seen.

    ``refusing`` holds the over-grant reasons in the class that refuses a start under ``enforce``
    (ADR 0216). Only a Vault hop fills it; it is empty for every other hop, and for a Vault hop
    whose over-grants are all in the warning class.

    ``unexcused`` names each probe failure on a Vault hop that is not a network failure, a timeout
    or a 403 (:func:`~messagefoundry.privilege_probes.excused_failure`). It left the token unjudged,
    so it refuses a start under ``enforce`` (:func:`vault_preflight_outcome`).

    ``partial`` is true when part of a Vault token could not be read, whatever the hop's state, so
    an over-grant seen on what WAS read is not taken for the whole token (vault BACKLOG #4851)."""

    hop: str
    state: HopState
    identity: str
    minimal: str
    detail: str
    refusing: tuple[str, ...] = ()
    unexcused: tuple[str, ...] = ()
    partial: bool = False

    def as_dict(self) -> dict[str, str | bool | list[str]]:
        return {
            "hop": self.hop,
            "state": self.state.value,
            "identity": self.identity,
            "minimal": self.minimal,
            "detail": self.detail,
            "refusing": list(self.refusing),
            "unexcused": list(self.unexcused),
            "partial": self.partial,
        }


# --- the store: the one real probe ------------------------------------------------------------


def _store_minimal(store: StoreSettings) -> str:
    external = store.resolved_schema_management() is SchemaManagement.EXTERNAL
    if store.backend is StoreBackend.SQLSERVER:
        # Built from the sets the probe measures excess against, so the two lines cannot disagree.
        roles = (
            SQLSERVER_RUNTIME_DATABASE_ROLES if external else SQLSERVER_DOCUMENTED_DATABASE_ROLES
        )
        mode = "external" if external else "auto"
        return f"{' + '.join(sorted(roles))} (schema_management = {mode!r}), no server role"
    if store.backend is StoreBackend.POSTGRES:
        return (
            "a LOGIN role with no attributes: CONNECT, USAGE on the store schema and row grants; "
            "no CREATE on the schema and no owned objects"
            if external
            else "a LOGIN role with no attributes that owns its own schema "
            "(schema_management = 'auto')"
        )
    return "the service account alone may read and write the .db file and its -wal/-shm sidecars"


def _store_identity(store: StoreSettings, report: StorePrivilegeReport) -> str:
    if report.principal:
        principal, database = _quoted(report.principal), _quoted(report.database)
        return f"{store.backend.value} principal {principal} on {database}"
    if store.backend is StoreBackend.SQLITE:
        return f"sqlite file {_quoted(str(store.path))}"
    if store.backend is StoreBackend.SQLSERVER and store.auth is SqlAuth.INTEGRATED:
        who = "the Windows account running this command ([store].auth = 'integrated')"
    elif store.backend is StoreBackend.SQLSERVER and store.auth is SqlAuth.ENTRA:
        # ActiveDirectoryDefault walks a credential chain (environment, managed identity, CLI login),
        # so the identity is whatever that chain resolves in THIS process's environment.
        who = "the Entra identity this command's environment resolves ([store].auth = 'entra')"
    else:
        who = _quoted(store.username or "")
    return f"{store.backend.value} principal {who} on {_quoted(store.database)}"


def store_hop(report: StorePrivilegeReport, store: StoreSettings) -> HopPrivilege:
    """The store hop from a probe report. ``store`` supplies the minimal grant, and the identity
    when the report names no principal (a probe that could not connect names none)."""
    if report.finding is not None:
        state = HopState(report.finding)
    elif report.status is StorePrivilegeStatus.NOT_APPLICABLE:
        state = HopState.NOT_APPLICABLE
    else:
        state = HopState.CLEAN
    return HopPrivilege(
        hop="store",
        state=state,
        identity=_store_identity(store, report),
        minimal=_store_minimal(store),
        detail=report.summary(quote=_quoted),
    )


# --- Vault: one hop per token ------------------------------------------------------------------

#: Paths the engine never calls, asked about in the same capabilities read as the paths it does.
#: Any capability but ``deny`` on one means the token can widen its own reach or run Vault itself:
#: write a policy (``sys/policies/acl/`` and the older ``sys/policy/``), attach a policy through an
#: identity group, mount a secrets or auth engine, mint a token, turn an audit device off, seal
#: Vault, read or write its storage raw, or reach the root-token generation and rekey endpoints
#: (vault BACKLOG #4851); and attach a policy through an identity entity or alias, write a token
#: role, or register a plugin. Vault serves the root-generation and rekey endpoints without a
#: token (``disable_unauthed_rekey_endpoints`` closes only the rekey one to unauthenticated
#: callers), so a token clean there does not mean nobody can start one; a grant there is still a
#: grant nobody needs. The names after the last slash are placeholders no deployment uses; Vault
#: answers with the policy that would apply to them.
VAULT_ADMIN_PATHS: tuple[str, ...] = (
    "sys/policies/acl/messagefoundry-check-privileges",
    "sys/policy/messagefoundry-check-privileges",
    "identity/group",
    "identity/group/name/messagefoundry-check-privileges",
    "identity/entity",
    "identity/entity/name/messagefoundry-check-privileges",
    "identity/entity-alias",
    "sys/mounts/messagefoundry-check-privileges",
    "sys/auth/messagefoundry-check-privileges",
    "auth/token/create",
    "auth/token/roles/messagefoundry-check-privileges",
    "sys/plugins/catalog/messagefoundry-check-privileges",
    "sys/audit/messagefoundry-check-privileges",
    "sys/seal",
    "sys/raw/messagefoundry-check-privileges",
    "sys/generate-root/attempt",
    "sys/rekey/init",
)

#: The Transit operations on a key the engine uses that would let a token change the key, replace
#: it or take it out of Vault: its config (which can set ``exportable``), a rotation, a trim of its
#: old versions, an import over it, an export of every version or of one (``latest`` stands for any
#: version a ``*`` or ``+`` grant would match), a BYOK export (the destination name is a
#: placeholder), a backup and a restore (vault BACKLOG #4851).
_TRANSIT_KEY_ADMIN = (
    "{mount}/keys/{key}/config",
    "{mount}/keys/{key}/rotate",
    "{mount}/keys/{key}/trim",
    "{mount}/keys/{key}/import",
    "{mount}/keys/{key}/import_version",
    "{mount}/export/encryption-key/{key}",
    "{mount}/export/encryption-key/{key}/latest",
    "{mount}/export/hmac-key/{key}",
    "{mount}/export/hmac-key/{key}/latest",
    "{mount}/byok-export/messagefoundry-check-privileges/{key}",
    "{mount}/backup/{key}",
    "{mount}/restore/{key}",
    # A restore with no name takes the name in the backup, so it can overwrite this key too.
    "{mount}/restore",
)

#: The capabilities on a Transit key's own path (``<mount>/keys/<key>``) that create, rewrite or
#: delete the key. The engine needs only ``read`` there, so any of these is in the refusing class
#: (vault BACKLOG #4851); any other extra capability there only warns.
_TRANSIT_KEY_CONTROL_CAPS = frozenset({"create", "update", "patch", "delete", "sudo", "root"})

#: The capabilities on a path another hop calls, other than a Transit key's own path, that only
#: warn: neither calls the path, which Transit serves only to a write. Every other one, a string
#: nobody recognises included, is in the refusing class (vault BACKLOG #4851).
_HARMLESS_ON_ANOTHER_HOPS_PATH = frozenset({"read", "list"})

#: The refusing class, in the words every refusal and audit line uses, stated once here (ADR 0216).
VAULT_REFUSING_CLASS = (
    "the root policy, or a grant on an administrative path, on a Transit key's control, export, "
    "backup or restore path, or one that creates, rewrites or deletes a Transit key, or any grant "
    "but read or list on a path that uses another hop's key"
)


def transit_key_paths(paths: Iterable[str], *, transit_mount: str) -> tuple[str, ...]:
    """Each of ``paths`` that is a Transit key's own path, ``<mount>/keys/<key>`` with no further
    segment: a KV path whose mount happens to contain "keys" is not a Transit key. ``transit_mount``
    is the caller's, so this module stays free of the Vault provider imports."""
    prefix = f"{transit_mount}/keys/"
    out = []
    for path in paths:
        key = path.removeprefix(prefix)
        if path.startswith(prefix) and key and "/" not in key:
            out.append(path)
    return tuple(dict.fromkeys(out))


def vault_admin_paths(
    required: Mapping[str, frozenset[str]],
    policies: Iterable[str],
    *,
    transit_mount: str,
    other_required: Iterable[str] = (),
) -> tuple[str, ...]:
    """Every path to ask a token about that the engine never calls with it, in a fixed order.

    :data:`VAULT_ADMIN_PATHS`, then a write of each policy the token carries (``sys/policies/acl/``
    and ``sys/policy/``), which the placeholder names cannot catch when a policy grants writes only
    on names like its own, then each path ``other_required`` names that ``required`` does not: the
    paths ANOTHER hop calls (vault BACKLOG #4851), so a connector-secret token is asked whether it
    can decrypt with, delete or rewrite the store key. Then each Transit key's control, export,
    backup and restore paths (:data:`_TRANSIT_KEY_ADMIN`), for the keys either set names, which
    would let the token make the store key exportable and read it out. At least these: grants on
    other paths are not read."""
    out = list(VAULT_ADMIN_PATHS)
    for policy in policies:
        if policy != "root":  # root is judged on its own, and has no path to write
            out += [f"sys/policies/acl/{policy}", f"sys/policy/{policy}"]
    other = [p for p in other_required if p not in required]
    out += other
    prefix = f"{transit_mount}/keys/"
    for path in transit_key_paths([*required, *other], transit_mount=transit_mount):
        key = path.removeprefix(prefix)
        out += [template.format(mount=transit_mount, key=key) for template in _TRANSIT_KEY_ADMIN]
    return tuple(dict.fromkeys(out))


#: What the check itself needs on every token: both are in Vault's ``default`` policy, so a token
#: made with ``-no-default-policy`` needs them granted to read clean.
_SELF_READ_GRANT = (
    "read on auth/token/lookup-self and update on sys/capabilities-self, for the privilege probe "
    "serve and this check run"
)

#: Which provider uses a token, and so which paths its probe asks about.
VaultKind = Literal["kek", "transit", "kv"]


@dataclass(frozen=True, slots=True)
class VaultConsumer:
    """One Vault token the engine is configured to use, and which of the three providers uses it:
    ``"kek"`` (the store key provider), ``"transit"`` (the store Transit cipher) or ``"kv"`` (the
    connector-secret provider, reading ``refs``). The probe dispatches on ``kind`` alone."""

    hop: str
    kind: VaultKind
    identity: str
    minimal: str
    refs: tuple[str, ...] = ()


def vault_consumers(settings: ServiceSettings) -> list[VaultConsumer]:
    """Each Vault token the settings put to use, in a fixed order: the store token, then the
    connector-secret token. Empty when no Vault consumer is configured."""
    store = settings.store
    out: list[VaultConsumer] = []
    # One consumer per branch, mirroring static_credentials._settings_hops: Transit replaces the key
    # provider rather than adding to it.
    if store.cipher_provider == "vault_transit":
        out.append(
            VaultConsumer(
                "vault.store",
                "transit",
                "store Transit cipher (token in MEFOR_STORE_VAULT_TOKEN)",
                "read on transit/keys/<data key> and transit/keys/<audit key>; update on "
                "transit/encrypt/<data key>, transit/decrypt/<data key>, transit/hmac/<audit key> "
                "and transit/verify/<audit key>; " + _SELF_READ_GRANT,
            )
        )
    elif store.key_provider == "vault":
        out.append(
            VaultConsumer(
                "vault.store",
                "kek",
                "store key provider (token in MEFOR_STORE_VAULT_TOKEN)",
                "read on transit/keys/<KEK> and update on transit/decrypt/<KEK>; "
                + _SELF_READ_GRANT,
            )
        )
    # The same reader as the settings:vault.secrets hop, so the two cannot disagree about which
    # references are resolved (BACKLOG #1989). Lazy: static_credentials imports the wiring module.
    from messagefoundry.config.static_credentials import resolved_secret_refs

    refs = resolved_secret_refs(settings)
    if settings.secrets.provider == "vault" and refs:
        out.append(
            VaultConsumer(
                "vault.secrets",
                "kv",
                f"connector secret provider for {len(refs)} reference(s) "
                "(token in MEFOR_SECRETS_VAULT_TOKEN)",
                "read on the KV v2 data path of each reference, and nothing else; "
                + _SELF_READ_GRANT,
                tuple(refs),
            )
        )
    return out


def printable(text: str) -> str:
    """``text`` with every character in :data:`~messagefoundry.controlchars.CONTROL_CATEGORIES`
    REMOVED: what a reader would take a server-chosen value (a Vault policy name) for once the
    characters a terminal does not show are gone. The set is the one the terminal and log escapes
    use, imported rather than copied (BACKLOG #2891).

    It strips rather than escapes for the root comparison in :func:`vault_hop`: ``r`` + U+200B +
    ``oot`` must still compare equal to root, and an escaped form would not. Printing is the other
    job, and :func:`render_text` escapes instead."""
    return "".join(ch for ch in text if unicodedata.category(ch) not in CONTROL_CATEGORIES)


def _quoted(text: str | None) -> str:
    """``text`` quoted the way ``repr`` would quote it, single quotes unless it holds one and no
    double quote, with a backslash and the chosen quote escaped, and NO other escape. So a
    server- or config-chosen value cannot close its quote and append words that read as the
    check's own. Every other character is left for :func:`render_text`, which escapes each printed
    line once; ``repr``'s own escapes would be escaped a second time there, and a doubled escape
    reads, by that rule, as text the value spelled out rather than a control it held."""
    if text is None:
        return "None"  # as repr writes it, for an unset setting
    quote = '"' if "'" in text and '"' not in text else "'"
    return quote + text.replace("\\", "\\\\").replace(quote, "\\" + quote) + quote


#: Vault's capability words. Any other string a server returns is shown escaped, so a value that
#: only resembles one (``deny`` plus an invisible character) does not print as that word.
_VAULT_CAPABILITIES = frozenset(
    {
        "create",
        "read",
        "update",
        "patch",
        "delete",
        "list",
        "sudo",
        "root",
        "deny",
        "subscribe",
        "recover",
    }
)


def _caps(caps: Iterable[str]) -> str:
    return ", ".join(sorted(c if c in _VAULT_CAPABILITIES else _quoted(c) for c in caps)) or "none"


def vault_hop(
    consumer: VaultConsumer,
    reading: VaultTokenReading,
    *,
    shared: Mapping[str, VaultTokenReading] | None = None,
    unmatched: Sequence[str] = (),
) -> HopPrivilege:
    """Judge one token's self-reading against what the engine calls with it.

    ``unmatched`` names each other hop whose reading, or this one, carries no token reference (at
    least: the token was unset, the client could not be built, the probe hit the bound before it
    named its token, raised past :func:`~messagefoundry.privilege_probes.read_vault_token` or found
    no thread), so whether it holds this same token is unknown. Most failures inside the probe keep
    the reference. A grant on a path another hop calls, other than on a Transit key's own path, then
    warns rather than refuses, says why, and marks the hop ``partial``: had the token been compared
    and found shared, the grant would be that hop's own and warn, so a refusal would rest on a
    comparison never made (vault BACKLOG #4851). Not shared, the same grant refuses once both probes
    name their tokens, so whether it refuses still turns on whether the other hop's probe named its
    token. The probe does not record which hop calls which path, so with more than two hops any
    unmatched hop downgrades every such path.

    Over-granted: a ``root`` policy; any capability beyond the one a configured path needs; any
    capability but ``deny`` on an administrative path the engine never calls; or, when ``shared``
    names other hops that hold the SAME token, any grant on a path only those hops need. One token
    serving two hops holds the union of both grants, so each hop holds more than its own least
    grant. A capability the engine needs and the token lacks is reported but is not an over-grant:
    the engine's own call would fail. Unobservable: any part of the reading could not be made, and
    no over-grant was seen. Over-grant wins, as it does in the exit code.

    **Two classes (ADR 0216, owner ruling 2026-10-04).** :data:`VAULT_REFUSING_CLASS` is the
    REFUSING class, kept in :attr:`HopPrivilege.refusing`: the paths :func:`vault_admin_paths`
    names, except a path another hop calls; :data:`_TRANSIT_KEY_CONTROL_CAPS` on a Transit key's
    own path, this hop's or another's; and any grant but read or list on another path another hop
    calls, unless ``unmatched`` leaves sharing unknown. Everything else is the WARNING class, at
    least: read or list on a path another hop calls, a token shared by two hops, an extra
    capability on a path the engine calls, and a policy name the probe cannot tell from root by
    reading it, which means it cannot judge rather than that it saw root."""
    grave: list[str] = []
    over: list[str] = []
    notes: list[str] = []
    # Judged on the printed form too: a name that only LOOKS like root once its invisible
    # characters are dropped would otherwise print as "root" while being judged as something else.
    # A name that is not plain printable ASCII (a homoglyph such as a Cyrillic o) cannot be told
    # apart from root on a terminal at all, so it is reported rather than guessed at.
    # Only the exact name is the refusing class: a lookalike is a name the probe cannot tell from
    # root by reading it, which the owner ruling of 2026-10-04 puts in the warning class (ADR 0216).
    for p in reading.policies:
        if p == "root":
            grave.append("the token carries the root policy")
        elif printable(p) == "root":
            over.append(
                "the token carries the root policy as far as reading it can tell: the name "
                f"{_quoted(p)} reads as root once its invisible characters are dropped; read the "
                "policy by hand"
            )
        elif not (p.isascii() and p.isprintable()):
            over.append(
                f"the policy name {_quoted(p)} is not plain printable ASCII, so it cannot be told "
                "apart from root by reading it; read the policy by hand"
            )
    for path, needed in reading.required.items():
        if path not in reading.capabilities:
            continue  # the probe already reports it as a problem
        got = set(reading.capabilities[path])
        excess = got - needed - {"deny"}  # needed never holds root, so a root grant is excess
        missing = set() if "root" in got else needed - got
        is_key = path in reading.transit_keys
        control = excess & _TRANSIT_KEY_CONTROL_CAPS if is_key else set()
        if control:
            grave.append(
                f"{path} grants {_caps(control)}, which creates, rewrites or deletes the key "
                f"(needs {_caps(needed)})"
            )
        if excess - control:
            over.append(f"{path} also grants {_caps(excess - control)} (needs {_caps(needed)})")
        if missing:
            notes.append(f"{path} lacks {_caps(missing)}, so the engine's own call would fail")
    # A path a hop holding this same token calls is that hop's grant: the shared-token loop below
    # reports it, in the warning class the owner ruling puts a shared token in.
    shared_paths = {p for other in (shared or {}).values() for p in other.required}
    downgraded = False
    for path in reading.admin_paths:
        extra = set(reading.capabilities.get(path, ())) - {"deny"}
        if path in shared_paths or not extra:
            continue
        if path in reading.other_paths:
            # A path another hop calls (vault BACKLOG #4851). On the key's own path, the grants
            # that create, rewrite or delete it refuse, as on the hop's own key path above. On any
            # other, which uses the key as transit/decrypt/<KEK> does, every grant but read and
            # list refuses, so a capability string nobody recognises fails closed.
            is_key = path in reading.transit_keys
            if is_key:
                control = extra & _TRANSIT_KEY_CONTROL_CAPS
                what = ", which creates, rewrites or deletes another hop's key;"
            else:
                control = extra - _HARMLESS_ON_ANOTHER_HOPS_PATH
                what = "; that path uses another hop's key, and"
            if control and unmatched and not is_key:
                # Shared or not is unknown: shared, this grant would be that hop's own and warn.
                downgraded = True
                over.append(
                    f"{path} grants {_caps(control)} on a path that uses another hop's key; it "
                    f"warns rather than refuses because whether {', '.join(unmatched)} holds this "
                    "same token is unknown, a token not having been read"
                )
            elif control:
                grave.append(
                    f"{path} grants {_caps(control)}{what} the engine calls it only with that "
                    "hop's token"
                )
            if extra - control:
                over.append(
                    f"{path} grants {_caps(extra - control)}; the engine calls it only with "
                    "another hop's token"
                )
        else:
            grave.append(f"{path} grants {_caps(extra)}; the engine never calls it")
    unjudged: list[str] = []
    for other_hop, other in (shared or {}).items():
        for path in other.required:
            if path in reading.required:
                continue
            if path in other.capabilities:
                extra = set(other.capabilities[path]) - {"deny"}
                if extra:
                    over.append(
                        f"the same token serves {other_hop}, so it also holds {_caps(extra)} on "
                        f"{path}"
                    )
                continue
            # The other hop's read of this path failed, and the loop above skipped it as that
            # hop's grant: say what this hop's own read saw there, or that nothing did, so the
            # grant is not dropped from both hops (vault BACKLOG #4851). Reported only.
            mine = set(reading.capabilities.get(path, ())) - {"deny"}
            if mine:
                over.append(
                    f"the same token serves {other_hop}, so it also holds {_caps(mine)} on {path} "
                    f"(read on this hop; {other_hop}'s own read of it failed)"
                )
            elif path not in reading.capabilities:
                # Nothing was seen there, so it is a part not read, not an over-grant.
                unjudged.append(
                    f"the same token serves {other_hop}, whose read of {path} failed, so the "
                    "grant there was not judged on either hop"
                )

    unread = [*reading.problems, *unjudged]
    if downgraded:
        # Said as a part not read too, so the hop is partial and a verdict says it covers only
        # what was read: the warning above may be a refusal once the other token is named.
        unread.append(
            f"whether {', '.join(unmatched)} holds this same token is unknown, so a grant on a "
            "path another hop calls was judged as a warning only"
        )
    if not reading.looked_up and reading.capabilities:
        # The policy names come from lookup-self, so without it a write of the token's own
        # policies was never asked about (vault BACKLOG #4851). Said, so a reading that is
        # otherwise clean is not taken for one.
        unread.append(
            "the token's own policies are unknown, so whether it can rewrite them was not asked"
        )
    seen: list[str] = []
    if reading.looked_up:
        if reading.ttl == 0:
            ttl = "no expiry"
        elif reading.ttl is None:
            ttl = "ttl not reported"
        else:
            ttl = f"ttl {reading.ttl}s"
        renew = {True: "renewable", False: "not renewable", None: "renewability not reported"}
        # Each name quoted: a server-chosen name holding ", " or "], no expiry" would otherwise
        # read as two policies, or end the list and append a verdict of its own (BACKLOG #2891).
        names = ", ".join(_quoted(p) for p in reading.policies)
        seen.append(f"token policies [{names}], {ttl}, {renew[reading.renewable]}")
    checked = [p for p in reading.required if p in reading.capabilities]
    if checked:
        seen.append("; ".join(f"{p}: {_caps(reading.capabilities[p])}" for p in checked))
    if grave or over:
        state = HopState.OVER_GRANTED
    elif unread or reading.unexcused:
        state = HopState.UNOBSERVABLE
    else:
        state = HopState.CLEAN
    # What could not be read comes right after the refusing reasons, so a detail cut to a length
    # cap (the log line, the audit row) keeps it unless those reasons alone fill the cap; the
    # audit row and the log line also carry ``partial`` on their own.
    parts = [
        *(f"over-granted, refusing class: {g}" for g in grave),
        *(f"could not observe: {p}" for p in unread),
        *(f"over-granted: {o}" for o in over),
        *seen,
        *notes,
    ]
    if state is HopState.CLEAN:
        parts.append(
            "paths the engine does not call were read only for the administrative ones; "
            "attest the rest of the policy by hand"
        )
    # No control escaped here: render_text escapes every printed line once, which reaches a
    # policy name inside an administrative PATH as well as in the quoted policy list, and the JSON
    # output carries the text itself (json.dumps escapes it there).
    detail = ". ".join(parts)
    return HopPrivilege(
        consumer.hop,
        state,
        consumer.identity,
        consumer.minimal,
        detail,
        refusing=tuple(grave),
        unexcused=reading.unexcused,
        partial=bool(unread),
    )


def vault_hops(
    consumers: list[VaultConsumer], readings: list[VaultTokenReading]
) -> list[HopPrivilege]:
    """Judge every Vault hop, each against the union of grants of every hop that holds its token.

    Two hops hold one token when both readings carry the same token reference (``same_token_as``),
    taken before lookup-self, so a probe ended by the bound can match too. A reading that could not
    name its token is judged alone, and it also leaves every other hop's sharing unknown, which
    turns another hop's refusal for a grant on a path only the unnamed hop calls, other than a
    Transit key's own path, into a warning (``unmatched`` in :func:`vault_hop`)."""
    hops: list[HopPrivilege] = []
    for consumer, reading in zip(consumers, readings, strict=True):
        others = [
            (other_consumer.hop, other)
            for other_consumer, other in zip(consumers, readings, strict=True)
            if other is not reading
        ]
        shared = {hop: other for hop, other in others if reading.same_token_as(other)}
        # A reading with no token to compare, this one or another's, leaves sharing unknown.
        unmatched = [
            hop for hop, other in others if reading.token_ref is None or other.token_ref is None
        ]
        hops.append(vault_hop(consumer, reading, shared=shared, unmatched=unmatched))
    return hops


#: The audited opt-out that lets an enforcing instance start on a Vault token holding a grant in
#: the refusing class (ADR 0216).
VAULT_OVER_GRANT_OPT_OUT = "[security].allow_over_granted_vault_token"


def vault_preflight_outcome(
    hop: HopPrivilege, *, enforcing: bool, over_grant_accepted: bool
) -> PreflightOutcome:
    """What ``serve`` does with one judged Vault hop (ADR 0216). Stated once, so the startup
    preflight and ``check-privileges`` cannot disagree.

    A hop with no finding is CLEAN. Under ``enforcement = warn`` every finding warns. Under
    ``enforce`` a probe failure in :attr:`HopPrivilege.unexcused` refuses, whatever the opt-out
    says: the opt-out accepts a grant that was seen, and that token was never fully read. Otherwise
    a grant in the refusing class refuses unless ``over_grant_accepted``
    (``[security].allow_over_granted_vault_token``) accepts it, and the warning class and a probe
    stopped by a network failure, a timeout or a 403 warn. The outcomes are the store preflight's
    own :class:`~messagefoundry.store.privilege.PreflightOutcome`."""
    if hop.state not in (HopState.OVER_GRANTED, HopState.UNOBSERVABLE):
        return PreflightOutcome.CLEAN
    if not enforcing:
        return PreflightOutcome.WARN
    if hop.unexcused:
        return PreflightOutcome.REFUSE
    if not hop.refusing:
        return PreflightOutcome.WARN
    return PreflightOutcome.ACCEPTED if over_grant_accepted else PreflightOutcome.REFUSE


def vault_refusal_reason(hops: Iterable[HopPrivilege], *, over_grant_accepted: bool) -> str:
    """Why :attr:`PreflightOutcome.REFUSE` applies to the given Vault hops, every cause, in the
    words the refusal and ``check-privileges`` both print. A hop holding a grave grant and an
    unexcused failure is named under both, so fixing one cause does not reveal the other only at
    the next start."""
    hops = list(hops)
    granted = [h.hop for h in hops if h.refusing and not over_grant_accepted]
    unjudged = [h.hop for h in hops if h.unexcused]
    reasons: list[str] = []
    if granted:
        reasons.append(
            f"a Vault token on {', '.join(granted)} holds {VAULT_REFUSING_CLASS}, under "
            "[security].enforcement = 'enforce'. Reduce the token's "
            f"policy to the grant docs/SECURITY.md prescribes, or set {VAULT_OVER_GRANT_OPT_OUT} "
            "= true to accept it (audited)"
        )
    if unjudged:
        reasons.append(
            f"the Vault privilege probe on {', '.join(unjudged)} failed for a reason that is not a "
            "network failure, a timeout or a 403, so the token was never judged, under "
            f"[security].enforcement = 'enforce'. {VAULT_OVER_GRANT_OPT_OUT} does not accept "
            f"this. Fix the cause: {_unexcused_causes(hops)}"
        )
    return "; and ".join(reasons)


def _unexcused_causes(hops: Iterable[HopPrivilege]) -> str:
    """Each hop's unexcused causes, for a line an operator acts on. A cause is a type name or the
    engine's own fixed words, never server text."""
    return "; ".join(f"{h.hop}: {', '.join(h.unexcused)}" for h in hops if h.unexcused)


# --- LDAP: the AD bind account ------------------------------------------------------------------

#: Well-known groups whose members administer the domain or its controllers, by fixed SID (the
#: MS-DTYP well-known SID list). A SID is language-neutral, so a localised group name cannot hide
#: one. Enterprise Domain Controllers is not BUILTIN, but its SID is fixed across every forest.
_ADMIN_WELL_KNOWN_SIDS: dict[str, str] = {
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
}
#: Relative ids of a domain's own administrative groups, read off ``S-1-5-21-a-b-c-<rid>``. Key
#: Admins and Enterprise Key Admins can write any account's key credentials; Group Policy Creator
#: Owners can author policy the domain applies; Domain Controllers holds replication rights.
#:
#: Kept apart from ``config/wiring.py``'s ``_WIN_ADMIN_RIDS`` on purpose: that set answers a
#: different question (may this owner write the config directory, which includes the built-in
#: Administrator ACCOUNT, RID 500), it is private, and it carries no group names to print.
_ADMIN_DOMAIN_RIDS: dict[int, str] = {
    498: "Enterprise Read-only Domain Controllers",
    512: "Domain Admins",
    516: "Domain Controllers",
    518: "Schema Admins",
    519: "Enterprise Admins",
    520: "Group Policy Creator Owners",
    521: "Read-only Domain Controllers",
    522: "Cloneable Domain Controllers",
    526: "Key Admins",
    527: "Enterprise Key Admins",
}
#: Administrative groups with NO fixed SID: DnsAdmins gets an ordinary RID when the DNS role is
#: installed, so it differs per domain. It is matched by name in the direct ``memberOf`` only; a
#: nested DnsAdmins membership is not seen, and the hop's detail says so.
_ADMIN_NAME_ONLY = ("DnsAdmins",)
#: Every administrative group by name, for the direct ``memberOf`` read. A localised directory
#: names the fixed-SID groups differently, which is why the SID read comes first.
_ADMIN_GROUP_NAMES: dict[str, str] = {
    name.lower(): name
    for name in (
        *_ADMIN_WELL_KNOWN_SIDS.values(),
        *_ADMIN_DOMAIN_RIDS.values(),
        *_ADMIN_NAME_ONLY,
    )
}

_LDAP_RIGHTS_NOT_READ = (
    "rights not read: Who am I proves identity, and the group read covers administrative groups "
    "only (DnsAdmins by direct membership only); delegated directory ACLs (what the account may "
    "change, and where) are not read. Attest them by hand in the directory"
)


def administrative_group(sid: str) -> str | None:
    """The administrative group ``sid`` names, or ``None``. A domain SID must have exactly the
    ``S-1-5-21-a-b-c-<rid>`` shape with an ASCII rid, as the config-directory check requires."""
    if sid in _ADMIN_WELL_KNOWN_SIDS:
        return _ADMIN_WELL_KNOWN_SIDS[sid]
    parts = sid.split("-")
    rid = parts[-1]
    if len(parts) == 8 and sid.startswith("S-1-5-21-") and rid.isascii() and rid.isdigit():
        return _ADMIN_DOMAIN_RIDS.get(int(rid))
    return None


def ldap_hop(settings: ServiceSettings, probe: Callable[[], BindAccountReading]) -> HopPrivilege:
    """Probe and judge the bind account, when AD is configured.

    Over-granted: any administrative group the check knows, by SID from ``tokenGroups`` (every
    nested and primary group), by the ``primaryGroupID``, or by name from the direct ``memberOf``.
    Once ``tokenGroups`` was read, a name counts only for a group with no fixed SID (DnsAdmins).
    Clean: Who am I named the bound identity and the transitive read found none of them, which is
    not a claim that the account holds no other powerful group. Unobservable: the bind or a read
    failed, a bound Who am I named no identity, or only the direct read was possible and it found
    none."""
    if not settings.auth.ad_enabled:
        return _not_configured("ldap", "[auth].ad_enabled is off")
    auth = settings.auth
    identity = f"bind DN {_quoted(auth.ad_bind_dn)} on {_quoted(auth.ad_server)}"
    minimal = (
        "read and search on the user and group search bases; no write, no administrative group"
    )
    reading = probe()
    transitive = bool(reading.group_sids)
    by_sid = {g for sid in reading.group_sids if (g := administrative_group(sid))}
    # The canonical spelling, never the directory's, so nothing remote reaches the output. With
    # tokenGroups read, a name match counts only for a group with no fixed SID (DnsAdmins): the SID
    # read already settled the rest, and an ordinary group that happens to be NAMED Administrators
    # in some OU must not read as the BUILTIN one.
    allowed = set(_ADMIN_NAME_ONLY) if transitive else set(_ADMIN_GROUP_NAMES.values())
    direct = {g for c in reading.member_of if (g := _ADMIN_GROUP_NAMES.get(c.lower())) in allowed}
    # The primary group is a RID, which no name can fake, so it counts on both paths: a tokenGroups
    # read that somehow lacks the primary group must not turn a Domain Admins primary into clean.
    primary = (
        {_ADMIN_DOMAIN_RIDS[r]} if (r := reading.primary_group_rid) in _ADMIN_DOMAIN_RIDS else set()
    )
    problems = [reading.problem] if reading.problem is not None else []
    if reading.bound and reading.authzid is None:
        problems.append(
            reading.whoami_error
            or "Who am I returned no identity, so the bound identity is not proven"
        )
    if reading.problem is None and not transitive:
        problems.append(
            "nested group membership not read: tokenGroups came back empty, so only the direct "
            "memberOf and primaryGroupID were read"
        )
    parts: list[str] = []
    if reading.authzid is not None:
        parts.append(f"Who am I: bound as {_quoted(reading.authzid)}")
    # Each group is labelled by the read that found it, so a direct-only find is not read as nested.
    found = [f"{g} (transitive, from tokenGroups)" for g in sorted(by_sid)]
    found += [f"{g} (direct memberOf)" for g in sorted(direct - by_sid)]
    found += [f"{g} (primary group)" for g in sorted(primary - by_sid - direct)]
    if found:
        state = HopState.OVER_GRANTED
        parts.insert(0, f"over-granted: member of {', '.join(found)}")
    elif problems:
        state = HopState.UNOBSERVABLE
    else:
        state = HopState.CLEAN
        parts.append("in none of the administrative groups the check knows (transitive read)")
    parts += [f"could not observe: {p}" for p in problems]
    parts.append(_LDAP_RIGHTS_NOT_READ)
    # As for a Vault hop: render_text escapes what the directory or ldap3 supplied.
    return HopPrivilege("ldap", state, identity, minimal, ". ".join(parts))


# --- the hops the engine cannot probe ---------------------------------------------------------

_NO_SMTP_PROBE = (
    "not probed: an SMTP relay reports nothing about an account's rights, so there is nothing to "
    "read. Attest the relay's send-as policy by hand"
)
_NO_IDP_PROBE = (
    "not probed: the engine has no read of the client registration at the identity provider. "
    "Attest the client's grants by hand in the IdP"
)


def _not_configured(hop: str, why: str) -> HopPrivilege:
    return HopPrivilege(hop, HopState.NOT_CONFIGURED, identity="", minimal="", detail=why)


def _smtp_hop(settings: ServiceSettings) -> HopPrivilege:
    alerts = settings.alerts
    if not (alerts.email_smtp_host and alerts.email_from):
        return _not_configured("smtp", "no alert SMTP relay is set")
    account = _quoted(alerts.email_username) if alerts.email_username else "no AUTH account"
    return HopPrivilege(
        "smtp",
        HopState.NOT_PROBED,
        f"{account} on {alerts.email_smtp_host}:{alerts.email_smtp_port}",
        f"send as {_quoted(alerts.email_from)} only; no mailbox read, no send-as for any other sender",
        _NO_SMTP_PROBE,
    )


def _idp_hop(settings: ServiceSettings) -> HopPrivilege:
    auth = settings.auth
    if not auth.oidc_enabled:
        return _not_configured("idp", "[auth].oidc_enabled is off")
    return HopPrivilege(
        "idp",
        HopState.NOT_PROBED,
        f"OIDC client {_quoted(auth.oidc_client_id)} at {_quoted(auth.oidc_issuer)}",
        f"a confidential client allowed the scopes {_quoted(' '.join(auth.oidc_scopes))} only; "
        "no "
        "directory or admin API permission",
        _NO_IDP_PROBE,
    )


def settings_hops(
    settings: ServiceSettings,
    *,
    vault_probe: Callable[[VaultConsumer], VaultTokenReading],
    ldap_probe: Callable[[], BindAccountReading],
) -> list[HopPrivilege]:
    """Every hop after the store, in a fixed order: the Vault tokens, LDAP, SMTP and the IdP.

    The probes are injected, so this module does no I/O of its own: each runs only for a hop the
    settings configure (:mod:`messagefoundry.privilege_probes` supplies the real ones, which make
    network calls)."""
    consumers = vault_consumers(settings)
    vault = (
        vault_hops(consumers, [vault_probe(c) for c in consumers])
        if consumers
        else [_not_configured("vault", "no Vault consumer is configured")]
    )
    return [*vault, ldap_hop(settings, ldap_probe), _smtp_hop(settings), _idp_hop(settings)]


# --- the verdict ------------------------------------------------------------------------------


def exit_code_for(hops: Iterable[HopPrivilege]) -> int:
    """Over-privilege wins over could-not-observe; hops with no probe never fail the run."""
    states = {h.state for h in hops}
    if HopState.OVER_GRANTED in states:
        return EXIT_OVER_PRIVILEGED
    if HopState.UNOBSERVABLE in states:
        return EXIT_UNOBSERVABLE
    return EXIT_CLEAN


def serve_verdict(
    report: StorePrivilegeReport,
    settings: ServiceSettings,
    hops: Iterable[HopPrivilege] = (),
) -> str:
    """What ``serve`` would do at startup with these observations under these settings (ADR 0199,
    ADR 0216).

    The decisions are the preflights' own -- :func:`~messagefoundry.store.privilege.preflight_outcome`
    for the store and :func:`vault_preflight_outcome` for each Vault hop -- so the read-out and the
    serve gates cannot disagree. The exit code does NOT follow them: an over-grant exits 3 whether or
    not serve would start, because the grant is still wider than the runbook's.

    The store finding and a Vault grant in the refusing class gate a start, and so does an unexcused
    Vault probe failure, but only one serve's own probe meets. A Vault finding that only warns, an
    accepted Vault over-grant, a Vault hop this run could not read, an unexcused failure this run
    met, and an LDAP over-grant are named after the verdict, so nobody reads one as a refusal or as
    a clean start."""
    hops = list(hops)
    security = settings.security
    enforcing = security.enforcement is SecurityEnforcement.ENFORCE
    accepting = security.allow_over_granted_vault_token
    vault: dict[PreflightOutcome, list[str]] = {}
    refused_hops: list[HopPrivilege] = []
    unread: list[str] = []
    partly: list[str] = []
    unjudged = [h for h in hops if h.hop.startswith("vault") and h.unexcused]
    for h in hops:
        if not h.hop.startswith("vault"):
            continue
        if h.state is HopState.UNOBSERVABLE:
            # Not "warns only": what this run could not read says nothing about the token serve
            # will read, which may be a different one (a scheduled task often lacks it).
            unread.append(h.hop)
            continue
        # The grants seen are judged here; an unexcused failure is named in a note instead, since
        # this run's environment may meet one serve's does not, such as an unset key name.
        judged = replace(h, unexcused=())
        if h.partial:
            partly.append(h.hop)
        outcome = vault_preflight_outcome(
            judged, enforcing=enforcing, over_grant_accepted=accepting
        )
        vault.setdefault(outcome, []).append(h.hop)
        if outcome is PreflightOutcome.REFUSE:
            refused_hops.append(judged)
    store_outcome, store = _store_verdict(report, settings)
    notes: list[str] = []
    why = vault_refusal_reason(refused_hops, over_grant_accepted=accepting)
    if refused_hops and store_outcome is PreflightOutcome.REFUSE:
        verdict = f"{store}; and {why}"
    elif refused_hops:
        verdict = f"would REFUSE to start: {why}"
        if store_outcome is not PreflightOutcome.CLEAN:
            # An accepted or warned store finding must not drop out of the line because a Vault
            # token refuses first.
            notes.append(f"the store alone {store}")
    else:
        verdict = store
    if accepted := vault.get(PreflightOutcome.ACCEPTED):
        notes.append(
            f"the over-grant on {', '.join(accepted)} is accepted by {VAULT_OVER_GRANT_OPT_OUT} "
            "(audited)"
        )
    if warned := vault.get(PreflightOutcome.WARN):
        notes.append(f"{', '.join(warned)} warns only; it does not refuse a start")
    if partly:
        # Judged on part of its token: what was not read may hold a grant that refuses (vault
        # BACKLOG #4851), so the verdict covers only what was read.
        notes.append(
            f"part of the token on {', '.join(partly)} could not be read here, so the verdict on "
            "it covers only what was read"
        )
    if unread:
        notes.append(
            f"{', '.join(unread)} could not be read here, so this line cannot say what serve "
            "would do with it; serve reads the token again at start"
        )
    if unjudged:
        serve_does = (
            f"refuses to start, whatever {VAULT_OVER_GRANT_OPT_OUT} says," if enforcing else "warns"
        )
        notes.append(
            "the probe failed here for a reason that is not a network failure, a timeout or a "
            f"403 ({_unexcused_causes(unjudged)}); serve {serve_does} if its own probe meets the "
            "same failure"
        )
    ungated = [
        h.hop
        for h in hops
        if h.hop != "store" and not h.hop.startswith("vault") and h.state is HopState.OVER_GRANTED
    ]
    if ungated:
        notes.append(
            f"the over-grant on {', '.join(ungated)} is reported only; it does not gate a start"
        )
    return verdict + "".join(f" ({n})" for n in notes)


def _store_verdict(
    report: StorePrivilegeReport, settings: ServiceSettings
) -> tuple[PreflightOutcome, str]:
    enforcing = settings.security.enforcement is SecurityEnforcement.ENFORCE
    rlp = settings.store.require_least_privilege
    outcome = preflight_outcome(
        report,
        require_least_privilege=rlp,
        enforcing=enforcing,
        over_grant_accepted=settings.security.allow_over_granted_store_principal,
    )
    if outcome is PreflightOutcome.REFUSE:
        text = f"would REFUSE to start: {refusal_reason(require_least_privilege=rlp)}"
    elif outcome is PreflightOutcome.ACCEPTED:
        text = f"would start: the over-grant is accepted by {OVER_GRANT_OPT_OUT} (audited)"
    elif outcome is PreflightOutcome.WARN:
        why = "the probe could not observe the principal" if enforcing else "enforcement is 'warn'"
        text = f"would start with a warning ({why})"
    else:
        text = "would start: the store probe found nothing to refuse"
    return outcome, text


def render_text(hops: Iterable[HopPrivilege]) -> list[str]:
    """Operator-readable lines, one block per hop, each through the shared terminal rule.

    Every hop line is escaped here, by
    :func:`~messagefoundry.terminal_text.escape_for_terminal` with ``single_line`` and
    ``keep_printable_unicode`` (BACKLOG #2891): a hop's detail, the store summary's server-supplied
    role names and the configured identity alike. A character in ``CONTROL_CATEGORIES`` that a
    server or config chose prints as a visible escape, the line stays one line, and the engine's
    own em dash prints as one. The command's ``serve:`` line is printed outside this function. The
    judging functions keep the raw text, so ``--json`` carries the values themselves, as the
    toolkit's JSON does: a consumer that prints a decoded value owns that escape."""
    lines: list[str] = []
    for h in hops:
        lines.append(f"{h.hop}: {_LOUD_LABEL.get(h.state, h.state.value.replace('_', ' '))}")
        if h.identity:
            lines.append(f"  identity: {h.identity}")
        if h.minimal:
            lines.append(f"  minimal:  {h.minimal}")
        lines.append(f"  {h.detail}")
    return [
        escape_for_terminal(line, single_line=True, keep_printable_unicode=True) for line in lines
    ]
