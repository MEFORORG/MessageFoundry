# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 11.1.2 / 11.1.4 §4 truth-guard: the key-management & cryptographic inventory in
``docs/ASVS-L2-PHASE0-CHANGES.md`` §4 must stay TRUE and complete.

Sibling of ``tests/test_secret_rotation_inventory.py`` (13.1.4) and
``scripts/security/crypto_inventory_check.py`` (11.1.3). Those two guard the *rotation schedule* and the
*crypto call-site inventory*; this one guards the **cipher/key-material inventory truth** the 11.1.2 /
11.1.4 remediation established, so it cannot silently rot back:

* **Every ``[store].cipher_provider`` value is documented.** The values ``build_store_cipher`` accepts
  (discovered from ``store/base.py``) must each have a §4 asset row — a new cipher provider trips the
  gate until it is documented. The store-cipher **seam module** for each provider (``store/crypto.py``
  for ``aesgcm``, ``store/crypto_transit.py`` for ``vault_transit``) must be cited too.
* **The INVENTORY store-cipher-seam group is documented.** Every ``store/crypto*`` module the ASVS
  11.1.3 scanner inventories must be cited by path in §4 (the crypto seam that performs at-rest crypto
  with zero stdlib-crypto imports is invisible to the un-widened scanner, so the doc is its backstop).
* **The OIDC verification/trust material is documented** (ADR 0142) — the JWKS verifying keys and the
  pinned TLS trust anchor.
* **The retired false claims cannot reappear** — the "keyless identity (plaintext) by default" cipher
  claim (false since ADR 0148), the "no classical-public-key data at rest" PQC claim (false given
  the WebAuthn COSE + OIDC RP keys), and the "default keyless posture" audit-chain claim (false
  because ``serve`` refuses to start with no store key).
* **The in-process at-rest cipher row states the keyless gate the code has** (BACKLOG #5270): §4
  uses neither of two words of the retired data-class rule and names no config key the loader
  refuses; the row names each setting that decides a keyless start and only keys a settings model
  has; the gate functions it cites exist; and the rule it states (refused by default, the
  ``[security]`` opt-out, the strict acknowledgment under enforce, ``[store].require_encryption``
  winning, the ``[store]`` spelling refused) is read back from ``_keyless_store_gate`` and the loader.
* **Every migration row keeps a dated milestone + a named owner** (11.1.4), and the section states a
  review cadence tied to this guard.

PHI-free: it reads only doc prose and code *names/paths*, never a secret value.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from messagefoundry.config.settings import ServiceSettings

_ROOT = Path(__file__).resolve().parent.parent
_PKG = _ROOT / "messagefoundry"
_DOC = _ROOT / "docs" / "ASVS-L2-PHASE0-CHANGES.md"
_CRYPTO_GATE = _ROOT / "scripts" / "security" / "crypto_inventory_check.py"


def _load_crypto_gate_inventory() -> dict[str, frozenset[str]]:
    """Load ``INVENTORY`` from the ASVS 11.1.3 crypto-gate script by file path.

    ``scripts/`` is not an importable package (the gate is otherwise run as a subprocess — see
    ``test_security_static.py``), so load the module standalone. It imports only stdlib and its
    ``__main__`` guard keeps ``main()`` from running on import."""
    spec = importlib.util.spec_from_file_location("_crypto_inventory_check_doc", _CRYPTO_GATE)
    assert spec is not None and spec.loader is not None, f"cannot load {_CRYPTO_GATE}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    inventory: dict[str, frozenset[str]] = module.INVENTORY
    return inventory


# §4 is sliced by these exact headings; the check fails loudly if the section is restructured away.
_SECTION4_START = "## 4. Key-management & cryptographic inventory"
_SECTION4_END = "## 5. Communications inventory"

# The migration subsection (11.1.4) lives at the tail of §4.
_MIGRATION_START = "### Cryptographic migration & agility"

# The exact false claims 11.1.2 / 11.1.4 deleted. If any literal reappears anywhere in §4 the cell
# has regressed. (All are substrings, not tokens — they are whole false phrases.)
_RETIRED_CLAIMS = (
    "keyless identity (plaintext) by default",  # the false at-rest cipher default (ADR 0148 refutes it)
    "no classical-public-key data at rest",  # the false PQC posture (WebAuthn COSE + OIDC RP refute it)
    # The false audit-chain default (BACKLOG #282). The shipped default refuses to `serve` with no
    # store key; the §4 "Audit chain" row is the source of record for when a chain is keyed.
    "default keyless posture",
)

# Other files that carried the "default keyless posture" wording before BACKLOG #282 removed it.
_KEYLESS_DEFAULT_SITES = (
    _ROOT / "docs" / "PHI.md",
    _PKG / "store" / "audit_tee.py",
)


def _section4() -> str:
    text = _DOC.read_text(encoding="utf-8")
    start = text.find(_SECTION4_START)
    end = text.find(_SECTION4_END)
    assert start != -1, f"§4 heading {_SECTION4_START!r} missing from {_DOC.name}"
    assert end != -1 and end > start, (
        f"§5 heading {_SECTION4_END!r} missing/misordered in {_DOC.name}"
    )
    return text[start:end]


def _migration_subsection() -> str:
    section = _section4()
    start = section.find(_MIGRATION_START)
    assert start != -1, f"migration heading {_MIGRATION_START!r} missing from §4 of {_DOC.name}"
    return section[start:]


def _accepted_cipher_providers() -> set[str]:
    """The ``[store].cipher_provider`` values ``build_store_cipher`` accepts, discovered from source.

    Tied to the code (not a hand-list) so a NEW provider added to ``store/base.py`` without a §4 row
    fails this guard. ``build_store_cipher`` dispatches on string-literal comparisons
    (``settings.cipher_provider == "vault_transit"`` / ``!= "aesgcm"``); we harvest those literals.

    From the AST, not a regex over the text (BACKLOG #1818): a comment quoting a comparison kept the
    liveness receipt below green after the real dispatch had moved."""
    tree = ast.parse((_PKG / "store" / "base.py").read_text(encoding="utf-8"))
    providers = {
        right.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Compare)
        and isinstance(node.left, ast.Attribute)
        and node.left.attr == "cipher_provider"
        for op, right in zip(node.ops, node.comparators, strict=True)
        if isinstance(op, ast.Eq | ast.NotEq)
        and isinstance(right, ast.Constant)
        and isinstance(right.value, str)
    }
    assert providers, "no [store].cipher_provider literals found in store/base.py — parse drifted"
    return providers


def _missing_from_section(tokens: set[str], section: str) -> list[str]:
    """Tokens that do not appear (substring) in ``section`` — the reusable drift check."""
    return sorted(t for t in tokens if t not in section)


def test_every_cipher_provider_value_is_documented() -> None:
    section = _section4()
    providers = _accepted_cipher_providers()
    missing = _missing_from_section(providers, section)
    assert not missing, (
        "[store].cipher_provider value(s) accepted by store/base.py but not documented in "
        f"docs/ASVS-L2-PHASE0-CHANGES.md §4: {missing}"
    )


def test_cipher_provider_constant_matches_the_documented_value() -> None:
    # Rename guard: the vault_transit provider constant must stay the value the doc + base.py use, so a
    # rename of PROVIDER_NAME cannot silently orphan the §4 row. Imported locally so an import hiccup is
    # contained to this one test.
    from messagefoundry.store.crypto_transit import PROVIDER_NAME

    assert PROVIDER_NAME == "vault_transit"
    assert PROVIDER_NAME in _accepted_cipher_providers()


def test_cipher_provider_seam_modules_are_cited() -> None:
    # Each accepted cipher provider's implementing seam module must be cited by path in §4.
    section = _section4()
    seam_by_provider = {
        "aesgcm": "store/crypto.py",
        "vault_transit": "store/crypto_transit.py",
    }
    # Every accepted provider must have a known seam mapping (a new provider forces a mapping + a row).
    unmapped = sorted(_accepted_cipher_providers() - set(seam_by_provider))
    assert not unmapped, f"cipher provider(s) with no seam-module mapping in this test: {unmapped}"
    missing = sorted(p for p, mod in seam_by_provider.items() if mod not in section)
    assert not missing, f"cipher-provider seam module(s) not cited in §4: {missing}"


def test_inventory_store_cipher_seam_group_is_documented() -> None:
    # The "INVENTORY module group" tie: every store-cipher seam the ASVS 11.1.3 scanner inventories
    # (store/crypto*) must be cited by path in §4. store/crypto_transit.py imports none of the six stdlib
    # crypto modules, so the un-widened scanner cannot see it — the doc is its sole inventory anchor,
    # which is exactly why this guard exists. Green now (store/crypto.py) and after 11.1.3 widens the
    # scanner to add store/crypto_transit.py (already documented here).
    inventory = _load_crypto_gate_inventory()

    section = _section4()
    seam_group = {p for p in inventory if p.startswith("messagefoundry/store/crypto")}
    # store/crypto.py is always inventoried; be resilient if a refactor renames it away.
    seam_group.add("messagefoundry/store/crypto.py")
    missing = sorted(p for p in seam_group if p.removeprefix("messagefoundry/") not in section)
    assert not missing, (
        "store-cipher seam module(s) in crypto_inventory_check.INVENTORY not cited in §4 "
        f"(add a §4 row): {missing}"
    )


def test_oidc_verification_material_is_documented() -> None:
    section = _section4()
    required = {"auth/oidc/jwks.py", "oidc_tls_ca_cert_file"}
    missing = _missing_from_section(required, section)
    assert not missing, (
        f"OIDC (ADR 0142) verification/trust material not documented in §4: {missing}"
    )


def test_retired_false_claims_are_absent() -> None:
    section = _section4()
    present = [claim for claim in _RETIRED_CLAIMS if claim.casefold() in section.casefold()]
    assert not present, (
        "a retired FALSE cryptographic-inventory claim reappeared in §4 of "
        f"docs/ASVS-L2-PHASE0-CHANGES.md: {present}"
    )


def test_default_keyless_claim_is_absent_from_its_other_sites() -> None:
    # Case-folded, because one site spelled it "DEFAULT keyless posture". Whitespace is collapsed,
    # because both sites are hard-wrapped prose and a reflow can split the phrase across lines.
    needle = "default keyless posture"
    present = [
        path.relative_to(_ROOT).as_posix()
        for path in _KEYLESS_DEFAULT_SITES
        if needle in " ".join(path.read_text(encoding="utf-8").split()).casefold()
    ]
    assert not present, f"the false 'default keyless posture' wording reappeared in: {present}"


def _migration_data_rows() -> list[list[str]]:
    """The migration table's data rows as cell lists (header + separator dropped)."""
    rows: list[list[str]] = []
    for line in _migration_subsection().splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 4:
            continue
        if cells[0] in {"Crypto surface", ""} or set(cells[0]) <= {"-", ":"}:
            continue  # header row / --- separator
        rows.append(cells)
    return rows


def test_every_migration_row_has_a_dated_milestone_and_owner() -> None:
    rows = _migration_data_rows()
    # The pre-existing four plus the five new (at-rest aesgcm, vault_transit, password, hashing/signing,
    # TLS, WebAuthn, OIDC, JWS, DIRECT) — a table that collapsed would fail this floor.
    assert len(rows) >= 9, f"expected >=9 migration rows, found {len(rows)}"
    ownerless: list[str] = []
    undated: list[str] = []
    for cells in rows:
        surface, _mechanism, milestone, owner = cells[0], cells[1], cells[2], cells[3]
        if not owner:
            ownerless.append(surface)
        if not re.search(r"20\d\d", milestone):  # a dated milestone (a year)
            undated.append(surface)
    assert not ownerless, f"migration row(s) with NO named owner (ASVS 11.1.4): {ownerless}"
    assert not undated, f"migration row(s) with NO dated milestone (ASVS 11.1.4): {undated}"


def test_review_cadence_ties_to_this_guard() -> None:
    section = _section4()
    assert "Review cadence" in section, "§4 migration section states no review cadence"
    assert "test_crypto_inventory_doc.py" in section, (
        "§4 review cadence must name this drift-guard (tests/test_crypto_inventory_doc.py) so the "
        "section cannot silently rot"
    )


# The in-process at-rest cipher row states when a keyless start is refused (BACKLOG #5270). It used to
# key that rule on every built-in environment deriving a PHI data class, to say a non-PHI instance ran
# the plaintext cipher with no opt-out, and to name the opt-out by its `[store]` spelling. The data
# class is gone (BACKLOG #1279, ADR 0186) and that spelling is refused at load (ADR 0118).
_AT_REST_ROW_PREFIX = "| Store-at-rest cipher — in-process"

# Three phrasings the retired rule's text used that §4 does not otherwise use, matched case-folded over
# all of §4. This catches those spellings only, not every restatement of the rule. If an accurate new
# sentence needs one of them, narrow the match rather than reword true prose. "synthetic instance" is
# the TOTP row's old wording; a bare "synthetic" would match true prose, at least ADR 0186's title.
_RETIRED_DATA_CLASS_WORDS = ("data_class", "non-phi", "synthetic instance")

# The false phrasings the at-rest row carried before BACKLOG #5270, the TOTP row's sentence on the
# same rule, and two planted variants: the opt-out's refused environment spelling and a key no settings
# model has. The negative control below feeds each back through the checker, so every arm of the guard
# is shown to fire.
_RETIRED_AT_REST_TEXT = (
    "An unkeyed synthetic instance runs the identity cipher, so there it is plaintext.",
    "every built-in environment (`dev`/`staging`/`prod`) derives `data_class=phi`",
    "The identity/plaintext cipher runs only on a **synthetic / non-PHI** instance",
    "via the loud, audited `[store].allow_unencrypted_phi` opt-out",
    "set `MEFOR_STORE_ALLOW_UNENCRYPTED_PHI=true`",
    "set `[security].allow_unencrypted_ph = true`",
)

# The settings the row names as deciding a keyless start: the two [security] switches the loader folds
# into the opt-out the gate reads, the enforcement level and its second acknowledgment, and the store
# setting that wins over the opt-out. Matched with a trailing word boundary, because
# `[security].allow_unencrypted_phi` is a prefix of the strict-acknowledgment key.
_AT_REST_SWITCHES = (
    "[security].allow_unencrypted_phi",
    "[security].encrypt_stored_data",
    "[security].enforcement",
    "[security].allow_unencrypted_phi_under_strict_enforcement",
    "[store].require_encryption",
)

# The gate functions the row cites, by the module that must still define each at module level.
_AT_REST_GATE_SYMBOLS = (
    ("_keyless_store_gate", "messagefoundry.__main__"),
    ("keyless_opt_out_refusal", "messagefoundry.config.settings"),
)

_DOTTED_KEY = re.compile(r"\[([a-z_]+)\]\.([a-z_]+)")


def _names(text: str, spelling: str) -> bool:
    """Does ``text`` name ``spelling`` whole, not as the prefix of a longer key?"""
    return re.search(re.escape(spelling) + r"(?![A-Za-z0-9_])", text) is not None


def _at_rest_cipher_row() -> str:
    rows = [line for line in _section4().splitlines() if line.startswith(_AT_REST_ROW_PREFIX)]
    assert len(rows) == 1, f"expected one {_AT_REST_ROW_PREFIX!r} row in §4, found {len(rows)}"
    return rows[0]


def _retired_data_class_claims(text: str) -> list[str]:
    """The retired data-class words in ``text``, and the keys in it the loader refuses.

    The refused keys are read from the loader's own tables, in both spellings it refuses: the dotted
    ``[section].key`` and the ``MEFOR_<SECTION>_<KEY>`` environment variable."""
    from messagefoundry.config.settings import _RELOCATED_TO_SECURITY, _REMOVED_KEYS

    folded = text.casefold()
    found = [word for word in _RETIRED_DATA_CLASS_WORDS if word in folded]
    for section, key in sorted(set(_RELOCATED_TO_SECURITY) | set(_REMOVED_KEYS)):
        for spelling in (f"[{section}].{key}", f"MEFOR_{section.upper()}_{key.upper()}"):
            if _names(text, spelling):
                found.append(spelling)
    return found


def _unknown_keys(text: str) -> list[str]:
    """The ``[section].key`` names in ``text`` that no ``ServiceSettings`` section model has."""
    from messagefoundry.config.settings import ServiceSettings

    unknown: set[str] = set()
    for section, key in _DOTTED_KEY.findall(text):
        field = ServiceSettings.model_fields.get(section)
        fields = getattr(field.annotation if field is not None else None, "model_fields", {})
        if key not in fields:
            unknown.add(f"[{section}].{key}")
    return sorted(unknown)


def _missing_switches(row: str) -> list[str]:
    return [switch for switch in _AT_REST_SWITCHES if not _names(row, switch)]


def test_section4_uses_no_retired_data_class_word_or_refused_key() -> None:
    # BACKLOG #5270: the keyless gate reads no data class, and the opt-out is set in [security] only.
    present = _retired_data_class_claims(_section4())
    assert not present, (
        "§4 of docs/ASVS-L2-PHASE0-CHANGES.md uses a word of the retired data-class rule or names a "
        f"config key the loader refuses: {present}"
    )


def test_at_rest_cipher_row_names_only_real_keys_and_every_switch() -> None:
    row = _at_rest_cipher_row()
    unknown = _unknown_keys(row)
    assert not unknown, (
        f"the at-rest cipher row names a config key no settings model has: {unknown}"
    )
    missing = _missing_switches(row)
    assert not missing, f"the at-rest cipher row no longer names the setting(s) {missing}"


def test_at_rest_cipher_row_cites_gate_symbols_that_exist() -> None:
    # Rename guard: the row points readers at these two functions as the gate.
    import importlib

    row = _at_rest_cipher_row()
    for name, module in _AT_REST_GATE_SYMBOLS:
        assert f"`{name}`" in row, f"the at-rest cipher row no longer cites `{name}`"
        assert callable(getattr(importlib.import_module(module), name, None)), (
            f"the at-rest cipher row cites `{name}`, which {module} no longer defines"
        )


def _load(tmp_path: Path, toml: str) -> ServiceSettings:
    from messagefoundry.config.settings import load_settings

    path = tmp_path / "messagefoundry.toml"
    path.write_text(toml, encoding="utf-8")
    return load_settings(config_path=path, environ={}, default_file=False)


def test_the_keyless_rule_the_row_states_holds_in_code(tmp_path: Path) -> None:
    # The row's behavioural claims, read from the gate `serve` calls: keyless is refused by default,
    # enforce is the shipped default and then needs the second acknowledgment, either [security]
    # switch opts out, [store].require_encryption wins over the opt-out, and the [store] spelling of
    # the opt-out is refused at load. No key is configured in any of these (environ is empty).
    from messagefoundry.__main__ import _keyless_store_gate
    from messagefoundry.config.settings import (
        KEYLESS_REFUSED_BY_NO_OPT_OUT,
        KEYLESS_REFUSED_BY_NO_STRICT_ACK,
        KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION,
        SecurityEnforcement,
    )

    default = _load(tmp_path, "")
    assert default.security.enforcement is SecurityEnforcement.ENFORCE
    assert _keyless_store_gate(default) == KEYLESS_REFUSED_BY_NO_OPT_OUT
    for switch in ("allow_unencrypted_phi = true", "encrypt_stored_data = false"):
        assert _keyless_store_gate(_load(tmp_path, f"[security]\n{switch}\n")) == (
            KEYLESS_REFUSED_BY_NO_STRICT_ACK
        ), switch
        acked = f"[security]\n{switch}\nallow_unencrypted_phi_under_strict_enforcement = true\n"
        assert _keyless_store_gate(_load(tmp_path, acked)) is None, switch
        forced = f"{acked}[store]\nrequire_encryption = true\n"
        assert _keyless_store_gate(_load(tmp_path, forced)) == (
            KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION
        ), switch
    with pytest.raises(ValueError, match=r"\[store\]\.allow_unencrypted_phi moved to \[security\]"):
        _load(tmp_path, "[store]\nallow_unencrypted_phi = true\n")


def test_at_rest_guard_fires_on_the_text_it_replaced() -> None:
    # Negative control: each retired or planted phrasing, fed back in, is caught.
    for old in _RETIRED_AT_REST_TEXT:
        assert _retired_data_class_claims(old) or _unknown_keys(old), (
            f"the at-rest guard misses the retired text {old!r}"
        )
    # A row naming only the strict-acknowledgment key does not name the opt-out it extends.
    only_strict = "`[security].allow_unencrypted_phi_under_strict_enforcement = true`"
    assert "[security].allow_unencrypted_phi" in _missing_switches(only_strict)


def test_guard_detects_a_removed_provider_row() -> None:
    # The guard must actually catch a dropped provider row (mirrors
    # test_secret_rotation_inventory.test_scanner_flags_a_planted_secret) — a real regression can't pass
    # silently.
    providers = _accepted_cipher_providers()
    fake_section = "only aesgcm is mentioned here"
    missing = _missing_from_section(providers, fake_section)
    assert "vault_transit" in missing
