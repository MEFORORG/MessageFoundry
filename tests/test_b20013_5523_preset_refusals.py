# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5523: the preset-criteria pieces that sit outside the layered-search route tests.

Item 1's write contract (every API write carries ``target`` and ``limit``), the Vault Transit key
id on a refused decrypt (items 6 and 15), and the preset decrypt running off the event loop under
Transit (items 5 and 19, met by BACKLOG #3929). Synthetic data only."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.api.models import SearchPresetCriteria
from messagefoundry.store.cell_tag import PRESET_CRITERIA_KEYS, require_preset_criteria

_KEY = "mefor-store"


def test_every_api_write_dumps_the_keys_the_store_requires() -> None:
    """Item 1 rests on this: ``create_search_preset`` stores ``criteria.model_dump_json()``, and the
    store refuses criteria that lack a key :data:`PRESET_CRITERIA_KEYS` names. A model change that
    dropped a default, or a dump that excluded defaults, would make the store refuse real presets,
    so the two are pinned together. Control: the smallest request still names both."""
    dumped = json.loads(SearchPresetCriteria().model_dump_json())
    assert set(PRESET_CRITERIA_KEYS) <= set(dumped)
    require_preset_criteria(SearchPresetCriteria(content="SYNTH").model_dump_json())


@pytest.mark.parametrize(
    ("ciphertext", "expected"),
    [
        ("vault:v3:AAAA", f"{_KEY}:vault:v3"),
        ("vault:v1234567890:AAAA", f"{_KEY}:vault:v1234567890"),
        ("vault:v12345678901:AAAA", None),
        ("vault:v03:AAAA", None),
        ("vault:v:AAAA", None),
        ("vault:vx:AAAA", None),
        ("vault:v٣:AAAA", None),  # a non-ASCII digit
        ("vault:v3", None),
        ("other:v3:AAAA", None),
    ],
)
def test_a_transit_key_id_is_read_only_from_a_well_formed_version(
    ciphertext: str, expected: str | None
) -> None:
    pytest.importorskip("hvac", reason="the Transit cipher needs the [vault] extra")
    from messagefoundry.store.crypto_transit import _ciphertext_key_id

    assert _ciphertext_key_id(_KEY, ciphertext) == expected


def test_a_refused_transit_decrypt_names_the_key_and_version() -> None:
    """Items 6 and 15: a Transit refusal reached the route as a bare class name. Its error now
    carries the key name and the ``vault:v<N>`` version the value names, never ciphertext."""
    pytest.importorskip("hvac", reason="the Transit cipher needs the [vault] extra")
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.crypto_transit import TransitCipher
    from tests.test_crypto_transit import _FakeClient, _FakeTransit

    class _Refusing(_FakeTransit):
        def decrypt_data(self, **_: Any) -> dict[str, Any]:
            raise RuntimeError("transit refused: DOE^JANE")

    cipher = TransitCipher(_FakeClient(_Refusing()), _KEY)
    with pytest.raises(CipherError) as refused:
        cipher.decrypt("mfenc:v3:vault:v7:QUFBQQ==")
    assert refused.value.key_id == f"{_KEY}:vault:v7"
    assert "DOE" not in str(refused.value.key_id)


async def test_a_preset_recall_under_transit_decrypts_off_the_loop(tmp_path: Path) -> None:
    """Items 5 and 19: met by BACKLOG #3929 (engine PR 3156), which routes the stores' cell decrypts
    and audit MACs through ``cipher_call``. ``tests/test_store_transit_off_loop.py`` covers a message
    read and an audit append; this pins the preset read the layered search makes, and an append
    of its audit action. The route's refusal path itself is not run here."""
    pytest.importorskip("hvac", reason="the Transit cipher needs the [vault] extra")
    from messagefoundry.store.crypto_transit import TransitCipher
    from messagefoundry.store.store import MessageStore
    from tests.test_crypto_transit import _FakeClient, _FakeTransit

    class _Recording(_FakeTransit):
        def __init__(self) -> None:
            super().__init__()
            self.threads: list[int] = []

        def decrypt_data(self, **kw: Any) -> dict[str, Any]:
            self.threads.append(threading.get_ident())
            return super().decrypt_data(**kw)

        def generate_hmac(self, **kw: Any) -> dict[str, Any]:
            self.threads.append(threading.get_ident())
            return super().generate_hmac(**kw)

    transit = _Recording()
    cipher = TransitCipher(_FakeClient(transit), _KEY)
    store = await MessageStore.open(
        tmp_path / "t.db", cipher=cipher, audit_mac_fn=cipher.audit_mac_fn()
    )
    try:
        criteria = json.dumps({"content": "SYNTH", "target": "both", "limit": 50})
        await store.upsert_search_preset(
            preset_id="p1", owner_user_id="u1", name="n", criteria=criteria
        )
        transit.threads.clear()
        loop_thread = threading.get_ident()
        got = await store.get_search_preset(preset_id="p1", owner_user_id="u1")
        assert got is not None and got["criteria"] == criteria
        await store.record_audit("preset.layered_search", actor="t", detail="{}")
        assert transit.threads, "the recall made no Transit call, so this measured nothing"
        assert loop_thread not in transit.threads
    finally:
        await store.close()
