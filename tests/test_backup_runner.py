# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The DR BackupRunner (ADR 0049, #60): the scheduled/on-demand pass snapshots a live store read-only
(never mutating a staged-queue row — AC-2), encrypts to a verified .mfbak archive + audits PHI-free
(AC-1), prunes keep-N excluding a verify-failed archive (AC-6), is config-only on a server-DB store
(AC-7), alerts + preserves the prior archive on failure (AC-9/AC-10), and is leader-gated (AC-12).
The dr_backup audit row is asserted on the SQLite store (the parity quartet runs the maintainer's
multi-backend suite)."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import shutil
import sys
import tarfile
import time
from collections import namedtuple
from pathlib import Path

import pytest

from messagefoundry.config.settings import BackupSettings, StoreSettings
from messagefoundry.pipeline.cluster import NullCoordinator
from messagefoundry.pipeline.dr_backup import BackupError, BackupResult, BackupRunner, _day_key
from messagefoundry.store import MessageStore
from messagefoundry.store.backup_codec import decrypt_stream, encrypt_stream, key_fingerprint
from messagefoundry.store.crypto import generate_key, make_cipher
from tests.test_config_fingerprint import _unlistable

# --- fakes -------------------------------------------------------------------


class _RecordingAlertSink:
    """Captures backup_failed (+ storage_threshold) calls; satisfies the AlertSink contract loosely."""

    def __init__(self) -> None:
        self.backup_failures: list[tuple[str, str, str | None]] = []
        self.storage_alerts: list[str] = []

    def backup_failed(self, name: str, *, kind: str, detail: str | None = None) -> None:
        self.backup_failures.append((name, kind, detail))

    def storage_threshold(self, path: str, *, size_bytes: int, limit_bytes: int) -> None:
        self.storage_alerts.append(path)

    def __getattr__(self, _name: str):  # any other alert method is a no-op in these tests
        return lambda *a, **k: None


class _FollowerCoordinator(NullCoordinator):
    """A coordinator that never leads (for the AC-12 leader-gating test)."""

    def __init__(self) -> None:
        super().__init__("follower")

    def is_leader(self) -> bool:
        return False


# --- fixtures / helpers ------------------------------------------------------


@pytest.fixture
def key_b64() -> str:
    return generate_key()


async def _store_with_rows(path: Path, key_b64: str | None) -> MessageStore:
    cipher = make_cipher(key_b64) if key_b64 else None
    store = await MessageStore.open(path, cipher=cipher)
    await store.enqueue_message(
        channel_id="c1",
        raw="MSH|^~\\&|raw-body",
        deliveries=[("d1", "OUT|delivered-body")],
        control_id="CID-1",
        message_type="ADT^A01",
        summary="MRN001 DOE^JOHN",
        now=1.0,
    )
    return store


def _settings(dest: Path, key_b64: str | None, **over: object) -> BackupSettings:
    base: dict[str, object] = {"enabled": True, "destination": str(dest)}
    base.update(over)
    return BackupSettings.model_validate(base)


def _store_settings(path: Path, key_b64: str | None) -> StoreSettings:
    return StoreSettings(path=str(path), encryption_key=key_b64)


# --- AC-1 + AC-2: verify + audit + consistent, non-mutating snapshot ---------


async def test_scheduled_backup_verifies_and_audits(tmp_path, key_b64) -> None:
    dest = tmp_path / "backups"
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        instance="dev",
    )
    result = await runner.run_once(now=1000.0)
    assert result is not None
    assert Path(result.archive_path).exists()
    assert result.encrypted is True
    assert result.verify is not None and result.verify.status == "PASS"
    assert result.verify.integrity_ok is True

    # AC-1: exactly one dr_backup audit row whose detail is metadata-only (no message body, no key bytes).
    rows = await store.list_audit(limit=10)
    backup_rows = [r for r in rows if r["action"] == "dr_backup"]
    assert len(backup_rows) == 1
    detail = json.loads(backup_rows[0]["detail"])
    assert detail["verify"] == "PASS"
    import base64

    assert detail["key_id"] == key_fingerprint(base64.b64decode(key_b64))
    # PHI-free: the detail carries metadata only — never a message body / raw HL7 / key bytes.
    blob = json.dumps(detail)
    assert "raw-body" not in blob and "DOE^JOHN" not in blob and key_b64 not in blob
    await store.close()


@pytest.mark.parametrize("snapshot_method", ["vacuum_into", "online_backup"])
async def test_snapshot_is_consistent_and_nonmutating(tmp_path, key_b64, snapshot_method) -> None:
    # AC-2: the snapshot is a point-in-time consistent copy that never claims/mutates a staged-queue row.
    # Both mechanisms are exercised: vacuum_into (default) AND online_backup (the low-contention path
    # operators pick for a large/busy store — the store where a snapshot bug matters most).
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    before = await store.stats()
    before_pipeline = await store.in_pipeline_depth()
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, snapshot_method=snapshot_method),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    result = await runner.run_once(now=1000.0)
    assert result is not None and result.verify is not None
    assert result.verify.status == "PASS"
    assert result.snapshot_method == snapshot_method  # the chosen mechanism actually ran
    # The live queue is untouched (no claim/mutate/reset/complete) and integrity holds in the snapshot.
    assert await store.stats() == before
    assert await store.in_pipeline_depth() == before_pipeline
    assert (
        result.row_counts["queue"] >= 1
    )  # the snapshot captured the in-flight row, wholly present
    await store.close()


# --- AC-3/AC-4: encryption + fail-closed no-key PHI --------------------------


async def test_archive_encrypted_under_store_dek(tmp_path, key_b64) -> None:
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    result = await runner.run_once(now=1.0)
    assert result is not None and result.key_id is not None
    # The manifest inside the archive records the DEK fingerprint, never key bytes.
    import base64

    key = base64.b64decode(key_b64)
    with open(result.archive_path, "rb") as src:
        tar_bytes = _decrypt_to_bytes(src, key)
    manifest = _manifest_from_tar_bytes(tar_bytes)
    assert manifest["key_id"] == key_fingerprint(key)
    assert key_b64 not in json.dumps(manifest)  # no key bytes leaked into the manifest
    await store.close()


async def test_refuses_unencrypted_phi_backup(tmp_path) -> None:
    # AC-4: no key + allow_unencrypted=false → refuse to write a cleartext archive (fail-closed).
    store = await _store_with_rows(tmp_path / "msg.db", None)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", None, allow_unencrypted=False),
        store_settings=_store_settings(tmp_path / "msg.db", None),
        config_dir=None,
    )
    with pytest.raises(BackupError) as exc:
        await runner.run_once(now=1.0)
    assert exc.value.kind == "encrypt"
    # A dr_backup ERROR row was recorded for the refusal.
    rows = await store.list_audit(limit=5)
    assert any(r["action"] == "dr_backup" for r in rows)
    await store.close()


async def test_allow_unencrypted_writes_plaintext_for_a_no_key_box(tmp_path) -> None:
    store = await _store_with_rows(tmp_path / "msg.db", None)
    dest = tmp_path / "b"
    runner = BackupRunner(
        store,
        _settings(dest, None, allow_unencrypted=True),
        store_settings=_store_settings(tmp_path / "msg.db", None),
        config_dir=None,
    )
    result = await runner.run_once(now=1.0)
    assert result is not None and result.encrypted is False
    assert result.verify is not None and result.verify.status == "PASS"
    await store.close()


# --- ASVS 11.3.4: a REAL run charges its DR frames to the key's persisted bound ---------------


async def test_a_real_backup_run_advances_the_persisted_invocation_count(
    tmp_path, key_b64, monkeypatch
) -> None:
    """Every archive frame is an AES-GCM invocation under the SAME store DEK, so it spends the same
    birthday budget. ``backup_codec`` builds its own ``AESGCM`` from the raw key and never reaches
    ``AesGcmCipher``, so a run that did not charge the bound would under-count the key by ~10k
    invocations per backup on a 10 GB store — an error in the unsafe direction.

    Driven through the real ``BackupRunner``: deleting its ``_charge_archive_invocations`` call must red
    this test, which asserting the arithmetic by hand could never do."""
    import base64 as _b64

    from messagefoundry.pipeline import dr_backup as dr

    db = tmp_path / "msg.db"
    store = await _store_with_rows(db, key_b64)
    key_id = key_fingerprint(_b64.b64decode(key_b64))

    # Observe the frame count the codec ACTUALLY performs, without changing what the runner does.
    frames: list[int] = []
    real_encrypt_stream = (
        encrypt_stream  # the codec function dr_backup imports; patched there below
    )

    def _spy(src, dst, key, *, chunk_size=None, on_frames=None, salt=None):
        def _record(n: int) -> None:
            frames.append(n)
            if on_frames is not None:
                on_frames(n)

        return real_encrypt_stream(
            src, dst, key, chunk_size=chunk_size, on_frames=_record, salt=salt
        )

    monkeypatch.setattr(dr, "encrypt_stream", _spy)

    before = await store.cipher_invocations(key_id)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "backups", key_b64),
        store_settings=_store_settings(db, key_b64),
        config_dir=None,
        instance="dev",
    )
    result = await runner.run_once(now=1000.0)
    assert result is not None and result.encrypted is True
    assert frames and sum(frames) > 0, "the archive must have been encrypted, or nothing is proven"
    after = await store.cipher_invocations(key_id)
    assert after - before == sum(frames)
    await store.close()


async def test_a_plaintext_backup_charges_nothing(tmp_path, key_b64) -> None:
    # The allow_unencrypted plaintext-tar path performs NO AES-GCM invocation, so it must charge none —
    # a blanket post-run add would inflate the key's budget for archives it never encrypted.
    import base64 as _b64

    db = tmp_path / "msg.db"
    store = await _store_with_rows(db, key_b64)  # the STORE is keyed...
    key_id = key_fingerprint(_b64.b64decode(key_b64))
    before = await store.cipher_invocations(key_id)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "plain", None, allow_unencrypted=True),
        store_settings=_store_settings(db, None),  # ...but the archive resolves NO key
        config_dir=None,
    )
    result = await runner.run_once(now=1.0)
    assert result is not None and result.encrypted is False
    assert await store.cipher_invocations(key_id) == before
    await store.close()


# --- AC-6: keep-N prune, and a verify-failed archive that never takes a slot --

#: The canonical keep-N candidate shape for instance "dev" — the anchored stamp + extension the
#: prune globs for. Spelled out here so a test asserting "the kept set" reads the same pattern the
#: runner prunes by, rather than a loose `*.mfbak` that would also match a diagnostic name.
_CANONICAL_GLOB = "mefor-backup-dev-????????T??????Z.mfbak"


def _inject_verify_failure(monkeypatch) -> None:
    """Make restore-verify FAIL. Undo with ``monkeypatch.undo()``.

    Patches the module global the runner resolves at call time, so the archive is really built,
    really encrypted and really written, and then fails ITS OWN VERIFY. That is the one failure
    shape that reaches the publish decision — a snapshot or write error aborts long before it, which
    is why the pre-existing failure tests (``test_failed_backup_alerts_and_preserves_prior``) cannot
    stand in for this one."""
    from messagefoundry.pipeline import dr_backup as dr

    monkeypatch.setattr(
        dr,
        "_verify_archive_blocking",
        lambda **_kw: dr.VerifyResult("FAIL", reason="integrity_check failed: injected"),
    )


async def test_keep_n_prunes_the_oldest_once_the_kept_set_is_full(tmp_path, key_b64) -> None:
    # The plain keep-N arm: three GOOD backups at retention_keep=2 → the third prunes the oldest.
    # This is what `test_keep_n_prune_excludes_failed` actually asserted before BACKLOG #1587 — it
    # ran three good backups and never injected a failure, so it proved the prune counts, never the
    # "excludes failed" its name claimed. Kept under a name that matches what it proves; the claim
    # the old name made is now carried by the test below.
    dest = tmp_path / "backups"
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    settings = _settings(dest, key_b64, retention_keep=2)
    ss = _store_settings(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(store, settings, store_settings=ss, config_dir=None, instance="dev")
    for i, t in enumerate((1000.0, 1001.0, 1002.0)):
        result = await runner.run_once(now=t)
        assert result is not None
        if i == 2:
            assert result.pruned == 1
    remaining = sorted(dest.glob("*.mfbak"))
    assert len(remaining) == 2
    await store.close()


# --- BACKLOG #1724: keep-N spans both archive extensions ---------------------


async def test_keep_n_prunes_plaintext_archives_left_by_a_pre_key_box(tmp_path, key_b64) -> None:
    """Configuring a store key must not strand every `.mfbak.plain` outside keep-N.

    Pruning globbed only the extension the CURRENT pass wrote, and the two anchored patterns are
    disjoint. So a box that had been writing plaintext under `[backup].allow_unencrypted`, then had
    a key configured, kept every plaintext archive it had ever written -- forever, with nothing
    reporting it. The retention window silently stopped applying to a whole generation.
    """
    dest = tmp_path / "backups"
    dest.mkdir()
    # Three archives an earlier, key-less configuration would have left behind. Written directly so
    # the test states its own precondition rather than depending on the no-key path.
    stale = [dest / f"mefor-backup-dev-2026010{i}T000000Z.mfbak.plain" for i in (1, 2, 3)]
    for p in stale:
        p.write_bytes(b"old plaintext archive")

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64, retention_keep=2),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        instance="dev",
    )
    result = await runner.run_once(now=1000.0)
    await store.close()

    assert result is not None
    remaining = {p.name for p in dest.iterdir() if p.is_file()}
    # retention_keep counts archives TOTAL, which test_keep_n_prunes_the_oldest_once_the_kept_set_is_full
    # pins. keep=2 over these four leaves the new archive plus the single newest plaintext.
    assert stale[0].name not in remaining, "the oldest plaintext archive survived keep-N"
    assert stale[1].name not in remaining, "the second plaintext archive survived keep-N"
    assert stale[2].name in remaining, "keep-N pruned past its own retention count"
    assert Path(result.archive_path).name in remaining, "keep-N pruned the archive it just wrote"
    assert result.pruned == 2


async def test_keep_n_does_not_reserve_a_slot_for_an_archive_that_is_not_there(
    tmp_path, key_b64
) -> None:
    """The reserved retention slot must be COUNTED, not assumed. At keep=1 the bug empties the dir.

    `just_written` is excluded from the candidate set and is meant to occupy one of the N retained
    slots, so the slice leaves room for it. If it is not actually at the destination, reserving the
    slot anyway retains `keep - 1` archives -- and at `retention_keep = 1`, zero. The pass still
    returns a success BackupResult and writes a `dr_backup` audit row naming an archive that is gone.

    Ordinary causes: antivirus quarantining a freshly published multi-GB opaque file on a share, a
    cleanup script, or a second engine sharing the instance and destination (the default
    NullCoordinator does not prevent that). Made deterministic here by unlinking after the publish.
    """
    dest = tmp_path / "backups"
    dest.mkdir()
    prior = dest / "mefor-backup-dev-20260101T000000Z.mfbak"
    prior.write_bytes(b"the only surviving backup")

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64, retention_keep=1),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        instance="dev",
    )
    real_prune = runner._prune_keep_n

    def prune_with_the_published_archive_gone(dest_dir, inst, *, just_written, holds_store=None):
        Path(just_written).unlink(missing_ok=True)
        return real_prune(dest_dir, inst, just_written=just_written, holds_store=holds_store)

    runner._prune_keep_n = prune_with_the_published_archive_gone  # type: ignore[method-assign]
    result = await runner.run_once(now=1000.0)
    await store.close()

    assert result is not None
    assert prior.exists(), (
        "keep-N reserved a slot for an archive that was not at the destination and deleted the only "
        "one that was; at retention_keep=1 that empties the backup destination"
    )
    assert result.pruned == 0


async def test_keep_n_orders_case_insensitively_where_its_glob_does(tmp_path, key_b64) -> None:
    """The sort must fold case wherever `Path.glob` does, or it reads the newest as the oldest.

    On Windows -- the platform this ships on -- `Path.glob` is case-INSENSITIVE, so an
    all-uppercase archive name enters the candidate set. A case-SENSITIVE sort then compares `M`
    (0x4D) against `m` (0x6D) at the FIRST character of the prefix, decides the ordering there, and
    never reaches the timestamp. The newest archive sorts last and gets pruned.

    MEANINGFUL ONLY ON WINDOWS, and it says so rather than pretending otherwise: on a
    case-sensitive filesystem the uppercase name never matches the glob, so it is not a candidate,
    and this test passes for a different and uninteresting reason. Stated because a test that
    passes everywhere for two different reasons is one somebody will later trust on the wrong one.
    """
    dest = tmp_path / "backups"
    dest.mkdir()
    # Newest by timestamp, but first by a case-sensitive sort, so it is the one at risk.
    newest_upper = dest / "MEFOR-BACKUP-DEV-20260109T000000Z.MFBAK"
    older = [dest / f"mefor-backup-dev-2026010{i}T000000Z.mfbak" for i in (1, 2)]
    for p in (newest_upper, *older):
        p.write_bytes(b"archive")

    # Decide BEFORE the run whether this platform makes the uppercase name a candidate. Deciding
    # AFTERWARDS from the surviving files is what made the first version of this test
    # unfalsifiable: when the defect fires that file is GONE, so a post-hoc "was it a candidate?"
    # test reads False and skips the very assertion it guards.
    glob_is_case_insensitive = any(
        q.name == newest_upper.name for q in dest.glob("mefor-backup-dev-????????T??????Z.mfbak")
    )

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64, retention_keep=3),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        instance="dev",
    )
    result = await runner.run_once(now=1000.0)
    await store.close()
    assert result is not None

    if glob_is_case_insensitive:
        assert newest_upper.exists(), (
            "the newest archive by timestamp was pruned because the sort compared case before it "
            "reached the stamp; the sort key must fold case wherever the glob does"
        )


async def test_widening_to_both_extensions_does_not_readmit_part_or_failed(
    tmp_path, key_b64
) -> None:
    """The #1724 widening must not reopen BACKLOG #1587.

    #1587 keeps a bad archive out of the candidate set by SUFFIXING it -- `.part` while staging,
    `.failed` after a failed verify -- which works because both land AFTER the extension, so a
    pattern ending in the extension cannot match them. Adding a second extension is exactly the kind
    of change that could undo that, and nothing else here would notice: the suffixed files would
    simply start consuming retention slots.
    """
    dest = tmp_path / "backups"
    dest.mkdir()
    decoys = [
        dest / "mefor-backup-dev-20260101T000000Z.mfbak.part",
        dest / "mefor-backup-dev-20260102T000000Z.mfbak.failed",
        dest / "mefor-backup-dev-20260103T000000Z.mfbak.plain.part",
        dest / "mefor-backup-dev-20260104T000000Z.mfbak.plain.failed",
    ]
    for p in decoys:
        p.write_bytes(b"must never be a keep-N candidate")

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64, retention_keep=1),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        instance="dev",
    )
    result = await runner.run_once(now=1000.0)
    await store.close()

    assert result is not None
    for p in decoys:
        assert p.exists(), f"{p.name} was pruned, so the widening readmitted a #1587 suffix"
    # ...and they did not silently consume the retention slot either.
    assert result.pruned == 0
    assert Path(result.archive_path).exists()


async def test_a_verify_failed_archive_never_takes_a_retention_slot(
    tmp_path, key_b64, monkeypatch
) -> None:
    """AC-6's real claim (BACKLOG #1587): a backup that fails its restore-verify must never be
    published under the canonical archive name, because the canonical name IS the keep-N candidate
    set.

    Published there, an unrestorable archive spends a retention slot. At ``retention_keep=2`` the
    next good backup then evicts the older GOOD copy rather than the bad one, so two good backups
    plus one failure leave **one** good copy — the silent loss of a recovery point, on the exact
    path a DR backup exists to protect.

    Skipping the prune on the failing run (the pre-#1587 behavior) does not fix this: it only defers
    the eviction to the next run, which is when it happens."""
    dest = tmp_path / "backups"
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    ss = _store_settings(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64, retention_keep=2),
        store_settings=ss,
        config_dir=None,
        instance="dev",
    )

    first = await runner.run_once(now=1000.0)
    assert first is not None and first.verify is not None and first.verify.status == "PASS"

    _inject_verify_failure(monkeypatch)
    with pytest.raises(BackupError) as exc:
        await runner.run_once(now=1001.0)
    assert exc.value.kind == "verify"
    monkeypatch.undo()  # the only patch in this test — the third run verifies for real

    third = await runner.run_once(now=1002.0)
    assert third is not None and third.verify is not None and third.verify.status == "PASS"

    # The whole point: BOTH good archives survive at retention_keep=2.
    assert Path(first.archive_path).exists(), (
        "the older GOOD archive was pruned — the verify-failed archive took its retention slot"
    )
    assert Path(third.archive_path).exists()
    assert third.pruned == 0, "the failed archive was counted as a keep-N candidate"

    # The keep-N candidate set is exactly the two good archives — the failed one is not in it...
    canonical = sorted(p.name for p in dest.glob(_CANONICAL_GLOB))
    assert canonical == sorted([Path(first.archive_path).name, Path(third.archive_path).name])
    # ...and it is still on disk for diagnosis, under a name the prune glob cannot match. KEPT, not
    # deleted: the operator has to be able to look at the archive that would not verify.
    failed = sorted(dest.glob("*.failed"))
    assert len(failed) == 1, "the verify-failed archive must be KEPT for diagnosis, not deleted"
    await store.close()


async def test_a_verify_failed_run_still_charges_the_frames_it_spent(
    tmp_path, key_b64, monkeypatch
) -> None:
    """ASVS 11.3.4: a run that fails its verify has still ENCRYPTED an archive, so the AES-GCM
    invocations it spent are real and must still be charged to the key's persisted bound.

    Pinned because the #1587 fix moves the publish decision to after the verify, and the tempting
    next step is to move the invocation charge with it. That would under-count the bound by every
    failed run — an error in the unsafe direction, on a counter whose whole job is to bound nonce
    reuse. The charge belongs where the invocations are SPENT, not where the run succeeds."""
    import base64 as _b64

    db = tmp_path / "msg.db"
    store = await _store_with_rows(db, key_b64)
    key_id = key_fingerprint(_b64.b64decode(key_b64))
    runner = BackupRunner(
        store,
        _settings(tmp_path / "backups", key_b64),
        store_settings=_store_settings(db, key_b64),
        config_dir=None,
        instance="dev",
    )
    before = await store.cipher_invocations(key_id)
    _inject_verify_failure(monkeypatch)
    with pytest.raises(BackupError) as exc:
        await runner.run_once(now=1000.0)
    assert exc.value.kind == "verify"
    assert await store.cipher_invocations(key_id) > before, (
        "a verify-failed run encrypted an archive but charged none of its AES-GCM frames to the "
        "key's persisted invocation bound"
    )
    await store.close()


# --- BACKLOG #1570 rider: the manifest read is size-bounded ------------------


def test_an_oversized_manifest_is_refused_before_it_is_parsed(tmp_path, monkeypatch) -> None:
    """The manifest is the one archive member parsed INTO memory, so an archive declaring a huge
    ``manifest.json`` could balloon the verifying process before ``json.loads`` ever runs.

    Post-authentication on the encrypted path — ``decrypt_stream`` has already checked every AES-GCM
    frame tag, so producing such an archive means holding the store DEK. This bounds the damaged,
    locally-tampered and ``allow_unencrypted`` plaintext cases; it is not a pre-auth control."""
    from messagefoundry.pipeline import dr_backup as dr

    tar_path = tmp_path / "archive.tar"
    payload = json.dumps({"format": "mfbak", "pad": "A" * 20_000}).encode("utf-8")
    with tarfile.open(tar_path, "w") as tar:
        info = tarfile.TarInfo(dr._MANIFEST_MEMBER)
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))

    # Under a cap the manifest fits, it reads back normally — the positive control, without which a
    # refusal below would prove only that something went wrong.
    monkeypatch.setattr(dr, "_MAX_MANIFEST_BYTES", len(payload))
    assert dr._read_manifest_from_tar(tar_path)["format"] == "mfbak"

    # One byte under, and it is refused as a TarError — which _verify_archive_blocking already
    # catches and turns into a verify FAIL rather than letting it escape.
    monkeypatch.setattr(dr, "_MAX_MANIFEST_BYTES", len(payload) - 1)
    with pytest.raises(tarfile.TarError):
        dr._read_manifest_from_tar(tar_path)


# --- AC-7: server-DB store is config-only ------------------------------------


async def test_server_db_is_config_only(tmp_path, key_b64) -> None:
    # A SQLite store whose backend is faked to 'postgres' must NOT snapshot the DB (DBA-delegated, #52)
    # and produce a config-only archive instead. We don't need a real Postgres — only the backend gate.
    from messagefoundry.config.settings import StoreBackend

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, config_only_on_server_db=True),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=cfg,
    )
    # Force the server-DB classification via the backend value the runner reads.
    object.__setattr__(store, "backend", StoreBackend.POSTGRES)
    result = await runner.run_once(now=1.0)
    assert result is not None and result.config_only is True
    assert result.snapshot_sha256 == ""  # no DB snapshot taken
    # The archive verifies as a config-only archive (no store.db member to integrity-check).
    assert result.verify is not None and result.verify.status == "PASS"
    import base64

    with open(result.archive_path, "rb") as src:
        tar_bytes = _decrypt_to_bytes(src, base64.b64decode(key_b64))
    names = _member_names(tar_bytes)
    assert "store.db" not in names
    assert any(n.startswith("config/") for n in names)
    await store.close()


async def test_server_db_skip_when_config_only_disabled(tmp_path, key_b64) -> None:
    from messagefoundry.config.settings import StoreBackend

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, config_only_on_server_db=False),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    object.__setattr__(store, "backend", StoreBackend.SQLSERVER)
    with pytest.raises(BackupError) as exc:
        await runner.run_once(now=1.0)
    assert exc.value.kind == "snapshot"
    await store.close()


# --- config bundle: a config editor's lock file and candidates are not config (vault BACKLOG #2782) ---


async def test_add_config_dir_skips_edit_candidates_and_the_lock(
    tmp_path, key_b64, monkeypatch
) -> None:
    """A candidate an edit is validating may be gone by the time the walk adds it, which used to fail
    the pass; a killed editor's leftover candidate and the lock file are not config either."""
    from messagefoundry.config import atomic_edit

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    cfg = tmp_path / "config"
    (cfg / "codesets").mkdir(parents=True)
    (cfg / "feed.py").write_text("# router")
    (cfg / "connections.toml").write_text("# live")
    (cfg / atomic_edit.LOCK_FILE_NAME).write_text("")
    live = cfg / f".connections.toml.abc12345{atomic_edit.CANDIDATE_DIR_SUFFIX}"
    live.mkdir()
    (live / "connections.toml").write_text("# candidate")
    stale = cfg / "codesets" / f".diets.csv.zz998877{atomic_edit.CANDIDATE_DIR_SUFFIX}"
    stale.mkdir()
    (stale / "diets.csv").write_text("code,value\n")
    # An operator's own hidden directory that only shares the suffix is config, and is archived.
    golden = cfg / "fixtures" / ".golden.edit"
    golden.mkdir(parents=True)
    (golden / "a01.hl7").write_text("MSH|^~\\&|")

    # The edit finishes after the walk listed its candidate: the directory is gone by its add.
    real_add = tarfile.TarFile.add
    vanished: list[Path] = []

    def add(self: tarfile.TarFile, name: object, *args: object, **kwargs: object) -> None:
        if live in Path(str(name)).parents:
            shutil.rmtree(live, ignore_errors=True)
            vanished.append(Path(str(name)))
        real_add(self, name, *args, **kwargs)  # type: ignore[arg-type]

    try:
        monkeypatch.setattr(tarfile.TarFile, "add", add)
        runner = BackupRunner(
            store,
            _settings(tmp_path / "b", key_b64),
            store_settings=_store_settings(tmp_path / "msg.db", key_b64),
            config_dir=cfg,
        )
        result = await runner.run_once(now=1.0)
        assert result is not None and result.verify is not None and result.verify.status == "PASS"

        import base64

        with open(result.archive_path, "rb") as src:
            names = _member_names(_decrypt_to_bytes(src, base64.b64decode(key_b64)))
        config_names = sorted(n for n in names if n.startswith("config/"))
        assert config_names == [
            "config/connections.toml",
            "config/feed.py",
            "config/fixtures/.golden.edit/a01.hl7",
        ]
        assert stale.is_dir(), "control: the leftover was present for the whole pass"
        assert vanished == [], "the walk never tried to add the candidate"
    finally:
        # Closed on every path: an open store's worker threads keep the test process alive.
        await store.close()


# --- config bundle: a symlink out of the config dir is excluded (no host-file smuggling) ---


async def test_add_config_dir_excludes_symlink_out_of_dir(tmp_path, key_b64) -> None:
    # Security: `_add_config_dir` must add regular config files only. A symlink inside the config dir
    # pointing at a host file OUTSIDE the bundle would smuggle arbitrary host contents into the
    # archive — it must be skipped (the is_symlink guard in _add_config_dir + _walk_unfollowed).
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")  # a legitimate regular config file

    # A host secret OUTSIDE the config dir, and a symlink INSIDE it that escapes to the secret.
    host_secret = tmp_path / "host_secret.txt"
    host_secret.write_text("SMUGGLED-SECRET")
    try:
        (cfg / "escape.link").symlink_to(host_secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlink not permitted (Windows w/o Developer Mode/privilege)")

    # A symlinked DIRECTORY that escapes the bundle too — the walk must not descend into it, so its
    # contents never land in the archive.
    host_dir = tmp_path / "host_dir"
    host_dir.mkdir()
    (host_dir / "buried.txt").write_text("SMUGGLED-SECRET-DIR")
    try:  # noqa: SIM105
        (cfg / "escape_dir").symlink_to(host_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pass  # the file-symlink case above already exercises the guard

    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=cfg,
    )
    result = await runner.run_once(now=1.0)
    assert result is not None and result.verify is not None and result.verify.status == "PASS"

    import base64

    with open(result.archive_path, "rb") as src:
        tar_bytes = _decrypt_to_bytes(src, base64.b64decode(key_b64))
    names = _member_names(tar_bytes)
    # (1) The escaping symlink members are absent.
    assert "config/escape.link" not in names
    assert "config/escape_dir/buried.txt" not in names
    # (2) The out-of-dir secret bytes never reach the archive.
    assert b"SMUGGLED-SECRET" not in tar_bytes
    # (3) The legitimate regular file IS present (the fix must not over-exclude real config files).
    assert "config/feed.py" in names
    await store.close()


# --- config bundle: a junction or a symlinked directory adds nothing (vault BACKLOG #5221) ---


def _config_with_a_linked_dir(tmp_path: Path, make_link) -> Path:
    """A config dir holding a top-level file, a plain subfolder's file (the control), and two
    directory links, made by ``make_link(target, link)``, to a host folder outside it: one at the
    top and one below the plain subfolder, so a prune at the top level alone does not pass."""
    cfg = tmp_path / "config"
    (cfg / "sub").mkdir(parents=True)
    (cfg / "feed.py").write_text("# router")
    (cfg / "sub" / "plain.txt").write_text("plain subfolder file")
    host = tmp_path / "host_dir"
    host.mkdir()
    (host / "buried.txt").write_text("SMUGGLED-THROUGH-A-DIRECTORY-LINK " * 40)
    make_link(host, cfg / "linked")
    make_link(host, cfg / "sub" / "nested")
    return cfg


def _make_junction(target: Path, link: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("an NTFS junction is a Windows feature")
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


def _make_dir_symlink(target: Path, link: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("a directory symlink cannot be made here (Windows without the privilege)")


async def _config_member_bytes(tmp_path: Path, key_b64: str, cfg: Path) -> tuple[list[str], bytes]:
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    try:
        runner = BackupRunner(
            store,
            _settings(tmp_path / "b", key_b64),
            store_settings=_store_settings(tmp_path / "msg.db", key_b64),
            config_dir=cfg,
        )
        result = await runner.run_once(now=1.0)
        assert result is not None and result.verify is not None and result.verify.status == "PASS"
        import base64

        with open(result.archive_path, "rb") as src:
            tar_bytes = _decrypt_to_bytes(src, base64.b64decode(key_b64))
    finally:
        await store.close()
    return sorted(n for n in _member_names(tar_bytes) if n.startswith("config/")), tar_bytes


@pytest.mark.parametrize(
    "make_link", [_make_junction, _make_dir_symlink], ids=["junction", "symlink"]
)
async def test_a_directory_link_in_the_config_dir_adds_nothing(
    tmp_path, key_b64, make_link, caplog
) -> None:
    """A junction answers False to ``is_symlink()``, and ``rglob`` and ``os.walk(followlinks=False)``
    both descended it, so a host folder it named reached the archive and the space estimate. The
    junction case fails on that walk; the symlink case is the same rule on the other link kind. The
    plain subfolder's file is the control that the walk still descends a real folder."""
    cfg = _config_with_a_linked_dir(tmp_path, make_link)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        names, tar_bytes = await _config_member_bytes(tmp_path, key_b64, cfg)
    assert names == ["config/feed.py", "config/sub/plain.txt"]
    assert b"SMUGGLED-THROUGH-A-DIRECTORY-LINK" not in tar_bytes
    # The loader and the digest may read through a link, so passing one over is not silent.
    left_out = [
        r.getMessage()
        for r in caplog.records
        if "does not follow a directory link" in r.getMessage()
    ]
    assert len(left_out) == 1 and left_out[0].endswith("leaves out: linked, sub/nested")


@pytest.mark.parametrize(
    "make_link", [_make_junction, _make_dir_symlink], ids=["junction", "symlink"]
)
def test_the_space_estimate_does_not_count_a_directory_link(tmp_path, make_link) -> None:
    """``_tree_size`` counts what the archive will carry: the two real files, the plain subfolder's
    included, and nothing the link names."""
    from messagefoundry.pipeline.dr_backup import _tree_size

    cfg = _config_with_a_linked_dir(tmp_path, make_link)
    real = (cfg / "feed.py").stat().st_size + (cfg / "sub" / "plain.txt").stat().st_size
    assert _tree_size(cfg) == real


@pytest.mark.parametrize(
    ("tag", "is_link"),
    [
        (0xA0000003, True),  # IO_REPARSE_TAG_MOUNT_POINT: a junction or volume mount point
        (0xA000000C, True),  # IO_REPARSE_TAG_SYMLINK
        (0x9000001A, False),  # IO_REPARSE_TAG_CLOUD: a placeholder that names no other path
        (0x80000013, False),  # IO_REPARSE_TAG_DEDUP
    ],
)
def test_only_a_reparse_point_naming_another_path_is_a_directory_link(
    tmp_path, monkeypatch, tag, is_link
) -> None:
    """A reparse point that names no other path is ordinary config, so a rule that prunes every
    reparse point would drop a OneDrive or deduplicated folder from the bundle. The real folder,
    read before the patch, is the control that an ordinary entry is not a link."""
    import stat as stat_mod
    from types import SimpleNamespace

    from messagefoundry.pipeline import dr_backup as dr

    assert dr._is_dir_link(str(tmp_path)) is False
    fake = SimpleNamespace(
        st_mode=stat_mod.S_IFDIR,
        st_file_attributes=stat_mod.FILE_ATTRIBUTE_REPARSE_POINT,
        st_reparse_tag=tag,
    )
    monkeypatch.setattr(os, "lstat", lambda _path: fake)
    assert dr._is_dir_link(str(tmp_path)) is is_link


def test_a_directory_whose_lstat_fails_is_pruned_from_the_config_walk(
    tmp_path, monkeypatch
) -> None:
    """The config walk fails closed on an entry it cannot classify; the staging walk's default
    leaves it to ``os.walk``, which reports what it cannot list."""
    from messagefoundry.pipeline import dr_backup as dr

    def refuse(_path: object) -> object:
        raise PermissionError("synthetic")

    monkeypatch.setattr(os, "lstat", refuse)
    assert dr._is_dir_link(str(tmp_path), unreadable=True) is True
    assert dr._is_dir_link(str(tmp_path)) is False


# --- a config-only pass with no config publishes and prunes nothing (vault BACKLOG #5220) ---


async def _prior_then_config_only(
    tmp_path: Path, key_b64: str, *, config_dir: Path | None, **over: object
) -> tuple[Path, Path, BackupResult | BackupError | None]:
    """A good full archive at ``retention_keep = 1``, then a config-only pass over ``config_dir``.
    Returns the destination, the prior archive, and the second pass's result or the exception it
    raised."""
    dest = tmp_path / "backups"
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    ss = _store_settings(tmp_path / "msg.db", key_b64)
    try:
        first = BackupRunner(
            store, _settings(dest, key_b64, retention_keep=1), store_settings=ss, config_dir=None
        )
        good = await first.run_once(now=1000.0)
        assert good is not None
        second = BackupRunner(
            store,
            _settings(dest, key_b64, retention_keep=1, **over),
            store_settings=ss,
            config_dir=config_dir,
        )
        outcome: BackupResult | BackupError | None
        try:
            outcome = await second.run_once(now=2000.0, force_config_only=True)
        except BackupError as exc:
            outcome = exc
    finally:
        await store.close()
    return dest, Path(good.archive_path), outcome


def _config_holding_only(tmp_path: Path, shape: str) -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    if shape == "symlink-only":
        target = tmp_path / "outside.py"
        target.write_text("# outside the bundle\n")
        try:
            (cfg / "feed.py").symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("a symlink cannot be made here (Windows without the privilege)")
    elif shape == "one-file":
        (cfg / "feed.py").write_text("# router")
    return cfg


@pytest.mark.parametrize("shape", ["empty", "symlink-only"])
async def test_a_config_only_pass_whose_walk_adds_nothing_is_refused(
    tmp_path, key_b64, shape
) -> None:
    """The walk lists the dir but adds no regular file. The archive would hold a manifest alone,
    verify PASS, and at ``retention_keep = 1`` prune the last good archive."""
    cfg = _config_holding_only(tmp_path, shape)
    dest, prior, outcome = await _prior_then_config_only(tmp_path, key_b64, config_dir=cfg)
    assert isinstance(outcome, BackupError) and outcome.kind == "snapshot"
    assert "added no regular file" in str(outcome)
    # Nothing published, nothing pruned, and no staging or failed copy left at the destination.
    assert sorted(p.name for p in dest.iterdir()) == [prior.name]
    # A SQLite store stages beside its own file, so the run's staging directory is looked for there.
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith("mefor-backup-")] == []


async def test_a_config_only_pass_whose_config_dir_cannot_be_listed_is_refused(
    tmp_path, key_b64
) -> None:
    """The second of the three places a config-only pass with nothing to archive is refused: the
    config dir's own listing fails, here because it is gone. Nothing is published or pruned."""
    gone = tmp_path / "config"
    dest, prior, outcome = await _prior_then_config_only(tmp_path, key_b64, config_dir=gone)
    assert isinstance(outcome, BackupError) and outcome.kind == "snapshot"
    assert "could not be read (FileNotFoundError); nothing to archive" in str(outcome)
    assert sorted(p.name for p in dest.iterdir()) == [prior.name]


@pytest.mark.parametrize("case", ["include_config off", "no config dir"])
async def test_a_config_only_pass_with_nothing_to_bundle_is_refused(
    tmp_path, key_b64, case
) -> None:
    """``_inspect_config`` bundles nothing with ``include_config`` off or no config dir loaded,
    and reports no error, so the earlier guard let either pass publish an empty archive."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    if case == "include_config off":
        dest, prior, outcome = await _prior_then_config_only(
            tmp_path, key_b64, config_dir=cfg, include_config=False
        )
        expected = "[backup].include_config is false"
    else:
        dest, prior, outcome = await _prior_then_config_only(tmp_path, key_b64, config_dir=None)
        expected = "no config dir is loaded"
    assert isinstance(outcome, BackupError) and outcome.kind == "snapshot"
    assert expected in str(outcome)
    assert sorted(p.name for p in dest.iterdir()) == [prior.name]


async def test_a_config_only_pass_with_one_config_file_still_publishes(
    tmp_path, key_b64, caplog
) -> None:
    """The control: one regular file is enough to publish. At ``retention_keep = 1`` the prior
    full archive is the only one holding a store, so keep-N keeps it beside the new config-only
    archive rather than leave nothing the store restores from (BACKLOG #6606). Before that, this
    pass pruned it."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        dest, prior, outcome = await _prior_then_config_only(tmp_path, key_b64, config_dir=cfg)
    assert isinstance(outcome, BackupResult)
    assert outcome.config_only and outcome.pruned == 0
    assert sorted(p.name for p in dest.iterdir()) == sorted(
        [prior.name, Path(outcome.archive_path).name]
    )
    assert any(
        prior.name in r.getMessage() and "beyond retention_keep=1" in r.getMessage()
        for r in caplog.records
    ), [r.getMessage() for r in caplog.records]


async def _full_then_config_only_passes(
    tmp_path: Path,
    key_b64: str | None,
    *,
    keep: int,
    config_only_passes: int,
    then_full: bool = False,
    **over: object,
) -> tuple[Path, Path, list[Path], Path | None]:
    """One full archive, then ``config_only_passes`` config-only ones, at ``retention_keep = keep``,
    and with ``then_full`` one more full pass. Returns the destination, the first full archive,
    the config-only archives oldest first, and the last full archive."""
    dest = tmp_path / "backups"
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    settings = _settings(dest, key_b64, retention_keep=keep, **over)
    ss = _store_settings(tmp_path / "msg.db", key_b64)
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    try:
        runner = BackupRunner(store, settings, store_settings=ss, config_dir=cfg)
        full = await runner.run_once(now=1000.0)
        assert full is not None and not full.config_only
        config_only: list[Path] = []
        for i in range(config_only_passes):
            result = await runner.run_once(now=2000.0 + i, force_config_only=True)
            assert result is not None and result.config_only
            config_only.append(Path(result.archive_path))
        last: Path | None = None
        if then_full:
            again = await runner.run_once(now=3000.0)
            assert again is not None and not again.config_only
            last = Path(again.archive_path)
    finally:
        await store.close()
    return dest, Path(full.archive_path), config_only, last


@pytest.mark.parametrize("keep", [1, 2, 3])
async def test_config_only_passes_never_prune_the_newest_full_archive(
    tmp_path, key_b64, keep
) -> None:
    """``retention_keep`` config-only passes in a row, plus one, used to prune every full archive,
    since each counted the same against keep-N (BACKLOG #6606). The full archive now stays, and
    the destination holds at most one archive past ``retention_keep``: the newest config-only
    ones fill the rest."""
    dest, full, config_only, _ = await _full_then_config_only_passes(
        tmp_path, key_b64, keep=keep, config_only_passes=keep + 2
    )
    remaining = sorted(p.name for p in dest.iterdir())
    assert full.name in remaining, "a config-only pass pruned the only archive holding a store"
    assert remaining == sorted([full.name, *(p.name for p in config_only[-keep:])])


async def test_config_only_passes_keep_a_plaintext_full_archive(tmp_path) -> None:
    """The same on a no-key box under ``allow_unencrypted``: a ``.mfbak.plain`` head is read as it
    is, with no key."""
    dest, full, config_only, _ = await _full_then_config_only_passes(
        tmp_path, None, keep=1, config_only_passes=2, allow_unencrypted=True
    )
    from messagefoundry.pipeline.dr_backup import _archive_holds_store

    assert full.name.endswith(".mfbak.plain")
    assert sorted(p.name for p in dest.iterdir()) == sorted([full.name, config_only[-1].name])
    assert _archive_holds_store(full, keys=[]) is True
    assert _archive_holds_store(config_only[-1], keys=[]) is False


async def test_archive_holds_store_reads_the_first_member_under_the_archive_key(
    tmp_path, key_b64
) -> None:
    """True for a full archive, False for a config-only one, and None, may hold a store, when the
    head cannot be read: no key in the keyring matches, or the file is not an archive."""
    from messagefoundry.pipeline.dr_backup import _archive_holds_store, _decode_store_key

    dest, full, config_only, _ = await _full_then_config_only_passes(
        tmp_path, key_b64, keep=0, config_only_passes=1
    )
    key = _decode_store_key(key_b64)
    other = _decode_store_key(generate_key())
    assert _archive_holds_store(full, keys=[other, key]) is True
    assert _archive_holds_store(config_only[0], keys=[key]) is False
    assert _archive_holds_store(full, keys=[other]) is None
    plain = dest / "planted.mfbak.plain"
    with tarfile.open(plain, "w") as tar:
        info = tarfile.TarInfo("store.db")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"SQLi"))
    # On a keyed box a plaintext archive is one the verify refuses, so its head is not trusted.
    assert _archive_holds_store(plain, keys=[key]) is None
    assert _archive_holds_store(plain, keys=[]) is True
    junk = dest / "junk.mfbak"
    junk.write_bytes(b"not an archive")
    assert _archive_holds_store(junk, keys=[key]) is None
    assert _archive_holds_store(dest / "gone.mfbak", keys=[key]) is None


async def test_the_spared_full_archive_is_pruned_by_the_next_full_pass(tmp_path, key_b64) -> None:
    """The bound: the archive keep-N spared is pruned as usual once a newer full archive is kept,
    so the destination is back to ``retention_keep`` archives."""
    dest, full, config_only, last = await _full_then_config_only_passes(
        tmp_path, key_b64, keep=2, config_only_passes=3, then_full=True
    )
    assert last is not None
    assert sorted(p.name for p in dest.iterdir()) == sorted([last.name, config_only[-1].name])
    assert not full.exists()


async def test_a_full_archive_under_a_retired_key_still_counts_as_holding_a_store(
    tmp_path, key_b64
) -> None:
    """After a key rotation the old archives are sealed under a retired key. Keep-N reads their
    heads under the keyring, so the full one is still known to hold a store when a newer kept
    archive is a config-only one under that same retired key."""
    dest = tmp_path / "backups"
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    new_key = generate_key()
    rotated = StoreSettings(
        path=str(tmp_path / "msg.db"), encryption_key=new_key, encryption_keys_retired=key_b64
    )
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    try:
        before = BackupRunner(
            store,
            _settings(dest, key_b64, retention_keep=2),
            store_settings=_store_settings(tmp_path / "msg.db", key_b64),
            config_dir=cfg,
        )
        full = await before.run_once(now=1000.0)
        old_config_only = await before.run_once(now=2000.0, force_config_only=True)
        assert full is not None and old_config_only is not None
        after = BackupRunner(
            store,
            _settings(dest, new_key, retention_keep=2),
            store_settings=rotated,
            config_dir=cfg,
        )
        newest = await after.run_once(now=3000.0, force_config_only=True)
        assert newest is not None and newest.key_id != full.key_id
    finally:
        await store.close()
    assert sorted(p.name for p in dest.iterdir()) == sorted(
        Path(r.archive_path).name for r in (full, old_config_only, newest)
    )


async def test_a_server_db_store_prunes_a_full_archive_as_before(tmp_path, key_b64) -> None:
    """A server-DB store never runs a full pass, so an archive kept for it would never be pruned.
    Its config-only passes prune as before, the full archive a SQLite past left included."""
    from messagefoundry.config.settings import StoreBackend

    dest = tmp_path / "backups"
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    settings = _settings(dest, key_b64, retention_keep=1)
    ss = _store_settings(tmp_path / "msg.db", key_b64)
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    try:
        runner = BackupRunner(store, settings, store_settings=ss, config_dir=cfg)
        full = await runner.run_once(now=1000.0)
        assert full is not None and not full.config_only
        object.__setattr__(store, "backend", StoreBackend.POSTGRES)
        latest = await runner.run_once(now=2000.0)
        assert latest is not None and latest.config_only and latest.pruned == 1
    finally:
        await store.close()
    assert sorted(p.name for p in dest.glob("mefor-backup-*")) == [Path(latest.archive_path).name]


async def test_a_keyring_that_does_not_resolve_prunes_nothing(
    tmp_path, key_b64, monkeypatch, caplog
) -> None:
    """Without the keyring, an archive under a retired key cannot be told apart, so a config-only
    pass prunes nothing and says so, rather than read heads under the active key alone."""
    from messagefoundry.pipeline import dr_backup as dr

    def keyring_fault(*_a: object, **_k: object) -> list[bytes]:
        raise OSError("synthetic key service fault")

    monkeypatch.setattr(dr, "_decrypt_keyring", keyring_fault)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        dest, full, config_only, _ = await _full_then_config_only_passes(
            tmp_path, key_b64, keep=1, config_only_passes=2
        )
    records = [r.getMessage() for r in caplog.records]
    assert sorted(p.name for p in dest.iterdir()) == sorted(
        [full.name, *(p.name for p in config_only)]
    )
    assert any("pruned nothing on this config-only pass" in m for m in records), records


@pytest.mark.parametrize("damaged", ["newest kept", "none"])
def test_store_archive_to_spare_reads_an_unreadable_head_as_one_that_may_hold_a_store(
    damaged,
) -> None:
    """The choice itself: a doomed archive whose head cannot be read is spared when nothing kept
    or doomed is known to hold a store, unless a kept head cannot be read either, and a known full
    archive is preferred to it."""
    from messagefoundry.pipeline.dr_backup import _store_archive_to_spare

    kept, unread, full = Path("kept"), Path("unread"), Path("full")
    kinds: dict[Path, bool | None] = {kept: None if damaged == "newest kept" else False}
    kinds |= {unread: None, full: True}
    assert _store_archive_to_spare([kept], [unread, full], kinds.__getitem__) == full
    kinds[full] = False
    expected = None if damaged == "newest kept" else unread
    assert _store_archive_to_spare([kept], [unread, full], kinds.__getitem__) == expected
    kinds[kept] = True
    assert _store_archive_to_spare([kept], [unread, full], kinds.__getitem__) is None


async def test_a_server_db_pass_whose_walk_adds_nothing_keeps_the_last_archive(
    tmp_path, key_b64
) -> None:
    """The server-DB store is where every pass is config-only. Its staging lives under the
    destination, so only the archives there are compared."""
    from messagefoundry.config.settings import StoreBackend

    dest = tmp_path / "backups"
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    try:
        object.__setattr__(store, "backend", StoreBackend.POSTGRES)
        runner = BackupRunner(
            store,
            _settings(dest, key_b64, retention_keep=1),
            store_settings=_store_settings(tmp_path / "msg.db", key_b64),
            config_dir=cfg,
        )
        good = await runner.run_once(now=1000.0)
        assert good is not None and good.config_only  # the control: a file is enough
        (cfg / "feed.py").unlink()
        with pytest.raises(BackupError, match="added no regular file") as exc:
            await runner.run_once(now=2000.0)
        assert exc.value.kind == "snapshot"
    finally:
        await store.close()
    assert sorted(p.name for p in dest.glob("mefor-backup-*")) == [Path(good.archive_path).name]
    # Both runs staged under the destination; neither left a run directory there.
    staging = dest / ".mefor-staging"
    assert not staging.exists() or [p.name for p in staging.iterdir()] == []


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
def test_include_config_off_on_a_server_db_store_is_refused_at_load(backend) -> None:
    """Every backup on a server-DB store is config-only, so with ``include_config = false`` each
    would archive nothing; the settings refuse it where ``serve`` and ``check`` load them. The
    controls: the same store with ``include_config`` on, or with the backup off, loads."""
    from pydantic import ValidationError

    from messagefoundry.config.settings import ServiceSettings

    store = {"backend": backend, "server": "db.invalid", "database": "mf", "username": "svc"}
    backup = {"enabled": True, "destination": "D:/mefor-backups", "include_config": False}
    with pytest.raises(ValidationError, match="include_config = false cannot be combined"):
        ServiceSettings.model_validate({"store": store, "backup": backup})
    ServiceSettings.model_validate({"store": store, "backup": {**backup, "include_config": True}})
    ServiceSettings.model_validate({"store": store, "backup": {**backup, "enabled": False}})
    # With `config_only_on_server_db = false` no pass is config-only there; each is refused at run
    # time instead (test_server_db_skip_when_config_only_disabled), so the load does not refuse it.
    ServiceSettings.model_validate(
        {"store": store, "backup": {**backup, "config_only_on_server_db": False}}
    )
    # A SQLite store takes a full snapshot, so the same [backup] is not config-only there.
    ServiceSettings.model_validate({"backup": backup})


@pytest.mark.parametrize("shape", ["empty", "symlink-only", "one-file"])
async def test_a_full_pass_records_whether_its_walk_added_a_config_file(
    tmp_path, key_b64, shape, caplog
) -> None:
    """``config_bundled`` used to say only that the walk was asked to run, so a full pass over a
    dir it added nothing from recorded true. The manifest, the result and the audit row now agree
    on what the archive carries; the one-file dir is the control. Such a pass also logs one
    WARNING naming the dir, as a config dir that cannot be read does (BACKLOG #6606)."""
    from messagefoundry.pipeline.dr_backup import CONFIG_WALK_ADDED_NOTHING

    cfg = _config_holding_only(tmp_path, shape)
    # A full pass still succeeds, which the helper asserts.
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        result, manifest, detail, _names = await _full_pass_record(tmp_path, key_b64, cfg)
    expected = (True, None) if shape == "one-file" else (False, CONFIG_WALK_ADDED_NOTHING)
    assert (manifest["config_bundled"], manifest["config_bundle_error"]) == expected
    assert (result.config_bundled, result.config_bundle_error) == expected
    assert (detail["config_bundled"], detail["config_bundle_error"]) == expected
    warned = [
        r
        for r in caplog.records
        if r.levelno == logging.WARNING and "added no regular file" in r.getMessage()
    ]
    if shape == "one-file":
        assert warned == []
    else:
        (record,) = warned
        assert str(cfg) in record.getMessage()


# --- the archive records what its config walk passed over (vault BACKLOG #5233) ---


async def _full_pass_record(
    tmp_path: Path, key_b64: str, cfg: Path
) -> tuple[BackupResult, dict, dict, list[str]]:
    """One full pass over ``cfg``. Returns the result, its manifest, its ``dr_backup`` audit
    detail and the archive's ``config/`` member names."""
    import base64

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    try:
        result = await BackupRunner(
            store,
            _settings(tmp_path / "b", key_b64),
            store_settings=_store_settings(tmp_path / "msg.db", key_b64),
            config_dir=cfg,
        ).run_once(now=1.0)
        rows = [r for r in await store.list_audit(limit=10) if r["action"] == "dr_backup"]
    finally:
        await store.close()
    assert result is not None and not result.config_only
    with open(result.archive_path, "rb") as src:
        tar_bytes = _decrypt_to_bytes(src, base64.b64decode(key_b64))
    (row,) = rows
    names = sorted(n for n in _member_names(tar_bytes) if n.startswith("config/"))
    return result, _manifest_from_tar_bytes(tar_bytes), json.loads(row["detail"]), names


def _skipped_everywhere(result: BackupResult, manifest: dict, detail: dict) -> list[str]:
    """``config_skipped_files`` as the result, the manifest and the audit row record it, once
    the three are shown to agree."""
    recorded = list(result.config_skipped_files)
    assert manifest["config_skipped_files"] == recorded
    assert detail["config_skipped_files"] == recorded
    return recorded


@pytest.mark.parametrize("shape", ["linked", "regular"])
async def test_a_symlinked_connections_toml_is_recorded_as_left_out_of_the_archive(
    tmp_path, key_b64, shape, caplog
) -> None:
    """The digest reads ``connections.toml`` through the link, and the walk does not follow it,
    so ``config_bundled`` true and a digest covering the file used to read as an archive that
    holds it. The regular file is the control."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    if shape == "linked":
        outside = tmp_path / "outside.toml"
        outside.write_text("# connections outside the bundle\n")
        try:
            (cfg / "connections.toml").symlink_to(outside)
        except (OSError, NotImplementedError):
            pytest.skip("a symlink cannot be made here (Windows without the privilege)")
    else:
        (cfg / "connections.toml").write_text("# connections\n")
    with caplog.at_level(logging.DEBUG, logger="messagefoundry"):
        result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    # The capture saw the pass, so an empty `warned` below is a pass that warned of nothing, not a
    # capture that read nothing.
    assert caplog.records
    # The digest covers the file either way, so its own left-out list cannot be the record.
    assert result.config_bundled and result.config_unreadable_files == ()
    warned = [r.getMessage() for r in caplog.records if "could not list or add" in r.getMessage()]
    if shape == "linked":
        assert names == ["config/feed.py"]
        assert _skipped_everywhere(result, manifest, detail) == ["connections.toml"]
        assert len(warned) == 1 and warned[0].endswith(": connections.toml")
    else:
        assert names == ["config/connections.toml", "config/feed.py"]
        assert _skipped_everywhere(result, manifest, detail) == []
        assert warned == []


@pytest.mark.parametrize("listable", [False, True], ids=["unlistable", "listable"])
async def test_a_folder_the_walk_cannot_list_is_recorded(
    tmp_path, key_b64, monkeypatch, listable
) -> None:
    """``os.walk`` swallowed a listing fault, so a folder it could not list left the archive with
    no record. ``fixtures/`` is outside the digest, so only the walk can name it. The listable
    folder is the control."""
    cfg = tmp_path / "config"
    (cfg / "fixtures").mkdir(parents=True)
    (cfg / "feed.py").write_text("# router")
    (cfg / "fixtures" / "a01.hl7").write_text("MSH|^~\\&|")
    if not listable:
        _unlistable(monkeypatch, cfg / "fixtures")
    result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    if listable:
        assert names == ["config/feed.py", "config/fixtures/a01.hl7"]
        assert _skipped_everywhere(result, manifest, detail) == []
    else:
        assert names == ["config/feed.py"]
        assert _skipped_everywhere(result, manifest, detail) == ["fixtures"]


@pytest.mark.parametrize(
    ("fault", "named"),
    [(PermissionError(13, "synthetic"), True), (FileNotFoundError(2, "synthetic"), False)],
    ids=["denied", "gone"],
)
async def test_a_file_whose_stat_fails_is_named_unless_it_is_gone(
    tmp_path, key_b64, monkeypatch, fault, named
) -> None:
    """A file the walk listed and cannot stat is not in the archive, so it is named. One gone
    since the listing, such as an editor's save probe, is no longer config, so naming it would
    make the record cry wolf on a routine pass."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    (cfg / "probe.tmp").write_text("x")
    real_lstat = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        if self.name == "probe.tmp":
            raise fault
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    assert names == ["config/feed.py"]
    assert _skipped_everywhere(result, manifest, detail) == (["probe.tmp"] if named else [])


async def test_the_skipped_list_is_capped_and_counted(tmp_path, key_b64, monkeypatch) -> None:
    """An uncapped list could push the manifest past the read cap, and then the archive, store
    snapshot included, is one verify and restore refuse. The count keeps the total."""
    from messagefoundry.pipeline import dr_backup as dr

    monkeypatch.setattr(dr, "_MAX_SKIPPED_RECORDED", 2)
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text("# router")
    target = tmp_path / "outside.py"
    target.write_text("# outside the bundle\n")
    try:
        for name in ("a.py", "b.py", "c.py"):
            (cfg / name).symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("a symlink cannot be made here (Windows without the privilege)")
    result, manifest, detail, _names = await _full_pass_record(tmp_path, key_b64, cfg)
    assert _skipped_everywhere(result, manifest, detail) == ["a.py", "b.py"]
    counts = (result.config_skipped_count, manifest["config_skipped_count"])
    assert counts == (3, 3) and detail["config_skipped_count"] == 3


def test_the_skipped_list_is_capped_by_its_encoded_size(monkeypatch) -> None:
    """A thousand long names could still pass the manifest's read cap, so the list is also cut at
    a byte budget, counted as ``json.dumps`` writes each name; the short list is the control."""
    from messagefoundry.pipeline import dr_backup as dr

    monkeypatch.setattr(dr, "_MAX_SKIPPED_BYTES", 25)
    # Each name below takes 10 bytes: 8 for the escaped character with its quotes, 2 for ", ".
    assert dr._capped_skips(("é", "è", "ê")) == ("é", "è")
    assert dr._capped_skips(("a", "b")) == ("a", "b")


@pytest.mark.parametrize(
    "make_link", [_make_junction, _make_dir_symlink], ids=["junction", "symlink"]
)
async def test_a_directory_link_reaches_the_skipped_list(tmp_path, key_b64, make_link) -> None:
    """The directory-link WARNING alone is not the record; the plain subfolder is the control."""
    cfg = _config_with_a_linked_dir(tmp_path, make_link)
    result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    assert names == ["config/feed.py", "config/sub/plain.txt"]
    assert _skipped_everywhere(result, manifest, detail) == ["linked", "sub/nested"]


def _config_with_a_hardlink_pair(tmp_path: Path) -> Path:
    """A config dir holding ``a.toml`` and ``b.toml``, two names of one file; skips where a hard
    link cannot be made."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "a.toml").write_text("# shared\n")
    try:
        os.link(cfg / "a.toml", cfg / "b.toml")
    except (OSError, NotImplementedError):
        pytest.skip("a hardlink cannot be made here")
    return cfg


async def test_a_second_hardlink_to_an_added_file_is_carried_not_skipped(tmp_path, key_b64) -> None:
    """``tar`` stores the second name of one inode as a link member naming the first, and a restore
    writes that member as a copy of the first (vault BACKLOG #5233). So the walk must not record it
    as left out: the record said the archive lacked a file the restore brings back. The restore
    landing both names is the half that makes the empty list true."""
    from messagefoundry.pipeline.dr_backup import run_restore

    cfg = _config_with_a_hardlink_pair(tmp_path)
    result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    assert names == ["config/a.toml", "config/b.toml"]
    assert _skipped_everywhere(result, manifest, detail) == []
    assert result.config_skipped_count == 0

    restored = tmp_path / "restored-config"
    outcome = await run_restore(
        result.archive_path,
        dest_store_path=tmp_path / "restored.db",
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dest=restored,
    )
    assert outcome.config_files == 2
    for name in ("a.toml", "b.toml"):
        assert (restored / name).read_text() == "# shared\n", name


async def test_a_symlink_beside_a_hardlink_pair_is_still_skipped(tmp_path, key_b64) -> None:
    """The control for the test above: carrying a second hard link must not carry every link. A
    symlink is still passed over and recorded."""
    cfg = _config_with_a_hardlink_pair(tmp_path)
    try:
        (cfg / "c.toml").symlink_to(cfg / "a.toml")
    except (OSError, NotImplementedError):
        pytest.skip("a symlink cannot be made here (Windows without the privilege)")
    result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    assert names == ["config/a.toml", "config/b.toml"]
    assert _skipped_everywhere(result, manifest, detail) == ["c.toml"]


def _lose_config_after_its_inspection(monkeypatch: pytest.MonkeyPatch, cfg: Path) -> None:
    """Remove ``cfg`` once ``_inspect_config`` has read it, before the walk, so its guard does
    not fire. A pass over any other config dir is left alone."""
    real_inspect = BackupRunner._inspect_config

    def inspect_then_lose(self: BackupRunner, config_dir: Path | None) -> object:
        bundle = real_inspect(self, config_dir)
        if config_dir == cfg:
            shutil.rmtree(cfg)
        return bundle

    monkeypatch.setattr(BackupRunner, "_inspect_config", inspect_then_lose)


async def test_a_config_dir_lost_after_its_inspection_is_recorded_on_a_full_pass(
    tmp_path, key_b64, monkeypatch
) -> None:
    """The dir is read by ``_inspect_config`` and gone by the walk: the full pass keeps its store
    snapshot and records the config dir itself as left out."""
    from messagefoundry.pipeline.dr_backup import CONFIG_WALK_ADDED_NOTHING

    cfg = _config_holding_only(tmp_path, "one-file")
    _lose_config_after_its_inspection(monkeypatch, cfg)
    result, manifest, detail, names = await _full_pass_record(tmp_path, key_b64, cfg)
    assert names == []
    assert (result.config_bundled, result.config_bundle_error) == (
        False,
        CONFIG_WALK_ADDED_NOTHING,
    )
    assert _skipped_everywhere(result, manifest, detail) == ["."]


async def test_a_config_only_pass_whose_config_dir_is_lost_after_its_inspection_is_refused(
    tmp_path, key_b64, monkeypatch
) -> None:
    """``_inspect_config`` reads the dir, so its guard does not fire; the dir is gone before the
    walk. The pass still fails as a ``snapshot`` failure, before it publishes or prunes. The
    control is :func:`test_a_config_only_pass_with_one_config_file_still_publishes`."""
    cfg = _config_holding_only(tmp_path, "one-file")
    _lose_config_after_its_inspection(monkeypatch, cfg)
    dest, prior, outcome = await _prior_then_config_only(tmp_path, key_b64, config_dir=cfg)
    assert not cfg.exists(), "the dir was read by the inspection and then lost"
    assert isinstance(outcome, BackupError) and outcome.kind == "snapshot"
    assert "added no regular file" in str(outcome)
    assert sorted(p.name for p in dest.iterdir()) == [prior.name]


# --- AC-9/AC-10: failure alerts + preserves the prior good archive -----------


async def test_failed_backup_alerts_and_preserves_prior(tmp_path, key_b64) -> None:
    dest = tmp_path / "backups"
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    sink = _RecordingAlertSink()
    settings = _settings(dest, key_b64)
    ss = _store_settings(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store, settings, store_settings=ss, config_dir=None, alert_sink=sink, instance="dev"
    )
    # First, a good backup.
    good = await runner.run_once(now=1000.0)
    assert good is not None
    prior = Path(good.archive_path)
    assert prior.exists()

    # Now force a failure: monkeypatch the store snapshot to raise. The prior archive stays intact and
    # backup_failed fires.
    async def _boom(*_a, **_k):
        raise OSError("disk gone")

    object.__setattr__(store, "snapshot_to", _boom)
    with pytest.raises(BackupError):
        await runner.run_once(now=2000.0)
    assert sink.backup_failures, "backup_failed alert was not raised"
    assert prior.exists(), "the prior good archive must be preserved on a failed run"
    await store.close()


async def test_unreachable_destination_alerts(tmp_path, key_b64) -> None:
    # AC-10: a destination that cannot be created → backup_failed + a dr_backup ERROR row.
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    sink = _RecordingAlertSink()
    # A destination under a regular FILE can't be mkdir'd → OSError on _ensure_destination.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    runner = BackupRunner(
        store,
        _settings(blocker / "sub", key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        alert_sink=sink,
    )
    with pytest.raises(BackupError) as exc:
        await runner.run_once(now=1.0)
    assert exc.value.kind == "destination"
    assert sink.backup_failures and sink.backup_failures[0][1] == "destination"
    await store.close()


# --- DR-9: safe_exc PHI-scrub of the failure reason (alert detail + ERROR audit row) ---


async def test_failed_backup_reason_is_phi_scrubbed_on_both_sinks(tmp_path, key_b64) -> None:
    # DR-9 (scrub half): a failing snapshot whose OSError carries an HL7-shaped body must NOT leak PHI
    # into either the backup_failed alert detail OR the dr_backup ERROR audit row. The single safe_exc
    # call in _record_failure re-scrubs the (already-scrubbed) BackupError, keeping the exception TYPE.
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    sink = _RecordingAlertSink()
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        alert_sink=sink,
    )

    async def _boom(*_a, **_k):
        # A Router/OS error path could carry a raw HL7 body — synthetic PHI here.
        raise OSError("MSH|^~\\&|S|F PID|1||MRN001||DOE^JANE^M||19800505")

    object.__setattr__(store, "snapshot_to", _boom)
    with pytest.raises(BackupError):
        await runner.run_once(now=2000.0)

    # (1) The alert detail is scrubbed (segment field data cut) but keeps the exception type.
    assert sink.backup_failures, "backup_failed alert was not raised"
    alert_detail = sink.backup_failures[0][2]
    assert alert_detail is not None
    assert "[redacted]" in alert_detail
    assert "OSError" in alert_detail  # the useful, non-PHI exception type survives
    for phi in ("DOE^JANE", "19800505", "MRN001"):
        assert phi not in alert_detail

    # (2) The dr_backup ERROR audit row's error is likewise scrubbed (single :507 safe_exc authority).
    rows = await store.list_audit(limit=10)
    error_rows = [
        d
        for r in rows
        if r["action"] == "dr_backup"
        for d in (json.loads(r["detail"]),)
        if d.get("outcome") == "error"
    ]
    assert len(error_rows) == 1
    err = error_rows[0]
    assert err["outcome"] == "error"
    assert err["kind"] == "snapshot"
    assert "[redacted]" in err["error"]
    assert "OSError" in err["error"]
    for phi in ("DOE^JANE", "19800505", "MRN001"):
        assert phi not in err["error"]
    await store.close()


# --- DR-9: startup preflight is advisory (warns, never raises) ---------------


async def test_preflight_unwritable_destination_warns_but_does_not_raise(
    tmp_path, key_b64, caplog
) -> None:
    # DR-9 (preflight half): a destination under a regular FILE cannot be created. The STARTUP preflight
    # is advisory — it logs a WARNING and returns, never raising (unlike the runtime _ensure_destination).
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    dest = blocker / "sub"
    runner = BackupRunner(
        store,
        _settings(dest, key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        runner._preflight_destination()  # advisory: must return without raising
    assert any("not writable at startup" in rec.getMessage() for rec in caplog.records), (
        "expected an advisory 'not writable at startup' WARNING"
    )
    assert not dest.exists()  # nothing was created under the blocking file
    await store.close()


async def test_preflight_low_space_fires_storage_threshold_alert(
    tmp_path, key_b64, monkeypatch
) -> None:
    # DR-9 (preflight low-space): a writable destination with < 1 GiB free surfaces the storage_threshold
    # alert at startup (so an operator learns of a filling share at boot, not silently at 02:00).
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    sink = _RecordingAlertSink()
    dest = tmp_path / "ok"
    runner = BackupRunner(
        store,
        _settings(dest, key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        alert_sink=sink,
    )
    gib = 1024 * 1024 * 1024
    DiskUsage = namedtuple("DiskUsage", "total used free")
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: DiskUsage(total=10 * gib, used=10 * gib - gib // 2, free=gib // 2),
    )
    runner._preflight_destination()
    assert sink.storage_alerts, "storage_threshold was not fired for a low-space destination"
    assert sink.storage_alerts[0] == str(dest)
    await store.close()


# --- AC-12: leader-gated ------------------------------------------------------


async def test_backup_is_leader_gated(tmp_path, key_b64) -> None:
    dest = tmp_path / "backups"
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(dest, key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        coordinator=_FollowerCoordinator(),
    )
    # A follower returns None and writes nothing to the shared destination.
    assert await runner.run_once(now=1000.0) is None
    assert not dest.exists() or not list(dest.glob("*.mfbak"))
    await store.close()


# --- small decrypt helpers ----------------------------------------------------


def _decrypt_to_bytes(src, key: bytes) -> bytes:
    import io

    out = io.BytesIO()
    decrypt_stream(src, out, key)
    return out.getvalue()


def _member_names(tar_bytes: bytes) -> list[str]:
    import io

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as tar:
        return tar.getnames()


def _manifest_from_tar_bytes(tar_bytes: bytes) -> dict:
    import io

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as tar:
        member = tar.extractfile("manifest.json")
        assert member is not None
        return json.loads(member.read())


# --- DR-4: the supervised daily loop (in-loop gates, cancellable sleep, start/stop) ----------
#
# The AC-12 test above exercises run_once's early return; these cover the DISTINCT in-loop path the
# supervised daily loop actually walks: `_backup_due` (schedule/leader/daily-latch) + a `_sleep` that
# short-circuits on stop + `start`/`stop` lifecycle. All SQLite + a chosen local wall-clock, no rig.


def _local_epoch(year: int, month: int, day: int, hour: int, minute: int) -> float:
    """An epoch built from a chosen LOCAL wall-clock time via ``time.mktime`` so that
    ``time.localtime()`` round-trips to the same (hour, minute) on any CI timezone — ``_backup_due`` /
    ``_day_key`` compare against ``time.localtime(now)``, so a hardcoded UTC offset would make this
    timezone-dependent. ``tm_isdst=-1`` lets ``mktime`` resolve DST; January avoids a fold anyway."""
    return time.mktime((year, month, day, hour, minute, 0, 0, 0, -1))


async def test_backup_due_daily_latch_and_in_loop_leader_gate(tmp_path, key_b64) -> None:
    # `_backup_due` is the in-loop gate (dr_backup.py:223), distinct from run_once's early return: it is
    # False before the scheduled minute, True at/after it (a late start still catches up the SAME day),
    # then latches to at-most-once-per-local-day, re-arms the next local day, is False when on-demand-only
    # (schedule_at=""), and is False for a follower even once the clock has reached the target.
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, schedule_at="02:00"),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    before = _local_epoch(2026, 1, 15, 1, 59)  # 01:59 — one minute short of the schedule
    at_target = _local_epoch(2026, 1, 15, 2, 0)  # 02:00 — exactly the schedule
    late = _local_epoch(2026, 1, 15, 2, 30)  # 02:30 — a late start the same day
    next_day = _local_epoch(2026, 1, 16, 2, 0)  # the following local day

    assert runner._backup_due(before) is False
    assert runner._backup_due(at_target) is True
    assert runner._backup_due(late) is True  # late-start catch-up (still today, not yet latched)

    # Latch today's backup: no second pass the same local day...
    runner._last_backup_day = _day_key(at_target)
    assert runner._backup_due(at_target) is False
    assert runner._backup_due(late) is False
    # ...but the next local day re-arms.
    assert runner._backup_due(next_day) is True

    # schedule_at="" → on-demand-only → the loop is never due (schedule_time() is None).
    on_demand = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, schedule_at=""),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    assert on_demand._backup_due(at_target) is False

    # Leader-gated IN THE LOOP (AC-12): a follower is never due even with the clock past the target — the
    # gate that stops HA followers racing the shared destination at 02:00, not just the run_once return.
    follower = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, schedule_at="02:00"),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        coordinator=_FollowerCoordinator(),
    )
    assert follower._backup_due(at_target) is False
    await store.close()


async def test_sleep_short_circuits_when_stop_is_set(tmp_path, key_b64) -> None:
    # The loop's inter-pass wait (`_sleep`, dr_backup.py:217) must be cooperatively cancellable: once the
    # stop Event is set, a nominal 60s sleep returns promptly instead of blocking the shutdown path.
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    runner._stop.set()
    await asyncio.wait_for(
        runner._sleep(60.0), timeout=1.0
    )  # returns well under the 60s nominal delay
    await store.close()


async def test_start_spawns_loop_and_stop_cancels_cleanly(tmp_path, key_b64) -> None:
    # start() spawns the supervised loop when a schedule is set; stop() cancels it cleanly (exercising the
    # _sleep/loop cancellation path). A fixed pre-schedule clock keeps the loop from doing a real backup
    # while it runs. A schedule_at="" (on-demand-only) box makes start() a no-op (nothing to loop).
    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, schedule_at="02:00"),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
        clock=lambda: _local_epoch(2026, 1, 15, 1, 0),  # 01:00 local — before the 02:00 schedule
    )
    runner.start()
    assert runner._task is not None
    await runner.stop()
    assert runner._task is None

    on_demand = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64, schedule_at=""),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )
    on_demand.start()
    assert on_demand._task is None  # on-demand-only → start() is a no-op
    await store.close()


async def test_a_snapshot_sqlite_failure_keeps_sqlites_text(tmp_path, key_b64) -> None:
    """Vault BACKLOG #8153. Red while the snapshot arm rendered a SQLite error through
    ``safe_exc``, which withholds a driver's message, so a locked store's snapshot failure read
    ``[driver message withheld]``. SQLite's text is kept, as before #8153."""
    import sqlite3

    store = await _store_with_rows(tmp_path / "msg.db", key_b64)
    runner = BackupRunner(
        store,
        _settings(tmp_path / "b", key_b64),
        store_settings=_store_settings(tmp_path / "msg.db", key_b64),
        config_dir=None,
    )

    async def _locked(*_a, **_k):
        raise sqlite3.OperationalError("synthetic: database is locked")

    object.__setattr__(store, "snapshot_to", _locked)
    try:
        with pytest.raises(BackupError) as refused:
            await runner.run_once(now=2000.0)
    finally:
        await store.close()
    assert refused.value.kind == "snapshot"
    assert "OperationalError: synthetic: database is locked" in str(refused.value), refused.value
