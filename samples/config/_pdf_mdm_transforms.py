# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Shared transform helper for the PDF -> base64 -> MDM feed (Shape B, #149/ADR 0105).

Split out per CLAUDE.md §4 ("author config as modular Python … put shared helpers in ``_``-prefixed
files"; the loader skips ``_*``). Pure: bytes in -> an ``MDM^T02`` :class:`Message` out, deterministic
in its inputs (the control id is the content address of the PDF, the timestamp is the engine's re-run-
stable ingest time, left empty when there is none, never read from a clock), so an at-least-once
re-run re-derives an identical message (CLAUDE.md §2)."""

from __future__ import annotations

import hashlib
import time

from messagefoundry import Message
from messagefoundry.parsing.binary import embed_obx_document

# A minimal MDM^T02 skeleton with ONE empty OBX; embed_obx_document fills OBX-2/OBX-5 with the base64 ED
# document. All fields are synthetic — never real PHI (CLAUDE.md §9).
_MDM_TEMPLATE = (
    "MSH|^~\\&|MEFOR|FACILITY|EPIC|EPICFAC|{ts}||MDM^T02|{cid}|P|2.5.1\r"
    "EVN|T02|{ts}\r"
    "PID|1||SYNTH123^^^FACILITY||DOE^JANE\r"
    "TXA|1|CN|AP^application/pdf|{ts}\r"
    "OBX|1|ED|PDF^Scanned document||||||F\r"
)


def build_mdm_from_pdf(pdf: bytes, *, ingest_time: float | None) -> Message:
    """Base64-encode ``pdf`` and insert it into an ``MDM^T02`` as an ``OBX-5`` ED document (owner's
    words: "pick up a PDF … base64 encode it, then insert it into an MDM"). The control id (MSH-10) is
    the PDF's SHA-256 (content-addressed → stable + dedup-friendly).

    ``ingest_time`` is required, so a caller decides where the timestamp comes from: pass
    ``current_ingest_time()``, the engine's re-run-stable ingest time (ADR 0009). It stamps MSH-7,
    EVN-2 and TXA-4. When it is ``None`` (no active value, as in a direct call outside a run) those
    three fields are left empty rather than filled from the wall clock, so the helper never reads a
    clock and stays pure: the same inputs always build the same message, and an at-least-once re-run
    re-derives it exactly (CLAUDE.md §2). Recover the exact PDF bytes with ``extract_obx_document`` —
    the base64 round-trips verbatim."""
    ts = "" if ingest_time is None else time.strftime("%Y%m%d%H%M%S", time.gmtime(ingest_time))
    control_id = hashlib.sha256(pdf).hexdigest()[:16].upper()
    mdm = Message.parse(_MDM_TEMPLATE.format(ts=ts, cid=control_id))
    embed_obx_document(mdm, pdf, data_subtype="PDF")
    return mdm
