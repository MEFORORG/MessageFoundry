# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""`messagefoundry codeset` — the CSV-first code-set editor the VS Code grid shells.

Covers the writer module (:mod:`messagefoundry.config.codeset_edit`) and the CLI handler: CSV
round-trip (scalar vs dict, pinned by re-loading via ``load_code_sets``), every §4 validation rule
(duplicate key, missing value column, name-safety, stem collision), atomic rollback (a failed edit
leaves the prior file byte-identical; a brand-new failing file is not left behind), rename, remove,
and the read paths (list/show, including a read-only TOML code set).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from messagefoundry.__main__ import main
from messagefoundry.config import codeset_edit
from messagefoundry.config.code_sets import load_code_set, load_code_sets
from messagefoundry.config.wiring import WiringError


def _validate(path: Path) -> None:
    """The real post-write check the CLI injects: prove the written file loads as a CodeSet."""
    load_code_set(path)


def _codesets(config_dir: Path) -> Path:
    return config_dir / "codesets"


# --- CSV round-trip ----------------------------------------------------------


def test_upsert_single_value_column_is_scalar(tmp_path: Path) -> None:
    result = codeset_edit.upsert_code_set(
        tmp_path,
        "diets",
        ["code", "value"],
        [["A", "Apple"], ["B", "Banana"]],
        validate=_validate,
    )
    assert result == {"op": "upsert", "name": "diets", "format": "csv", "entries": 2}
    # Pin the loader contract: one value column → scalar str.
    sets = load_code_sets(_codesets(tmp_path))
    assert dict(sets["diets"]) == {"A": "Apple", "B": "Banana"}


def test_upsert_multi_value_column_is_dict(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path,
        "facility",
        ["code", "name", "mnemonic"],
        [["ACME", "Acme Hospital", "ACMEHOSP"]],
        validate=_validate,
    )
    sets = load_code_sets(_codesets(tmp_path))
    # Two value columns → dict {header: cell}.
    assert sets["facility"]["ACME"] == {"name": "Acme Hospital", "mnemonic": "ACMEHOSP"}


def test_upsert_quotes_special_cells(tmp_path: Path) -> None:
    # A cell with a comma/quote/newline must round-trip (default csv dialect quotes it).
    codeset_edit.upsert_code_set(
        tmp_path,
        "notes",
        ["code", "text"],
        [["A", 'a, "b", c'], ["B", "line1\nline2"]],
        validate=_validate,
    )
    sets = load_code_sets(_codesets(tmp_path))
    assert sets["notes"]["A"] == 'a, "b", c'
    assert sets["notes"]["B"] == "line1\nline2"


def test_spreadsheet_safe_neutralizes_formula_triggers() -> None:
    # ASVS 1.2.10 / CWE-1236: a cell beginning with a formula trigger is prefixed with a literal "'".
    safe = codeset_edit._spreadsheet_safe
    assert safe("=1+1") == "'=1+1"
    assert safe("+SUM(A1)") == "'+SUM(A1)"
    assert safe("-2+cmd") == "'-2+cmd"
    assert safe("@cmd") == "'@cmd"
    assert safe("\tTAB") == "'\tTAB"
    assert safe("\x00NUL") == "'\x00NUL"
    # Benign codes (and the empty string) pass through untouched → byte-identical round-trip.
    assert safe("A01") == "A01"
    assert safe("") == ""


def test_upsert_escapes_formula_trigger_cell_on_disk(tmp_path: Path) -> None:
    # A codeset value beginning with "=" reaches the CSV neutralized (leading "'"), so an operator who
    # opens the file in Excel/Sheets can't have it execute as a formula. (Round-trip caveat documented
    # on _spreadsheet_safe: the loader reads the prefixed value verbatim — accepted for these
    # operator-authored, non-PHI reference cells.)
    codeset_edit.upsert_code_set(
        tmp_path,
        "danger",
        ["code", "value"],
        [["A", "=cmd|'/c calc'!A1"], ["B", "safe"]],
        validate=_validate,
    )
    text = (_codesets(tmp_path) / "danger.csv").read_text(encoding="utf-8")
    assert "'=cmd" in text  # the formula cell was neutralized
    assert not any(  # no data cell reaches the file starting with a bare formula trigger
        cell[:1] in "=+-@\t\r\x00" for line in text.splitlines()[1:] for cell in line.split(",")
    )


def test_upsert_replaces_in_place(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Avocado"]], validate=_validate
    )
    sets = load_code_sets(_codesets(tmp_path))
    assert sets["diets"]["A"] == "Avocado"


def test_upsert_drops_fully_blank_rows(tmp_path: Path) -> None:
    # A content-free row (every cell "") is a harmless empty grid row — dropped on write.
    result = codeset_edit.upsert_code_set(
        tmp_path,
        "diets",
        ["code", "value"],
        [["A", "Apple"], ["", ""], ["B", "Banana"]],
        validate=_validate,
    )
    assert result["entries"] == 2
    sets = load_code_sets(_codesets(tmp_path))
    assert dict(sets["diets"]) == {"A": "Apple", "B": "Banana"}


def test_upsert_rejects_blank_key_with_values(tmp_path: Path) -> None:
    # A row carrying a value under a blank key is real data — reject it (fail loud), never silently
    # drop it (it would otherwise vanish, or via the loader land under an empty-string key).
    with pytest.raises(WiringError, match="row 1 has values but a blank 'code' key column"):
        codeset_edit.upsert_code_set(
            tmp_path,
            "diets",
            ["code", "value"],
            [["A", "Apple"], ["", "ghost"]],
            validate=_validate,
        )
    # Nothing was written.
    assert not (_codesets(tmp_path) / "diets.csv").exists()


def test_upsert_pads_short_rows(tmp_path: Path) -> None:
    # A row shorter than columns is right-padded with "".
    codeset_edit.upsert_code_set(
        tmp_path,
        "facility",
        ["code", "name", "mnemonic"],
        [["ACME", "Acme"]],
        validate=_validate,
    )
    sets = load_code_sets(_codesets(tmp_path))
    assert sets["facility"]["ACME"] == {"name": "Acme", "mnemonic": ""}


# --- structural rejections ---------------------------------------------------


def test_duplicate_key_rejected(tmp_path: Path) -> None:
    # BACKLOG #8269: the duplicate is named by its rows, never by its text.
    with pytest.raises(WiringError, match="duplicate key in row 1, first in row 0"):
        codeset_edit.upsert_code_set(
            tmp_path,
            "diets",
            ["code", "value"],
            [["A", "Apple"], ["A", "Avocado"]],
            validate=_validate,
        )
    # Nothing was written.
    assert not (_codesets(tmp_path) / "diets.csv").exists()


def test_missing_value_column_rejected(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="key column plus at least one value column"):
        codeset_edit.upsert_code_set(tmp_path, "diets", ["code"], [["A"]], validate=_validate)


def test_duplicate_header_rejected(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="duplicate column header 'code'"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", "code"], [["A", "B"]], validate=_validate
        )


def test_empty_header_rejected(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="column headers must be non-empty strings"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", ""], [["A", "B"]], validate=_validate
        )


def test_non_string_cell_rejected(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="every cell must be a string"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", "value"], [["A", 1]], validate=_validate
        )


def test_row_too_wide_rejected(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="row 0 has more cells than columns"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", "value"], [["A", "B", "C"]], validate=_validate
        )


def test_empty_name_rejected(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="'name' must be a non-empty string"):
        codeset_edit.upsert_code_set(
            tmp_path, "", ["code", "value"], [["A", "B"]], validate=_validate
        )


# --- name-safety -------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "match"),
    [
        ("a/b", "must not contain a path separator"),
        ("a\\b", "must not contain a path separator"),
        ("..", "must not contain '..'"),
        ("../evil", "must not contain a path separator"),  # separator caught first
        ("a..b", "must not contain '..'"),
        ("diets.csv", "no .csv/.toml extension"),
        ("diets.toml", "no .csv/.toml extension"),
        ("   ", "must be a non-empty string"),
    ],
)
def test_name_safety_rejections(tmp_path: Path, name: str, match: str) -> None:
    with pytest.raises(WiringError, match=match):
        codeset_edit.upsert_code_set(
            tmp_path, name, ["code", "value"], [["A", "B"]], validate=_validate
        )


def test_absolute_name_rejected(tmp_path: Path) -> None:
    # An absolute path (POSIX leading slash is also a separator) or a drive-prefixed name.
    with pytest.raises(WiringError):
        codeset_edit.upsert_code_set(
            tmp_path, "C:evil", ["code", "value"], [["A", "B"]], validate=_validate
        )


def test_name_with_extension_does_not_write(tmp_path: Path) -> None:
    with pytest.raises(WiringError):
        codeset_edit.upsert_code_set(
            tmp_path, "diets.csv", ["code", "value"], [["A", "B"]], validate=_validate
        )
    # The unsafe name must not have created a file under codesets/.
    cs_dir = _codesets(tmp_path)
    assert not cs_dir.exists() or list(cs_dir.iterdir()) == []


def test_control_char_name_rejected(tmp_path: Path) -> None:
    # A NUL/control char in the name must be rejected cleanly: an embedded NUL would otherwise make
    # Path.resolve() raise a bare ValueError (not a WiringError) and crash the caller.
    with pytest.raises(WiringError, match="must not contain control characters"):
        codeset_edit.upsert_code_set(
            tmp_path, "die\x00ts", ["code", "value"], [["A", "B"]], validate=_validate
        )
    cs_dir = _codesets(tmp_path)
    assert not cs_dir.exists() or list(cs_dir.iterdir()) == []


# --- stem collision ----------------------------------------------------------


def test_upsert_collides_with_existing_toml(tmp_path: Path) -> None:
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    (cs_dir / "diets.toml").write_text('A = "Apple"\n', encoding="utf-8")
    with pytest.raises(WiringError, match="two files .different"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
        )
    # The .csv was not written (collision rejected pre-write).
    assert not (cs_dir / "diets.csv").exists()


# --- #240: over-wide row refused at read (show→shear→save can't defeat _validate_rows) -------


def test_read_csv_grid_refuses_over_wide_row(tmp_path: Path) -> None:
    # A row with more cells than the header was SILENTLY SHEARED (cells[:width]) — a show → save
    # round-trip persisted that truncation, dropping the extra cell. It must fail loud at read (#240).
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    path = cs_dir / "diets.csv"
    path.write_text("code,value\nA,Apple,EXTRA\n", encoding="utf-8")
    with pytest.raises(WiringError, match="row 0 has more cells than columns"):
        codeset_edit._read_csv_grid(path)


def test_show_refuses_over_wide_row(tmp_path: Path) -> None:
    # End-to-end: `show` on a file with an over-wide row fails loud (the loader tightening catches it
    # too — either way it is never quietly sheared into the grid).
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    (cs_dir / "diets.csv").write_text("code,value\nA,Apple,EXTRA\n", encoding="utf-8")
    with pytest.raises(WiringError, match="more cells than columns"):
        codeset_edit.show_code_set(tmp_path, "diets")


def test_loader_rejects_over_wide_row(tmp_path: Path) -> None:
    # The engine loader must be no looser than the editor: an over-wide row used to sink its extra
    # cells into DictReader's restkey (accept-and-drop). Now it fails loud like the writer/grid (#240).
    from messagefoundry.config.code_sets import CodeSetError, load_code_set

    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    path = cs_dir / "diets.csv"
    path.write_text("code,value\nA,Apple,EXTRA\n", encoding="utf-8")
    with pytest.raises(CodeSetError, match="more cells than columns"):
        load_code_set(path)


# --- #240: create-collision refusal (a create must not silently overwrite an existing stem) ---


def test_create_refuses_existing_csv_stem(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    before = (_codesets(tmp_path) / "diets.csv").read_bytes()
    with pytest.raises(WiringError, match="already exists.*must not overwrite"):
        codeset_edit.upsert_code_set(
            tmp_path,
            "diets",
            ["code", "value"],
            [["A", "Avocado"]],
            validate=_validate,
            create=True,
        )
    # The existing code set was not touched.
    assert (_codesets(tmp_path) / "diets.csv").read_bytes() == before


def test_create_refuses_existing_toml_stem(tmp_path: Path) -> None:
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    (cs_dir / "diets.toml").write_text('A = "Apple"\n', encoding="utf-8")
    with pytest.raises(WiringError, match="already exists.*must not overwrite"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate, create=True
        )
    assert not (cs_dir / "diets.csv").exists()


def test_create_writes_a_fresh_stem(tmp_path: Path) -> None:
    # create=True is fine when the stem is genuinely new — it only refuses a collision.
    result = codeset_edit.upsert_code_set(
        tmp_path, "fresh", ["code", "value"], [["A", "Apple"]], validate=_validate, create=True
    )
    assert result["op"] == "upsert" and result["entries"] == 1


def test_edit_default_overwrites_existing_stem(tmp_path: Path) -> None:
    # The default (create=False) is the edit path: overwriting the same-stem .csv is allowed.
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Avocado"]], validate=_validate
    )
    sets = load_code_sets(_codesets(tmp_path))
    assert sets["diets"]["A"] == "Avocado"


# --- atomic rollback ---------------------------------------------------------


def test_rollback_leaves_prior_file_byte_identical(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    path = _codesets(tmp_path) / "diets.csv"
    before = path.read_bytes()

    # A validate that always fails (e.g. the loader rejected the candidate) must restore the prior
    # bytes exactly. Build a structurally-valid grid so the rollback is driven by `validate`, not the
    # pre-write structural checks.
    def failing(_: Path) -> None:
        raise WiringError("boom")

    with pytest.raises(WiringError, match="boom"):
        codeset_edit.upsert_code_set(
            tmp_path, "diets", ["code", "value"], [["A", "Avocado"]], validate=failing
        )
    assert path.read_bytes() == before


def test_rollback_does_not_leave_new_file(tmp_path: Path) -> None:
    def failing(_: Path) -> None:
        raise WiringError("boom")

    with pytest.raises(WiringError, match="boom"):
        codeset_edit.upsert_code_set(
            tmp_path, "fresh", ["code", "value"], [["A", "Apple"]], validate=failing
        )
    # A brand-new file that failed post-write validation must be unlinked, not left behind.
    assert not (_codesets(tmp_path) / "fresh.csv").exists()


# --- show --------------------------------------------------------------------


def test_show_csv_grid(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path,
        "facility",
        ["code", "name", "mnemonic"],
        [["ACME", "Acme", "AH"], ["BETA", "Beta", "BH"]],
        validate=_validate,
    )
    detail = codeset_edit.show_code_set(tmp_path, "facility")
    assert detail["name"] == "facility"
    assert detail["format"] == "csv"
    assert detail["columns"] == ["code", "name", "mnemonic"]
    assert detail["rows"] == [["ACME", "Acme", "AH"], ["BETA", "Beta", "BH"]]
    assert detail["shape"] == "dict"


def test_show_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="no such code set 'nope'"):
        codeset_edit.show_code_set(tmp_path, "nope")


def test_show_rejects_traversal_name_without_reading_outside_dir(tmp_path: Path) -> None:
    # A traversal name on the (public, documented) read path must be rejected BEFORE any filesystem
    # touch, or `show` becomes an arbitrary-read of any .csv/.toml on disk (a PHI/secret-leak vector).
    secret = tmp_path / "secret.csv"
    secret.write_text("code,value\nX,leak\n", encoding="utf-8")
    _codesets(tmp_path).mkdir()
    with pytest.raises(WiringError, match="must not contain a path separator"):
        codeset_edit.show_code_set(tmp_path, "../secret")
    # The out-of-dir file was never read (and certainly never returned).
    assert secret.read_text(encoding="utf-8") == "code,value\nX,leak\n"


def test_show_toml_is_read_only_grid(tmp_path: Path) -> None:
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    (cs_dir / "legacy.toml").write_text('A = "Apple"\nB = "Banana"\n', encoding="utf-8")
    detail = codeset_edit.show_code_set(tmp_path, "legacy")
    assert detail["format"] == "toml"
    assert detail["columns"] == ["key", "value"]
    assert ["A", "Apple"] in detail["rows"]


# --- list --------------------------------------------------------------------


def test_list_empty_when_no_dir(tmp_path: Path) -> None:
    assert codeset_edit.list_code_sets(tmp_path) == []


def test_list_summaries_sorted(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "zeta", ["code", "value"], [["A", "1"]], validate=_validate
    )
    codeset_edit.upsert_code_set(
        tmp_path, "alpha", ["code", "v1", "v2"], [["A", "1", "2"]], validate=_validate
    )
    summaries = codeset_edit.list_code_sets(tmp_path)
    assert [s["name"] for s in summaries] == ["alpha", "zeta"]
    by_name = {s["name"]: s for s in summaries}
    assert by_name["alpha"]["shape"] == "dict"
    assert by_name["alpha"]["value_columns"] == ["v1", "v2"]
    assert by_name["zeta"]["shape"] == "scalar"
    assert by_name["zeta"]["key"] == "code"


def test_list_fails_loud_on_stem_collision(tmp_path: Path) -> None:
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    (cs_dir / "diets.csv").write_text("code,value\nA,Apple\n", encoding="utf-8")
    (cs_dir / "diets.toml").write_text('A = "Apple"\n', encoding="utf-8")
    with pytest.raises(WiringError, match="two files .different"):
        codeset_edit.list_code_sets(tmp_path)


# --- rename ------------------------------------------------------------------


def test_rename_moves_file(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    result = codeset_edit.rename_code_set(tmp_path, "diets", "diet_map", validate=_validate)
    assert result == {"op": "rename", "name": "diets", "to": "diet_map"}
    cs_dir = _codesets(tmp_path)
    assert not (cs_dir / "diets.csv").exists()
    assert (cs_dir / "diet_map.csv").exists()


def test_rename_missing_source_raises(tmp_path: Path) -> None:
    _codesets(tmp_path).mkdir()
    with pytest.raises(WiringError, match="no such code set 'nope'"):
        codeset_edit.rename_code_set(tmp_path, "nope", "other", validate=_validate)


def test_rename_to_unsafe_name_raises(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    with pytest.raises(WiringError, match="must not contain a path separator"):
        codeset_edit.rename_code_set(tmp_path, "diets", "a/b", validate=_validate)


def test_rename_rejects_traversal_source_without_moving_a_file_into_the_dir(tmp_path: Path) -> None:
    # The rename SOURCE is operator-supplied and untrusted exactly like show/upsert/remove's name: it
    # builds a filesystem path, so it must be rejected BEFORE any filesystem touch. Otherwise a
    # rename is an arbitrary MOVE of any .csv/.toml on disk into codesets/, contents intact.
    outside = tmp_path / "outside.csv"
    outside.write_text("code,value\nA,moved\n", encoding="utf-8")
    _codesets(tmp_path).mkdir()
    with pytest.raises(WiringError, match="must not contain a path separator"):
        codeset_edit.rename_code_set(tmp_path, "../outside", "stolen", validate=_validate)
    # The out-of-dir file stayed where it was, and nothing landed under codesets/.
    assert outside.read_text(encoding="utf-8") == "code,value\nA,moved\n"
    assert not (_codesets(tmp_path) / "stolen.csv").exists()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("a/b", "must not contain a path separator"),
        ("a\\b", "must not contain a path separator"),
        ("..", "must not contain '..'"),
        ("x..y", "must not contain '..'"),
        ("/etc/passwd", "must not contain a path separator"),
        ("lab.results", "must be a bare stem"),
        ("bad\x01name", "must not contain control characters"),
        ("   ", "must be a non-empty string"),
    ],
    ids=[
        "slash",
        "backslash",
        "dotdot",
        "embedded-dotdot",
        "absolute",
        "suffix",
        "control",
        "blank",
    ],
)
def test_rename_source_clears_every_refusal_branch_not_just_the_separator(
    tmp_path: Path, source: str, expected: str
) -> None:
    """Each refusal branch of ``_validate_name``, exercised on the rename SOURCE.

    The traversal test above matches only ``must not contain a path separator``, so a deliberately
    weaker guard -- ``if "/" in old or "\\\\" in old: raise`` -- would satisfy it while leaving the
    ``..``, control-character, suffix and empty branches unguarded on ``old``. Found by the
    adversarial pass on BACKLOG #1130, which named the test as pinning one branch of seven.

    Mutation: narrow the ``_validate_name(codesets_dir, old)`` call at :182 to a separator-only
    check. Red: every id except ``slash``, ``backslash`` and ``absolute``.
    """
    _codesets(tmp_path).mkdir()
    with pytest.raises(WiringError, match=expected):
        codeset_edit.rename_code_set(tmp_path, source, "target", validate=_validate)
    assert not (_codesets(tmp_path) / "target.csv").exists()
    assert not (_codesets(tmp_path) / "target.toml").exists()


def test_rename_collision_raises(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    codeset_edit.upsert_code_set(
        tmp_path, "other", ["code", "value"], [["B", "Banana"]], validate=_validate
    )
    with pytest.raises(WiringError, match="two files .different"):
        codeset_edit.rename_code_set(tmp_path, "diets", "other", validate=_validate)


def test_rename_missing_args(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="--name is required"):
        codeset_edit.rename_code_set(tmp_path, "", "x", validate=_validate)
    with pytest.raises(WiringError, match="--to is required"):
        codeset_edit.rename_code_set(tmp_path, "x", "", validate=_validate)


# --- the #162 policy sidecar travels with its table (BACKLOG #5776) -----------


def _with_policy(config_dir: Path, name: str) -> Path:
    codeset_edit.upsert_code_set(
        config_dir, name, ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    sidecar = _codesets(config_dir) / f"{name}.policy.toml"
    sidecar.write_text('kind = "passthrough"\n', encoding="utf-8")
    return sidecar


def test_rename_moves_the_policy_sidecar_with_the_table(tmp_path: Path) -> None:
    """A rename that left ``diets.policy.toml`` behind dropped the renamed table to the NONE policy
    and left the sidecar loading as a standalone code set named ``diets.policy``."""
    _with_policy(tmp_path, "diets")
    codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["meals.csv", "meals.policy.toml"]
    sets = load_code_sets(cs_dir)
    assert sorted(sets) == ["meals"]
    assert sets["meals"].policy.kind.value == "passthrough"


def test_rename_refuses_a_target_whose_policy_sidecar_name_is_taken(tmp_path: Path) -> None:
    """A ``meals.policy.toml`` with no ``meals`` table is a standalone code set; a rename to
    ``meals`` would silently turn it into the renamed table's policy, or overwrite it with the
    moving sidecar. Refused, with nothing moved."""
    _with_policy(tmp_path, "diets")
    cs_dir = _codesets(tmp_path)
    taken = cs_dir / "meals.policy.toml"
    taken.write_text('A = "Apple"\n', encoding="utf-8")
    before = {p.name: p.read_bytes() for p in cs_dir.iterdir()}
    with pytest.raises(WiringError, match=r"meals\.policy\.toml"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert {p.name: p.read_bytes() for p in cs_dir.iterdir()} == before


def test_rename_refuses_a_taken_sidecar_name_even_when_the_source_has_no_policy(
    tmp_path: Path,
) -> None:
    """Without a sidecar of its own the renamed table would still adopt the standalone
    ``meals.policy.toml`` as its policy, and that code set would vanish."""
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    cs_dir = _codesets(tmp_path)
    (cs_dir / "meals.policy.toml").write_text('A = "Apple"\n', encoding="utf-8")
    with pytest.raises(WiringError, match=r"meals\.policy\.toml"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "meals.policy.toml"]


def test_rename_validates_the_table_before_moving_it(tmp_path: Path) -> None:
    """The injected ``validate`` is the loader's word on the table and its policy, and a refusal
    moves nothing (BACKLOG #5776, S10-52: the callback was accepted and never called)."""
    _with_policy(tmp_path, "diets")
    seen: list[Path] = []

    def refuse(path: Path) -> None:
        seen.append(path)
        raise WiringError("refused by validate")

    cs_dir = _codesets(tmp_path)
    with pytest.raises(WiringError, match="refused by validate"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=refuse)
    assert [p.name for p in seen] == ["diets.csv"]
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml"]


def test_rename_moves_the_sidecar_back_when_the_referent_rewrite_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rollback after a failed referent write puts the table AND its sidecar back."""
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch)
    with pytest.raises(WiringError, match="moved back"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml"]


def test_rename_moves_the_table_back_when_the_sidecar_move_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The table and its policy never end up under different names."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.replace_generated

    def refuse_sidecar(staged: Path, live: Path) -> None:
        if staged.name.endswith(".policy.toml"):
            raise PermissionError(13, "denied")
        real(staged, live)

    monkeypatch.setattr(restricted_file, "replace_generated", refuse_sidecar)
    with pytest.raises(WiringError, match=r"meals\.policy\.toml"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml"]


def test_rename_moves_the_table_back_when_the_sidecar_move_is_interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Ctrl-C between the table move and the sidecar move does not leave the pair split."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.replace_generated

    def interrupt_sidecar(staged: Path, live: Path) -> None:
        if staged.name.endswith(".policy.toml"):
            raise KeyboardInterrupt
        real(staged, live)

    monkeypatch.setattr(restricted_file, "replace_generated", interrupt_sidecar)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml"]


def test_rename_split_pair_error_says_where_each_file_is_and_where_they_belong(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sidecar move and the table's move back both fail: the error names the layout and the
    old name the unrewritten references still read."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.replace_generated

    def refuse_all_but_first(staged: Path, live: Path) -> None:
        if staged.name == "diets.csv":
            real(staged, live)
            return
        raise PermissionError(13, "denied")

    monkeypatch.setattr(restricted_file, "replace_generated", refuse_all_but_first)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    message = str(err.value)
    assert "the table is codesets/meals.csv and its policy codesets/diets.policy.toml" in message
    assert (
        "put the table back as codesets/diets.csv, and any policy as codesets/diets.policy.toml"
        in message
    )


def test_rename_reads_what_moved_when_interrupted_after_the_sidecar_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An interrupt that lands after the sidecar's replace finished moves both files back, not
    the table alone."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.replace_generated
    fired: list[str] = []

    def interrupt_after_sidecar(staged: Path, live: Path) -> None:
        real(staged, live)
        if staged.name == "diets.policy.toml" and not fired:
            fired.append(staged.name)
            raise KeyboardInterrupt

    monkeypatch.setattr(restricted_file, "replace_generated", interrupt_after_sidecar)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert fired == ["diets.policy.toml"]
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml"]


def test_rename_interrupted_in_the_referent_write_moves_the_sidecar_back_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rename's interrupt rollback (no reference left rewritten) puts table and policy back."""
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch, interrupt=True)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml"]


def test_rename_refuses_a_folder_at_the_target_sidecar_name(tmp_path: Path) -> None:
    _with_policy(tmp_path, "diets")
    (_codesets(tmp_path) / "meals.policy.toml").mkdir()
    with pytest.raises(WiringError, match=r"meals\.policy\.toml already exists"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert (_codesets(tmp_path) / "diets.csv").is_file()


@pytest.mark.parametrize("taken", ["meals.csv", "meals.toml"])
def test_rename_refuses_a_folder_at_a_target_table_name(tmp_path: Path, taken: str) -> None:
    """A folder named like the new table is not a file, so the table check missed it: the move
    then failed with a misleading access error, or left ``meals.csv`` beside a ``meals.toml``
    folder."""
    _with_policy(tmp_path, "diets")
    cs_dir = _codesets(tmp_path)
    (cs_dir / taken).mkdir()
    with pytest.raises(WiringError, match=rf"codesets/{taken} already exists and is not a code"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.csv", "diets.policy.toml", taken]


def _case_sensitive(directory: Path) -> bool:
    """Whether ``directory`` keeps two names that differ only in case apart, measured there."""
    probe = directory / "case-probe.txt"
    probe.write_bytes(b"")
    try:
        return not (directory / "CASE-PROBE.TXT").exists()
    finally:
        probe.unlink()


def _table_files(cs_dir: Path, *names: str) -> None:
    """Write each table ``names`` under its exact spelling (``meals.CSV``), and check the listing
    spells it so: a case-insensitive file system would answer a probe of either spelling."""
    for name in names:
        body = "code,value\nA,Apple\n" if name.lower().endswith(".csv") else 'A = "Apple"\n'
        (cs_dir / name).write_text(body, encoding="utf-8")
    listed = os.listdir(cs_dir)
    assert all(name in listed for name in names), listed


def _codesets_on(tmp_path: Path, *, case_sensitive: bool) -> Path:
    """The codesets directory, made; the test skips unless its file system is ``case_sensitive``:
    only a case-sensitive one holds a case-variant table beside another, and only a
    case-insensitive one opens ``meals.CSV`` as ``meals.csv``."""
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir(exist_ok=True)
    if _case_sensitive(cs_dir) != case_sensitive:
        pytest.skip(f"needs a file system with case_sensitive={case_sensitive}")
    return cs_dir


def test_rename_refuses_a_table_whose_extension_differs_only_in_case(tmp_path: Path) -> None:
    """The loader reads ``meals.CSV`` as table ``meals``; a case-sensitive file system keeps it
    apart from ``meals.csv``, so the exact-name probe alone missed it."""
    cs_dir = _codesets_on(tmp_path, case_sensitive=True)
    _with_policy(tmp_path, "diets")
    _table_files(cs_dir, "meals.CSV")
    with pytest.raises(WiringError, match=r"duplicate code set name 'meals'"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml", "meals.CSV"]


def test_upsert_refuses_a_table_whose_extension_differs_only_in_case(tmp_path: Path) -> None:
    """An edit beside ``meals.TOML`` would write ``meals.csv``, a duplicate stem the loader
    refuses. A lone ``meals.CSV`` is no such case: the edit overwrites it (see
    ``test_edit_of_a_lone_upper_case_table_on_a_case_sensitive_system_overwrites_it``)."""
    cs_dir = _codesets_on(tmp_path, case_sensitive=True)
    _table_files(cs_dir, "meals.TOML")
    with pytest.raises(WiringError, match=r"duplicate code set name 'meals'"):
        codeset_edit.upsert_code_set(
            tmp_path, "meals", ["code", "value"], [["B", "Banana"]], validate=_validate
        )
    assert sorted(os.listdir(cs_dir)) == ["meals.TOML"]


def test_upsert_refuses_a_case_variant_csv_beside_the_csv_edited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``meals.CSV`` beside ``meals.csv`` is a second table of stem ``meals``, which the loader
    refuses, so an edit of ``meals.csv`` refuses rather than write it. Only a case-sensitive file
    system holds both; elsewhere the listing is made to show ``meals.CSV`` too, which is what such
    a file system lists, so the test discriminates on Windows as well."""
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    if _case_sensitive(cs_dir):
        _table_files(cs_dir, "meals.csv", "meals.CSV")
    else:
        _table_files(cs_dir, "meals.csv")
        real_iterdir = Path.iterdir

        def listing(self: Path) -> Iterator[Path]:
            yield from real_iterdir(self)
            if self == cs_dir:
                yield self / "meals.CSV"

        monkeypatch.setattr(Path, "iterdir", listing)
    before = (cs_dir / "meals.csv").read_bytes()
    with pytest.raises(WiringError, match=r"duplicate code set name 'meals'"):
        codeset_edit.upsert_code_set(
            tmp_path, "meals", ["code", "value"], [["B", "Banana"]], validate=_validate
        )
    assert (cs_dir / "meals.csv").read_bytes() == before


@pytest.mark.parametrize("survivor", ["diets.TOML", "diets.CSV"])
def test_remove_keeps_a_sidecar_a_case_variant_table_still_reads(
    tmp_path: Path, survivor: str
) -> None:
    """Clearing a duplicate stem whose survivor is ``diets.TOML`` or ``diets.CSV`` keeps its
    policy."""
    cs_dir = _codesets_on(tmp_path, case_sensitive=True)
    _with_policy(tmp_path, "diets")
    _table_files(cs_dir, survivor)
    codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == sorted([survivor, "diets.policy.toml"])


def test_remove_of_a_lone_upper_case_table_removes_its_sidecar(tmp_path: Path) -> None:
    """On a case-insensitive file system ``meals.CSV`` is the table removed, not a second one
    beside it: its sidecar must go with it, or it loads as code set ``meals.policy``."""
    cs_dir = _codesets_on(tmp_path, case_sensitive=False)
    _table_files(cs_dir, "meals.CSV")
    (cs_dir / "meals.policy.toml").write_text('kind = "passthrough"\n', encoding="utf-8")
    assert sorted(os.listdir(cs_dir)) == ["meals.CSV", "meals.policy.toml"]
    codeset_edit.remove_code_set(tmp_path, "meals", validate=_validate)
    assert os.listdir(cs_dir) == []


def test_edit_of_a_lone_upper_case_table_overwrites_it(tmp_path: Path) -> None:
    """On a case-insensitive file system an edit of ``meals`` writes ``meals.CSV`` itself, which
    is no duplicate of the table edited."""
    cs_dir = _codesets_on(tmp_path, case_sensitive=False)
    _table_files(cs_dir, "meals.CSV")
    codeset_edit.upsert_code_set(
        tmp_path, "meals", ["code", "value"], [["B", "Banana"]], validate=_validate
    )
    listed = os.listdir(cs_dir)
    assert [name.lower() for name in listed] == ["meals.csv"]
    table = load_code_sets(cs_dir)["meals"]
    assert list(table) == ["B"] and table["B"] == "Banana"


def _probe_by_listed_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the editor's file probe answer as a case-sensitive file system does: a name is a file
    only when its directory lists it under that exact spelling, so ``diets.csv`` does not open
    ``diets.CSV``. On a case-sensitive file system this changes nothing."""
    from collections.abc import Callable

    from messagefoundry.config import atomic_edit

    real = atomic_edit.is_file

    def exact(path: Path, *, refused_error: Callable[[str], Exception] | None) -> bool:
        return real(path, refused_error=refused_error) and path.name in os.listdir(path.parent)

    monkeypatch.setattr(atomic_edit, "is_file", exact)


def test_show_finds_a_lone_table_whose_extension_is_upper_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5776 step 9: the loader reads ``diets.CSV`` as table ``diets``, but the editor
    probed only ``diets.csv`` and ``diets.toml``, so on a case-sensitive file system show, rename
    and remove said there was no such code set."""
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    _table_files(cs_dir, "diets.CSV")
    _probe_by_listed_name(monkeypatch)
    shown = codeset_edit.show_code_set(tmp_path, "diets")
    assert shown["format"] == "csv" and shown["rows"] == [["A", "Apple"]]


def test_rename_and_remove_find_a_lone_table_whose_extension_is_upper_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5776 step 9: rename keeps the table's own extension, and its sidecar goes with
    it; remove then deletes both."""
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    _table_files(cs_dir, "diets.CSV")
    (cs_dir / "diets.policy.toml").write_text('kind = "passthrough"\n', encoding="utf-8")
    _probe_by_listed_name(monkeypatch)
    codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["meals.CSV", "meals.policy.toml"]
    codeset_edit.remove_code_set(tmp_path, "meals", validate=_validate)
    assert os.listdir(cs_dir) == []


def _refuse_back(
    monkeypatch: pytest.MonkeyPatch, refused: str, *, interrupt: bool = False
) -> list[str]:
    """Let every move succeed until ``refused`` is moved back from its new name; that one is
    refused (or interrupted). Returns the moves made, by source name."""
    from messagefoundry import restricted_file

    real = restricted_file.replace_generated
    moves: list[str] = []

    def replace(staged: Path, live: Path) -> None:
        moves.append(staged.name)
        if staged.name == refused:
            if interrupt:
                raise KeyboardInterrupt
            raise PermissionError(13, "denied")
        real(staged, live)

    monkeypatch.setattr(restricted_file, "replace_generated", replace)
    return moves


def _fail_referent_write(monkeypatch: pytest.MonkeyPatch, *, interrupt: bool = False) -> None:
    from messagefoundry.config import impact

    def fail(_prepared: object) -> list[object]:
        if interrupt:
            raise KeyboardInterrupt
        raise impact.RenameWriteError("write failed", [])

    monkeypatch.setattr(impact, "write_rename", fail)


def test_rename_move_back_with_a_refused_table_is_not_undone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The move back after a failed referent write moves the sidecar first and is never itself
    undone: with its table half refused, the policy stays under the name the references read and
    the error says where each file is. The reused forward move's undo used to carry what had moved
    back to the NEW name again. The layout left fails to load rather than running with the wrong
    policy."""
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch)
    moves = _refuse_back(monkeypatch, "meals.csv")
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert moves == ["diets.csv", "diets.policy.toml", "meals.policy.toml", "meals.csv"]
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.policy.toml", "meals.csv"]
    message = str(err.value)
    assert "the table is codesets/meals.csv and its policy codesets/diets.policy.toml" in message
    assert message.count("the table is") == 1
    assert "put it back as codesets/diets.csv and codesets/diets.policy.toml" in message
    assert "diets" not in load_code_sets(cs_dir)


def test_rename_move_back_with_a_refused_sidecar_keeps_the_pair_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A move back whose sidecar half, the first, fails moves no table: the pair stays together
    under the new name, never a table under the old name without its policy."""
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch)
    moves = _refuse_back(monkeypatch, "meals.policy.toml")
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert moves == ["diets.csv", "diets.policy.toml", "meals.policy.toml"]
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["meals.csv", "meals.policy.toml"]
    assert "the table is codesets/meals.csv and its policy codesets/meals.policy.toml" in str(
        err.value
    )


def _referrer_module(n: str) -> str:
    """A config module whose handler names code set ``diets``, with its own connection names."""
    # The names are built first so this source holds no literal factory call that the shipped
    # connection-name census in test_api_input_validation.py would read as a real name.
    ib, ob = f"IB_{n}", f"OB_{n}"
    return (
        "from messagefoundry import MLLP, Send, code_set, handler, inbound, outbound, router\n"
        "\n"
        f'inbound({ib!r}, MLLP(port={2700 + ord(n)}), router="r_{n}")\n'
        f'outbound({ob!r}, MLLP(host="127.0.0.1", port={6300 + ord(n)}))\n'
        "\n"
        "\n"
        f'@router("r_{n}")\n'
        f"def r_{n}(msg):\n"
        f'    return ["h_{n}"]\n'
        "\n"
        "\n"
        f'@handler("h_{n}")\n'
        f"def h_{n}(msg):\n"
        '    label = code_set("diets").get("A")\n'
        f"    return Send({ob!r}, msg)\n"
    )


def _unrestored_write(monkeypatch: pytest.MonkeyPatch, *, rewrite: bool) -> None:
    """A referent write that leaves ``mod_a.py`` unrestored: rewritten to the new name with
    ``rewrite``, else still holding what the plan read."""
    from messagefoundry.config import impact

    def fail(prepared: impact.PreparedRename) -> list[object]:
        (file,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_a.py")]
        if rewrite:
            Path(file).write_bytes(next(new for f, _raw, new in prepared.files if f == file))
        # The wording write_rename uses, which says the file still holds the new name.
        raise impact.RenameWriteError(
            f"cannot apply the rename of code_set 'diets': writing {file} failed "
            f"(PermissionError), so the files already written were restored; these still hold "
            f"the new name: {file}",
            [file],
        )

    monkeypatch.setattr(impact, "write_rename", fail)


def _with_referrers(tmp_path: Path) -> Path:
    _with_policy(tmp_path, "diets")
    for n in ("a", "b"):
        (tmp_path / f"mod_{n}.py").write_text(_referrer_module(n), encoding="utf-8", newline="")
    return _codesets(tmp_path)


def test_rename_write_with_an_unrestored_reference_keeps_the_code_set_under_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reference the failed write could not restore still names the new table, so moving the
    pair back would take the table from under it: it stays, and the error says which reference
    reads which name, and where the pair belongs under the old name, config-relative."""
    cs_dir = _with_referrers(tmp_path)
    _unrestored_write(monkeypatch, rewrite=True)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    assert 'code_set("meals")' in (tmp_path / "mod_a.py").read_text(encoding="utf-8")
    message = str(err.value)
    assert "may still name 'meals': mod_a.py." in message
    assert "these name 'diets': mod_b.py." in message
    assert "stays as codesets/meals.csv and codesets/meals.policy.toml" in message
    assert "put it back as codesets/diets.csv and codesets/diets.policy.toml" in message
    assert str(tmp_path) not in message


def test_rename_write_with_an_unrestored_reference_names_an_unreadable_one_as_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reference left byte-identical whose read returns ``None`` after the failed write is not
    known to have changed: the refusal says it changed otherwise or could not be read."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)
    real_read = impact._read_or_none
    failed: list[bool] = []

    def fail(prepared: impact.PreparedRename) -> list[object]:
        (file,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_a.py")]
        Path(file).write_bytes(next(new for f, _raw, new in prepared.files if f == file))
        failed.append(True)
        raise impact.RenameWriteError(f"writing {file} failed", [file])

    def unreadable_b(file: str) -> bytes | None:
        if failed and file.endswith("mod_b.py"):
            return None
        return real_read(file)

    monkeypatch.setattr(impact, "write_rename", fail)
    monkeypatch.setattr(impact, "_read_or_none", unreadable_b)
    before = (tmp_path / "mod_b.py").read_bytes()
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    monkeypatch.undo()
    assert (tmp_path / "mod_b.py").read_bytes() == before, "control: mod_b.py is unchanged"
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    message = str(err.value)
    assert "may still name 'meals': mod_a.py." in message
    assert "these changed otherwise or could not be read and may name either table: mod_b.py" in (
        message
    )


def test_rename_write_with_an_unrestored_but_unchanged_reference_moves_the_code_set_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file the write reports unrestored that still reads as the plan read it, such as one whose
    own write failed before it changed, names the old table: the pair moves back to it."""
    cs_dir = _with_referrers(tmp_path)
    _unrestored_write(monkeypatch, rewrite=False)
    with pytest.raises(WiringError, match="moved back to codesets/diets.csv"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]


def test_rename_moved_back_after_a_reread_does_not_say_a_file_holds_the_new_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once the re-read finds the reported file unchanged, the write's own text, which says it
    still holds the new name and carries its host path, is false: the error says the file names
    the old table, config-relative, and that the pair moved back."""
    _with_referrers(tmp_path)
    _unrestored_write(monkeypatch, rewrite=False)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    message = str(err.value)
    assert "still hold the new name" not in message
    assert str(tmp_path) not in message
    assert "still read as before the rename and name 'diets': mod_a.py." in message
    assert message.endswith("moved back to codesets/diets.csv and codesets/diets.policy.toml")


def test_rename_interrupted_while_rereading_an_unrestored_reference_logs_and_keeps_the_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An interrupt during the re-read cannot tell which name the reference holds, so the pair
    stays under the new name and the ERROR log says where each file is, config-relative."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)
    _unrestored_write(monkeypatch, rewrite=True)

    def interrupt(_prepared: object) -> list[str]:
        raise KeyboardInterrupt

    monkeypatch.setattr(impact, "rewritten_files", interrupt)
    monkeypatch.setattr(impact, "file_states", interrupt)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(KeyboardInterrupt),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    assert "stays as codesets/meals.csv and codesets/meals.policy.toml" in caplog.text
    assert "may name 'meals': mod_a.py; these name 'diets': mod_b.py" in caplog.text
    assert str(tmp_path) not in caplog.text


def _cut_once(
    monkeypatch: pytest.MonkeyPatch, owner: object, attr: str, cs_dir: Path
) -> list[list[str]]:
    """Make ``owner.attr`` raise ``KeyboardInterrupt`` on its first call, then behave as before.
    Returns the codesets listing seen at the cut, so a test can show the table had moved."""
    real = getattr(owner, attr)
    seen: list[list[str]] = []

    def once(*args: object, **kwargs: object) -> object:
        if not seen:
            seen.append(sorted(os.listdir(cs_dir)))
            raise KeyboardInterrupt
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, attr, once)
    return seen


def test_rename_interrupted_while_rereading_moves_the_table_back_once_a_read_tells(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5776 step 2: an interrupt during the re-read of an unrestored reference used to
    keep the table under the new name, even when every reference still named the old one. The
    references are read once more, and none is rewritten, so the pair moves back."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)
    _unrestored_write(monkeypatch, rewrite=False)
    seen = _cut_once(monkeypatch, impact, "rewritten_files", cs_dir)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert seen == [["meals.csv", "meals.policy.toml"]], "control: the cut came after the move"
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]


def test_rename_interrupted_while_building_the_error_still_settles_the_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5776 step 1: an interrupt after the re-read, while the error names the files, used
    to leave the table under the new name with nothing logged, though every reference read the old
    name. It now settles as an interrupt in the write does: the pair moves back."""
    cs_dir = _with_referrers(tmp_path)
    _unrestored_write(monkeypatch, rewrite=False)
    seen = _cut_once(monkeypatch, codeset_edit, "_reference_split", cs_dir)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert seen == [["meals.csv", "meals.policy.toml"]], "control: the cut came after the move"
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]


def test_rename_cut_off_by_an_error_logs_it_as_one_not_as_an_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5776 step 3: an unexpected error in the reference write was logged as
    "interrupted". It is logged as a failure, by its type, with the table kept under the new name
    a rewritten reference reads."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)

    def fail(prepared: impact.PreparedRename) -> list[object]:
        (file,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_a.py")]
        Path(file).write_bytes(next(new for f, _raw, new in prepared.files if f == file))
        raise RuntimeError(f"synthetic failure at {file}")

    monkeypatch.setattr(impact, "write_rename", fail)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(RuntimeError),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    assert "code set rename failed (RuntimeError), so the code set stays as" in caplog.text
    assert "rewritten to name 'meals': mod_a.py;" in caplog.text
    assert "interrupted" not in caplog.text
    assert str(tmp_path) not in caplog.text


def test_rename_restored_write_error_names_the_files_config_relative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5776 step 4: on the path where every file was restored, the error carried the
    write's own text, which names each reference by its host path. The path is config-relative."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)

    def fail(prepared: impact.PreparedRename) -> list[object]:
        (file,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_a.py")]
        raise impact.RenameWriteError(
            f"cannot apply the rename of code_set 'diets': writing {file} failed "
            "(PermissionError), so the files already written were restored",
            [],
        )

    monkeypatch.setattr(impact, "write_rename", fail)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    message = str(err.value)
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]
    assert "writing mod_a.py failed (PermissionError)" in message
    assert str(tmp_path) not in message


def test_rename_cut_twice_after_a_fully_restored_write_still_moves_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A write that restored every file and said so leaves the references naming the old table,
    so a cut while its error is built, then another in the re-read, still moves the pair back."""
    from messagefoundry.config import impact

    cs_dir = _with_policy(tmp_path, "diets").parent
    _fail_referent_write(monkeypatch)
    seen = _cut_once(monkeypatch, codeset_edit._RenameUndo, "_relative", cs_dir)

    def reread(_prepared: object) -> list[str]:
        raise KeyboardInterrupt

    monkeypatch.setattr(impact, "rewritten_files", reread)
    monkeypatch.setattr(impact, "file_states", reread)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(KeyboardInterrupt),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert seen == [["meals.csv", "meals.policy.toml"]]
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]
    assert "the failed write reported no file left rewritten" in caplog.text
    assert "the write had restored every file" not in caplog.text


def test_rename_restored_write_error_drops_a_repr_rendered_config_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An OSError's text renders a path by ``repr``; that form of the config dir goes too."""
    from messagefoundry.config import impact

    _with_policy(tmp_path, "diets")
    lock = tmp_path / "sub" / ".mefor-edit.lock"

    def fail(_prepared: object) -> list[object]:
        raise impact.RenameWriteError(
            f"cannot take the config edit lock for the rename ({OSError(28, 'full', str(lock))})",
            [],
        )

    monkeypatch.setattr(impact, "write_rename", fail)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert str(tmp_path) not in str(err.value)
    assert repr(str(tmp_path))[1:-1] not in str(err.value)


def test_a_case_variant_table_linked_out_of_the_folder_is_not_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``diets.CSV`` as a link to a table outside ``codesets/`` is refused as ``diets.csv`` is."""
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    outside = tmp_path / "outside.csv"
    outside.write_text("code,value\nA,Apple\n", encoding="utf-8")
    try:
        (cs_dir / "diets.CSV").symlink_to(outside)
    except OSError:
        pytest.skip("this host cannot create a symbolic link")
    _probe_by_listed_name(monkeypatch)
    with pytest.raises(WiringError, match="escapes the codesets directory"):
        codeset_edit.show_code_set(tmp_path, "diets")


def test_rename_restored_write_error_drops_the_config_dir_from_other_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lock refusal's text names the lock file, which is no referencing file, by its host path;
    that path goes relative too."""
    from messagefoundry.config import impact

    _with_policy(tmp_path, "diets")
    lock = tmp_path / "sub" / ".mefor-edit.lock"

    def fail(_prepared: object) -> list[object]:
        raise impact.RenameWriteError(
            f"cannot take the config edit lock for the rename (it holds {lock}). Nothing was "
            "written",
            [],
        )

    monkeypatch.setattr(impact, "write_rename", fail)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    message = str(err.value)
    assert str(tmp_path) not in message
    assert f"it holds sub{os.sep}.mefor-edit.lock" in message


def test_rename_refuses_a_folder_at_an_upper_case_target(tmp_path: Path) -> None:
    """A source spelled ``diets.CSV`` renames to ``meals.CSV``; a folder of that name refuses
    the rename before anything moves, naming it config-relative. Only a case-sensitive file
    system discriminates: elsewhere the ``meals.csv`` check already finds the folder."""
    cs_dir = _codesets_on(tmp_path, case_sensitive=True)
    _table_files(cs_dir, "diets.CSV")
    (cs_dir / "meals.CSV").mkdir()
    with pytest.raises(WiringError, match=r"codesets/meals\.CSV already exists and is not a code"):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["diets.CSV", "meals.CSV"]


def test_edit_of_a_lone_upper_case_table_on_a_case_sensitive_system_overwrites_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once show finds ``diets.CSV``, a save of it must write that file, not refuse it as a
    duplicate of the ``diets.csv`` it would otherwise write beside it."""
    cs_dir = _codesets(tmp_path)
    cs_dir.mkdir()
    _table_files(cs_dir, "diets.CSV")
    _probe_by_listed_name(monkeypatch)
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["B", "Banana"]], validate=_validate
    )
    assert os.listdir(cs_dir) == ["diets.CSV"]
    assert codeset_edit.show_code_set(tmp_path, "diets")["rows"] == [["B", "Banana"]]


def test_rename_move_back_names_the_sidecar_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert str(err.value).endswith(
        "moved back to codesets/diets.csv and codesets/diets.policy.toml"
    )


def test_rename_interrupted_with_a_refused_table_move_back_logs_where_each_file_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An interrupt's move back that fails half way stays half way, and the ERROR log names each
    file relative to the config dir, never with the host path."""
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch, interrupt=True)
    _refuse_back(monkeypatch, "meals.csv")
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(KeyboardInterrupt),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.policy.toml", "meals.csv"]
    assert "the table is codesets/meals.csv and its policy codesets/diets.policy.toml" in (
        caplog.text
    )
    assert "moving the code set back failed (PermissionError)" in caplog.text
    assert str(tmp_path) not in caplog.text


def test_rename_second_interrupt_during_the_move_back_does_not_undo_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A second Ctrl-C while the table and policy move back after a failed referent write does
    not carry what moved back to the new name again, and logs where each file is."""
    _with_policy(tmp_path, "diets")
    _fail_referent_write(monkeypatch)
    _refuse_back(monkeypatch, "meals.csv", interrupt=True)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(KeyboardInterrupt),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.policy.toml", "meals.csv"]
    assert "the table is codesets/meals.csv and its policy codesets/diets.policy.toml" in (
        caplog.text
    )
    assert "they belong as codesets/diets.csv and codesets/diets.policy.toml" in caplog.text
    assert str(tmp_path) not in caplog.text


def test_rename_rollback_fails_closed_on_an_unreadable_stat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rollback after a refused sidecar move reads a stat that fails as unknown, not absent:
    it moves nothing over a file it cannot see and says where the files may be."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real_replace = restricted_file.replace_generated

    def refuse_sidecar(staged: Path, live: Path) -> None:
        if staged.name.endswith(".policy.toml"):
            raise PermissionError(13, "denied")
        real_replace(staged, live)

    monkeypatch.setattr(restricted_file, "replace_generated", refuse_sidecar)
    real_lstat = Path.lstat

    def lstat(self: Path) -> object:
        if self.name == "diets.csv":
            raise PermissionError(13, "denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(WiringError, match="No reference was rewritten") as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert "could not be read" in str(err.value)
    monkeypatch.undo()
    cs_dir = _codesets(tmp_path)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.policy.toml", "meals.csv"]


# --- remove ------------------------------------------------------------------


def test_remove_deletes_file(tmp_path: Path) -> None:
    codeset_edit.upsert_code_set(
        tmp_path, "diets", ["code", "value"], [["A", "Apple"]], validate=_validate
    )
    result = codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert result == {"op": "remove", "name": "diets"}
    assert not (_codesets(tmp_path) / "diets.csv").exists()


def test_remove_deletes_the_policy_sidecar_with_the_table(tmp_path: Path) -> None:
    """A remove that left ``diets.policy.toml`` behind turned it into a standalone code set
    ``diets.policy`` (a policy file is not a table) the next load would read (BACKLOG #5776)."""
    _with_policy(tmp_path, "diets")
    codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert list(_codesets(tmp_path).iterdir()) == []


def test_remove_takes_a_sidecar_already_gone_as_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sidecar another tool deleted between the decision and the unlink is not a failure."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.unlink_generated

    def gone_first(path: Path) -> None:
        if path.name == "diets.policy.toml":
            real(path)
        real(path)

    monkeypatch.setattr(restricted_file, "unlink_generated", gone_first)
    assert codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)["op"] == "remove"
    assert list(_codesets(tmp_path).iterdir()) == []


def test_remove_keeps_a_sidecar_a_second_same_stem_table_still_reads(tmp_path: Path) -> None:
    """Clearing a duplicate stem removes one table; the survivor keeps its policy."""
    sidecar = _with_policy(tmp_path, "diets")
    cs_dir = _codesets(tmp_path)
    (cs_dir / "diets.toml").write_text('A = "Apple"\n', encoding="utf-8")
    codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert sorted(p.name for p in cs_dir.iterdir()) == ["diets.policy.toml", "diets.toml"]
    assert sidecar.is_file()
    assert load_code_sets(cs_dir)["diets"].policy.kind.value == "passthrough"


def test_remove_names_a_sidecar_it_could_not_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The table is gone and the orphan sidecar is reported by name, as a WiringError."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.unlink_generated

    def refuse_sidecar(path: Path) -> None:
        if path.name.endswith(".policy.toml"):
            raise OSError(5, "I/O error")
        real(path)

    monkeypatch.setattr(restricted_file, "unlink_generated", refuse_sidecar)
    with pytest.raises(
        WiringError, match=r"was removed, but its policy sidecar diets\.policy\.toml"
    ):
        codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert [p.name for p in _codesets(tmp_path).iterdir()] == ["diets.policy.toml"]


def test_remove_interrupted_after_the_table_unlink_still_drops_the_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.unlink_generated

    def interrupt_after_table(path: Path) -> None:
        real(path)
        if path.name == "diets.csv":
            raise KeyboardInterrupt

    monkeypatch.setattr(restricted_file, "unlink_generated", interrupt_after_table)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert list(_codesets(tmp_path).iterdir()) == []


def test_remove_interrupted_in_the_sidecar_unlink_still_drops_the_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Ctrl-C that cuts off the sidecar's own unlink does not leave it loading as a code set."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.unlink_generated
    fired: list[str] = []

    def interrupt_sidecar_once(path: Path) -> None:
        if path.name == "diets.policy.toml" and not fired:
            fired.append(path.name)
            raise KeyboardInterrupt
        real(path)

    monkeypatch.setattr(restricted_file, "unlink_generated", interrupt_sidecar_once)
    with pytest.raises(KeyboardInterrupt):
        codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert fired == ["diets.policy.toml"]
    assert list(_codesets(tmp_path).iterdir()) == []


@pytest.mark.parametrize("cut", ["diets.csv", "diets.policy.toml"])
def test_remove_interrupted_with_an_undeletable_sidecar_logs_config_relative_names(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    cut: str,
) -> None:
    """The sidecar left behind after an interrupt is logged as ``codesets/<name>``; an error text
    that carries the host path never reaches the log."""
    from messagefoundry import restricted_file

    _with_policy(tmp_path, "diets")
    real = restricted_file.unlink_generated
    fired: list[str] = []

    def unlink(path: Path) -> None:
        if path.name == "diets.policy.toml" and fired:
            raise OSError(5, "I/O error", str(path))
        if path.name == "diets.csv":
            real(path)
        if path.name == cut:
            fired.append(path.name)
            raise KeyboardInterrupt

    monkeypatch.setattr(restricted_file, "unlink_generated", unlink)
    monkeypatch.setattr(
        codeset_edit,
        "_code_set_referrers",
        lambda _config, _name: [{"referrer_kind": "router", "referrer": "r_adt"}],
    )
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(KeyboardInterrupt),
    ):
        codeset_edit.remove_code_set(tmp_path, "diets", validate=_validate)
    assert [p.name for p in _codesets(tmp_path).iterdir()] == ["diets.policy.toml"]
    assert "codesets/diets.policy.toml" in caplog.text
    assert "these still reference it: router 'r_adt'" in caplog.text
    assert str(tmp_path) not in caplog.text


def test_remove_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="no such code set 'nope'"):
        codeset_edit.remove_code_set(tmp_path, "nope", validate=_validate)


def test_remove_missing_name_raises(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="--name is required"):
        codeset_edit.remove_code_set(tmp_path, "", validate=_validate)


def test_remove_rejects_traversal_name_without_deleting_outside_dir(tmp_path: Path) -> None:
    # A traversal name on the delete path must be rejected BEFORE any filesystem touch, or `remove`
    # becomes an arbitrary unlink of any file on disk.
    secret = tmp_path / "secret.csv"
    secret.write_text("code,value\nX,leak\n", encoding="utf-8")
    _codesets(tmp_path).mkdir()
    with pytest.raises(WiringError, match="must not contain a path separator"):
        codeset_edit.remove_code_set(tmp_path, "../secret", validate=_validate)
    # The out-of-dir file still exists (was never unlinked).
    assert secret.exists()


# --- CLI ---------------------------------------------------------------------


def _run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    rc = main(args)
    return rc, capsys.readouterr().out


def test_cli_upsert_then_list_then_show(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    detail = {
        "name": "diets",
        "format": "csv",
        "columns": ["code", "value"],
        "rows": [["A", "Apple"], ["B", "Banana"]],
    }
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    assert rc == 0
    assert json.loads(out) == {"op": "upsert", "name": "diets", "format": "csv", "entries": 2}

    rc, out = _run(["codeset", "list", "--config", str(tmp_path), "--json"], capsys)
    assert rc == 0
    summaries = json.loads(out)
    assert summaries[0]["name"] == "diets" and summaries[0]["shape"] == "scalar"

    rc, out = _run(
        ["codeset", "show", "--config", str(tmp_path), "--name", "diets", "--json"], capsys
    )
    assert rc == 0
    assert json.loads(out)["rows"] == [["A", "Apple"], ["B", "Banana"]]


def test_cli_upsert_without_name_refuses_create_collision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The grid editor OMITS --name when CREATING a new table; the CLI reads that as create-intent
    # (create=--name is None) and refuses to overwrite an existing stem (#240).
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    detail2 = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Avocado"]]}
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail2), "--json"],
        capsys,
    )
    assert rc == 1
    assert "already exists" in json.loads(out)["error"]
    # The existing code set was not overwritten.
    sets = load_code_sets(_codesets(tmp_path))
    assert sets["diets"]["A"] == "Apple"


def test_cli_upsert_with_name_edits_existing_stem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The grid editor passes --name <editName> on an EDIT; the CLI reads that as edit-intent and
    # overwrites the same-stem .csv (create=False).
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    detail2 = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Avocado"]]}
    rc, out = _run(
        [
            "codeset",
            "upsert",
            "--config",
            str(tmp_path),
            "--name",
            "diets",
            "--data",
            json.dumps(detail2),
            "--json",
        ],
        capsys,
    )
    assert rc == 0
    sets = load_code_sets(_codesets(tmp_path))
    assert sets["diets"]["A"] == "Avocado"


def test_cli_upsert_reads_stdin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import io

    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(detail)))
    rc, out = _run(["codeset", "upsert", "--config", str(tmp_path), "--json"], capsys)
    assert rc == 0
    assert json.loads(out)["entries"] == 1


def test_cli_upsert_bad_json_emits_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", "{not json", "--json"], capsys
    )
    assert rc == 1
    assert json.loads(out)["error"].startswith("invalid code set JSON:")


def test_cli_upsert_reports_code_set_json_nested_past_the_decoder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A malformed spec and a too-deep one now share one arm, but they did not always: a
    `RecursionError` is a `RuntimeError`, so the bare `except json.JSONDecodeError` this subcommand
    used to carry could not reach the case the test above covers, and deeply nested `--data` escaped
    uncaught, taking the whole JSON report with it (BACKLOG #1855).

    The conversion is scoped by TYPE, to the `json.loads` call alone, NOT to this subcommand's wide
    `try`: that `try` also wraps `upsert_code_set` and the post-write loader, and a `RecursionError`
    from either is not an `_OperatorJsonError`, so the arm below still does not blame the operator's
    input for it.

    Why, and why the trigger below is manufactured rather than real nesting: `_load_operator_json`
    in `messagefoundry/cli_common.py`. The type facts are pinned once, by the anchor test
    `tests/test_security_cli.py::test_cli_set_reports_security_json_nested_past_the_decoder`.

    RED when: `_load_operator_json`'s `except RecursionError` arm, or `_codeset`'s
    `except _OperatorJsonError` arm, is dropped."""

    def _raise_recursion(*_args: object, **_kwargs: object) -> object:
        raise RecursionError("simulated deep nesting")

    monkeypatch.setattr("messagefoundry.cli_common.json.loads", _raise_recursion)
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", "[]", "--json"], capsys
    )
    monkeypatch.undo()  # restore json.loads before parsing the captured payload with it

    assert rc == 1
    assert json.loads(out)["error"].startswith("code set JSON is nested too deeply to parse")
    assert not _codesets(tmp_path).exists()  # refused before any write


def test_cli_upsert_non_csv_format_emits_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    detail = {"name": "diets", "format": "toml", "columns": ["a", "b"], "rows": []}
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    assert rc == 1
    assert "only CSV code sets are editable here" in json.loads(out)["error"]


def test_cli_upsert_duplicate_key_emits_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "1"], ["A", "2"]]}
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    assert rc == 1
    error = json.loads(out)["error"]
    assert "duplicate key in row 1, first in row 0" in error and "'A'" not in error


def test_cli_upsert_control_char_name_emits_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A control char in the name must surface as a JSON {"error": ...} for the IDE, not crash the CLI
    # with a bare ValueError (embedded NUL) and no stdout.
    detail = {"name": "die\x00ts", "columns": ["code", "value"], "rows": [["A", "B"]]}
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    assert rc == 1
    assert "must not contain control characters" in json.loads(out)["error"]


def test_cli_post_write_reload_failure_emits_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A post-write reload rejection (the loader's own ``CodeSetError``) must surface as a JSON
    ``{"error": ...}`` for the IDE, not crash the CLI with no stdout.

    The handler's validate callback calls ``load_code_set`` directly, which raises ``CodeSetError`` —
    a *sibling* of ``WiringError`` (both subclass ``ValueError``), not a subclass. Patch the loader to
    fail on reload (a divergence the writer's pre-write checks can't always pre-empt) and assert the
    handler catches it and the failed write rolled back (no file left behind)."""
    from messagefoundry.config.code_sets import CodeSetError

    def _reject(path: Path) -> object:
        raise CodeSetError("simulated post-write reload failure")

    monkeypatch.setattr("messagefoundry.config.code_sets.load_code_set", _reject)
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    rc, out = _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    assert rc == 1
    assert json.loads(out)["error"] == "simulated post-write reload failure"
    # The rollback unlinks the brand-new file that failed validation.
    assert not (tmp_path / "codesets" / "diets.csv").exists()


def test_cli_show_missing_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(["codeset", "show", "--config", str(tmp_path), "--json"], capsys)
    assert rc == 1
    assert json.loads(out)["error"] == "--name is required for `codeset show`"


def test_cli_show_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(
        ["codeset", "show", "--config", str(tmp_path), "--name", "nope", "--json"], capsys
    )
    assert rc == 1
    assert json.loads(out)["error"].startswith("no such code set 'nope'")


def test_cli_rename(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    rc, out = _run(
        [
            "codeset",
            "rename",
            "--config",
            str(tmp_path),
            "--name",
            "diets",
            "--to",
            "dmap",
            "--json",
        ],
        capsys,
    )
    assert rc == 0
    assert json.loads(out) == {"op": "rename", "name": "diets", "to": "dmap"}


def test_cli_rename_missing_to(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    rc, out = _run(
        ["codeset", "rename", "--config", str(tmp_path), "--name", "diets", "--json"], capsys
    )
    assert rc == 1
    assert json.loads(out)["error"] == "--to is required for `codeset rename`"


def test_cli_rename_traversal_source_is_a_clean_json_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The CLI adds no name checking of its own, and it is not the only caller: the VS Code grid
    # shells `codeset rename --name <old>` from a webview message. So the refusal must arrive as
    # {"error": ...} on stdout with rc 1: never a traceback, and never a completed move.
    outside = tmp_path / "outside.csv"
    outside.write_text("code,value\nA,moved\n", encoding="utf-8")
    _codesets(tmp_path).mkdir()
    rc, out = _run(
        [
            "codeset",
            "rename",
            "--config",
            str(tmp_path),
            "--name",
            "../outside",
            "--to",
            "stolen",
            "--json",
        ],
        capsys,
    )
    assert rc == 1
    assert "must not contain a path separator" in json.loads(out)["error"]
    assert outside.is_file()
    assert not (_codesets(tmp_path) / "stolen.csv").exists()


def test_cli_remove(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    detail = {"name": "diets", "columns": ["code", "value"], "rows": [["A", "Apple"]]}
    _run(
        ["codeset", "upsert", "--config", str(tmp_path), "--data", json.dumps(detail), "--json"],
        capsys,
    )
    rc, out = _run(
        ["codeset", "remove", "--config", str(tmp_path), "--name", "diets", "--json"], capsys
    )
    assert rc == 0
    assert json.loads(out) == {"op": "remove", "name": "diets"}


def test_cli_remove_missing_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(["codeset", "remove", "--config", str(tmp_path), "--json"], capsys)
    assert rc == 1
    assert json.loads(out)["error"] == "--name is required for `codeset remove`"


def test_cli_list_empty(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(["codeset", "list", "--config", str(tmp_path), "--json"], capsys)
    assert rc == 0
    assert json.loads(out) == []


# --- BACKLOG #5776 step 4, and PR 3135's "another editor's change counts as rewritten" ----------


def test_rename_with_an_unrestored_reference_names_the_write_that_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 4: the rebuilt refusal said only "a reference write failed". Through the real write,
    the second reference's write fails and the first one's restore fails too: the refusal names
    the reference whose write failed, config-relative."""
    from messagefoundry.config import atomic_edit

    cs_dir = _with_referrers(tmp_path)
    real_replace = atomic_edit.replace_validated
    writes: list[str] = []

    def second_write_and_first_restore_fail(
        path: Path, data: bytes, *args: object, **kw: object
    ) -> None:
        writes.append(path.name)
        if len(writes) in (2, 3):
            raise PermissionError(13, "denied")
        real_replace(path, data, *args, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(atomic_edit, "replace_validated", second_write_and_first_restore_fail)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    monkeypatch.undo()
    first, second = writes[0], writes[1]
    assert writes[2] == first, "control: the third write is the first file's restore"
    message = str(err.value)
    assert f"writing the reference {second} failed (PermissionError)" in message
    assert f"may still name 'meals': {first}." in message
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    assert str(tmp_path) not in message


def test_rename_moved_back_after_an_unrestored_report_names_the_write_that_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 4, the move-back branch: a reported-unrestored file that reads as the plan read it
    moves the pair back, and the error names which reference's write failed."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)

    def fail(prepared: impact.PreparedRename) -> list[object]:
        (a,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_a.py")]
        (b,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_b.py")]
        raise impact.RenameWriteError(f"writing {b} failed", [a], b)

    monkeypatch.setattr(impact, "write_rename", fail)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    message = str(err.value)
    assert "writing the reference mod_b.py failed (RenameWriteError)" in message
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]
    assert str(tmp_path) not in message


def test_rename_interrupted_after_another_editor_changed_a_reference_does_not_say_it_was_rewritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Another editor changes ``mod_a.py`` after the plan, then Ctrl-C lands before any reference
    is written. The one left-rewritten rule keeps the table under the new name, but the log said
    ``mod_a.py`` was "left naming 'meals'", which nothing wrote: it says the file may name it."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)
    mod_a = tmp_path / "mod_a.py"

    def edited_then_interrupted(_files: object) -> Iterator[None]:
        mod_a.write_text(mod_a.read_text(encoding="utf-8") + "# another editor\n", "utf-8")
        raise KeyboardInterrupt

    monkeypatch.setattr(impact, "_rename_locks", edited_then_interrupted)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(KeyboardInterrupt),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert 'code_set("diets")' in mod_a.read_text(encoding="utf-8"), "control: nothing rewrote it"
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    assert "left naming" not in caplog.text
    assert "rewritten to name 'meals': none;" in caplog.text
    assert "changed otherwise or unreadable, and may name either table: mod_a.py;" in caplog.text
    assert "these still name 'diets': mod_b.py" in caplog.text
    assert str(tmp_path) not in caplog.text


@pytest.mark.parametrize("cut_from_read", [2, 3])
def test_rename_cut_again_while_reading_the_references_keeps_the_first_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    cut_from_read: int,
) -> None:
    """A second cut while settle reads the references, from the ``cut_from_read``-th file read on,
    neither replaces the error that cut the rename nor logs a "rewritten ... none" group the read
    never made. Settle reads each reference once (two reads here), so a third read, where a
    separate split read used to land, is never reached."""
    from messagefoundry.config import impact

    cs_dir = _with_referrers(tmp_path)
    real_read = impact._read_or_none
    reads: list[str] = []

    def fail(prepared: impact.PreparedRename) -> list[object]:
        (file,) = [f for f, _raw, _new in prepared.files if f.endswith("mod_a.py")]
        Path(file).write_bytes(next(new for f, _raw, new in prepared.files if f == file))
        reads.clear()
        reads.append("armed")
        raise RuntimeError("synthetic failure")

    def read(file: str) -> bytes | None:
        if reads:
            reads.append(file)
            if len(reads) - 1 >= cut_from_read:
                raise KeyboardInterrupt
        return real_read(file)

    monkeypatch.setattr(impact, "write_rename", fail)
    monkeypatch.setattr(impact, "_read_or_none", read)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.config.codeset_edit"),
        pytest.raises(RuntimeError, match="synthetic failure"),
    ):
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    assert sorted(os.listdir(cs_dir)) == ["meals.csv", "meals.policy.toml"]
    assert "rewritten to name 'meals': none" not in caplog.text
    assert "mod_a.py" in caplog.text
    # Positive controls: settle read the references, the cut fired in that read when it was in
    # reach, and a third read was never made.
    assert len(reads) - 1 == min(cut_from_read, 2)
    cut_off = "reading its references again was cut off (interrupted)" in caplog.text
    assert cut_off is (cut_from_read == 2)


def test_rename_whose_failed_write_restored_everything_names_it_as_the_other_branches_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 4: through the real write, the second reference's write is refused and the first is
    restored. The move-back error names the reference whose write failed, config-relative, and
    the OS error under the refusal, as the unrestored branches do."""
    from messagefoundry.config import atomic_edit

    cs_dir = _with_referrers(tmp_path)
    real_replace = atomic_edit.replace_validated
    writes: list[str] = []

    def second_write_fails(path: Path, data: bytes, *args: object, **kw: object) -> None:
        writes.append(path.name)
        if len(writes) == 2:
            raise PermissionError(13, "denied")
        real_replace(path, data, *args, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(atomic_edit, "replace_validated", second_write_fails)
    with pytest.raises(WiringError) as err:
        codeset_edit.rename_code_set(tmp_path, "diets", "meals", validate=_validate)
    monkeypatch.undo()
    message = str(err.value)
    assert (
        f"writing the reference {writes[1]} failed (PermissionError), and any reference written "
        "before it was restored"
    ) in message
    assert message.endswith("moved back to codesets/diets.csv and codesets/diets.policy.toml")
    assert sorted(os.listdir(cs_dir)) == ["diets.csv", "diets.policy.toml"]
    assert str(tmp_path) not in message
