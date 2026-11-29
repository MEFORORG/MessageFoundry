# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5661: the PostgreSQL lease-column migration reads column presence from the current schema.

``information_schema.columns`` lists the columns of every schema the role can see, so a presence
read without a schema filter would find a column in a second MessageFoundry schema in the same
database and skip the ADD COLUMN, and its one-time backfill, in the current one. Every presence
read ``_migrate_lease_columns`` makes filters ``table_schema = current_schema()``, the schema its
unqualified ``ALTER TABLE`` resolves into (engine PR 2682, ``d190ff242e7``). This pins that
statically, so it runs without a database: a read added without the filter fails here. It does not
read the schema check's ``_LIVE_COLUMNS_SQL``, which resolves each table through the search path as
the schema batch's own DDL does, and is not a migration.
"""

from __future__ import annotations

import inspect
import re

from messagefoundry.store.postgres import PostgresStore

_SCOPE = "table_schema = current_schema()"


def _migration_source() -> str:
    # The literal pieces of each SQL string are joined, so a filter split across two string
    # literals is still read as one statement.
    source = inspect.getsource(PostgresStore._migrate_lease_columns)
    return re.sub(r'"\s*\n\s*"', "", source)


def test_every_column_presence_read_is_scoped_to_the_current_schema() -> None:
    source = _migration_source()
    reads = [m.start() for m in re.finditer(r"information_schema\.columns", source)]
    # The positive control: the migration does read column presence, at least once per table it
    # alters, so a census that finds none would prove nothing.
    assert len(reads) >= 5, reads
    for at in reads:
        statement = source[at : source.find('"', at)]
        assert _SCOPE in statement, statement


def test_the_migration_reads_no_other_catalog_for_column_presence() -> None:
    # A presence read through pg_attribute or to_regclass would resolve a table through the search
    # path rather than in the current schema, which is the reading the row's title is about.
    source = _migration_source()
    for catalog in (
        "pg_attribute",
        "to_regclass",
        "pg_catalog.pg_class",
        "information_schema.tables",
    ):
        assert catalog not in source, catalog
