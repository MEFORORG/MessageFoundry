- **The PostgreSQL cluster coordinator's own schema step creates `cluster_config`.** Under
  `[store].schema_management = auto` a clustered PostgreSQL node's coordinator created `nodes`
  and `leader_lease` but not `cluster_config`, the table its config-version reads and bumps
  use, which only the store's schema batch created. It now creates all three, as SQL Server's
  coordinator already did. The store batch still creates the table. The order of its batch,
  and the text of the moved statement, change, so the PostgreSQL schema hash changes: under `auto` the next open re-runs the batch, and under `external` the store is
  refused until `provision-schema` runs again. (`BACKLOG #5751`)
