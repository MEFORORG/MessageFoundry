- **The PostgreSQL cluster coordinator's own schema step creates `cluster_config`.** Under
  `[store].schema_management = auto` a clustered PostgreSQL node's coordinator created `nodes`
  and `leader_lease` but not `cluster_config`, the table its config-version reads and bumps
  use, which only the store's schema batch created. It now creates all three, as SQL Server's
  coordinator already did. The store batch still creates the table, so a store open is
  unchanged apart from the order of statements in its batch, which changes the PostgreSQL
  schema hash: under `auto` the next open re-runs the batch, and under `external` the store is
  refused until `provision-schema` runs again. (`BACKLOG #5751`)
