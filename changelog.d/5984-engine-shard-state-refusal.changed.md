- **A config with more than one engine shard is now refused at start over a store that cannot
  converge transform state, which is every store but Postgres.** Each engine shard holds its own
  transform-state cache, and only Postgres pulls a sibling's `SetState` writes into it, so over SQL
  Server an engine shard would serve the state it loaded at its own start for as long as it ran.
  It used to log one WARNING and run anyway. Now `supervise` refuses the fleet before it spawns one,
  and the engine refuses the graph before it builds a runner, at a start or a first load.
  The error names the store and the engine shards. To fix it, set `[store].backend = 'postgres'`,
  or run the config as one engine. One engine, a single-shard config and a cluster node still start.
  The SQL Server engine-shard certification legs are skipped until a SQL Server converge is built.
  See [CONFIGURATION.md](../docs/CONFIGURATION.md). (`BACKLOG #5984`, `#5751`)
