- **The engine-shard config preflight now fails a config whose load raises `SystemExit`.** A config
  module's own `sys.exit()` was already refused, but author code that graph validation reads, such
  as an `accepts=` predicate built from a `functools.partial` subclass, could raise one past the
  loader, and `SystemExit(0)` ended the preflight child with exit 0, so the supervisor would have
  started engine shards on a config that never finished loading. Any exception other than
  `KeyboardInterrupt` that leaves the load is now a failed preflight, reported by its type alone
  when it is not an `Exception` or its message cannot be read. (`BACKLOG #6808`)
