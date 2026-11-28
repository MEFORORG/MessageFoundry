- **Connection policy models validate on assignment, and a `connections.toml` policy refusal
  no longer quotes the value.** `BuildupThreshold`, `StallThreshold`, `SaturationThreshold`,
  `BatchConfig`, `ActiveWindow` and `Schedule` now validate an assigned value, so a code-first
  `threshold.max_depth = 0` is refused as construction is, and the three thresholds and
  `RetryPolicy` refuse a misspelt keyword instead of dropping it. A refused value in a policy table
  (`retry`, `buildup`, `stall`, `batch`, `schedule`) is reported by field path and reason without
  pydantic's `input_value`, and the active-window `days` and `timezone` refusals no longer quote
  the value. (`BACKLOG #5778`)
