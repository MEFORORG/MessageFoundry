- **Connection policy models validate on assignment, and a `connections.toml` policy refusal
  withholds more of the value.** `BuildupThreshold`, `StallThreshold`, `SaturationThreshold`,
  `BatchConfig`, `ActiveWindow` and `Schedule` now validate an assigned value, so a code-first
  `threshold.max_depth = 0` is refused as construction is. A refused value in a policy table
  (`retry`, `buildup`, `stall`, `batch`, `schedule`) is reported by field path and reason
  without at least pydantic's `input_value`. The active-window `days` and `timezone` refusals,
  an over-long timezone included, no longer quote the value. A validator error that is not a
  pydantic refusal is reported by its type alone. A validator's own message is still shown as
  written. (`BACKLOG #5778`)
