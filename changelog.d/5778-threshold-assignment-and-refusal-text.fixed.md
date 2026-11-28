The connection policy models (`BuildupThreshold`, `StallThreshold`, `SaturationThreshold`,
`BatchConfig`, `ActiveWindow` and `Schedule`) now validate on assignment, so a code-first
`threshold.max_depth = 0` is refused as construction is. A refused value in a `connections.toml`
policy table (`retry`, `buildup`, `stall`, `batch`, `schedule`) is reported by field path and reason
without pydantic's `input_value`, and the active-window `days` and `timezone` refusals no longer
quote the value.
