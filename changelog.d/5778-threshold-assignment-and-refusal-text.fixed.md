The alert threshold models (`BuildupThreshold`, `StallThreshold`, `SaturationThreshold`) now validate
on assignment, so a code-first `threshold.max_depth = 0` is refused as construction is. A refused
value in a `connections.toml` policy table (`retry`, `buildup`, `stall`, `batch`, `schedule`) is now
reported as each field's path and the reason, without pydantic's `input_value`, and the load error is
no longer chained to the pydantic error. A model validator's own message is still shown as written,
and at least the active-window `days` and `timezone` refusals name the value they refused.
