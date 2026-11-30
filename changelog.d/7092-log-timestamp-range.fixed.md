- **`redaction.log_timestamp` no longer raises for a time at the calendar's edge.** A time whose
  offset carries it before year 1 or past year 9999 in UTC raised `OverflowError` from the log call;
  it is now shown in its own offset, such as `01 Jan 0001 00:00:00 +0500`. The year is now always
  four digits, so year 999 reads `0999`. (`BACKLOG #7092`)
