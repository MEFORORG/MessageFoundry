- **The audit tee now ships a double-quoted `Authorization: Basic` field as `[redacted]` whole.**
  The tee's field scrub (`_scrub_field` in `messagefoundry/store/audit_tee.py`) shipped such a
  field with the credential hidden and the Basic value's tail still printed. The log chain now
  hides that value in the JSON-escaped line, so the field scrub's own check holds the whole field
  back instead. The same field single-quoted still ships with its tail printed. (`BACKLOG #6297`)
