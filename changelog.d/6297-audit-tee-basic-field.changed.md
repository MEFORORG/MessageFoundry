- **The audit tee now ships a double-quoted `Authorization: Basic` field as `[redacted]` whole.**
  The tee's field scrub (`_scrub_field` in `messagefoundry/store/audit_tee.py`) replaced only the
  scheme word in such a field and shipped the whole base64 Basic credential after it, which
  decodes to the user name and password. The log chain now hides that value in the JSON-escaped
  line, so the field scrub's own check holds the whole field back instead. The same field
  single-quoted still ships the whole base64 credential. (`BACKLOG #6297`)
