- **The audit tee now ships a double-quoted `Authorization: Basic` field as `[redacted]` whole.**
  The tee's field scrub (`_scrub_field` in `messagefoundry/store/audit_tee.py`) replaced only the
  scheme word in such a field and shipped the whole base64 Basic credential after it, which
  decodes to the user name and password. The log chain now hides that value in the JSON-escaped
  line, so the field scrub's own check holds the whole field back instead. The same field
  single-quoted still ships the whole base64 credential. A tee field holding a C0 control and a
  backslash-escaped quote in a value, which shipped as `[redacted]` whole, now ships scrubbed
  where the scrubbed field shows no word the log chain hides on any sink in that field, its
  controls read as spaces. Every field holding a C0 control that the scrub changes is held to
  that check, so a field showing such a word now ships as `[redacted]` whole: a Digest
  `response` or `nonce` the chain masks, and fields beside a masked tail such as
  `password=b'v w'`, which shipped scrubbed before. One exception ships such a field scrubbed:
  where hiding it whole would make the record's line fail to parse where the scrubbed line
  parsed, or show a word on a sink that the scrubbed line hides, other than the record's own
  keys, `null` and the values the engine builds (`event`, `ts`, `row_id`, `seq`, `row_hash`), as
  when it ends a span another field's text was hidden in. (`BACKLOG #6297`)
