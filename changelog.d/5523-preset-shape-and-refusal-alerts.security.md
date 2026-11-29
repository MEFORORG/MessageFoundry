- **A stored preset that is not a preset object is refused as drift.** Preset criteria must be a
  JSON object naming `target` and `limit`, which every API write carries. A planted `{}` read as
  an empty filter and widened `GET /search/layered`, even on a keyless store. The store now refuses
  such criteria on read and on write. The read answers 423, writes the
  `integrity.preset_tag_failed` row and alerts, where it was a 400 with no integrity row.
  (`BACKLOG #5523`)
- **A layered-search preset refusal the store raises no alert for now alerts.** A corrupt cell, a
  cell the store's keys cannot open, a sealed cell on a keyless store, and drift on a keyless store
  raise `integrity_drift` under `search_presets-refused`, at most once an hour per preset and cause.
  The refusal log and audit row name the key id the cipher read from the value. A muted repeat of a
  refusal log line is counted in the next one. The store's tag-failed rows, for messages and
  presets, name the whole row id rather than a 12-character prefix, so a preset's row links to the
  route's row. (`BACKLOG #5523`)
