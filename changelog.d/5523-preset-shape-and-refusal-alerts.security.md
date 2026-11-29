- **A stored preset that is not a preset object is refused as drift.** Preset criteria must be a
  JSON object naming `target` and `limit`, which every API write carries. The store now refuses
  other criteria on read and on write. The read answers 423, writes the
  `integrity.preset_tag_failed` row and alerts. Before, a planted `{}` read as an empty filter and
  widened `GET /search/layered`, and a cell that was not a JSON object was a 400 with no integrity
  row. The check reads the shape only: on a keyless store, and on a keyed store with
  `[store].allow_unmarked_ciphertext = true`, a planted object that names both keys still reads
  as a filter. So does a keyed store with `[store].aad_bind = false`, and any v1 cell stays
  open to the same gap after `aad_bind` is turned back on. (`BACKLOG #5523`)
- **A layered-search preset refusal the store raises no alert for now alerts.** A corrupt cell, a
  cell the store's keys cannot open, and a sealed cell on a keyless store raise `integrity_drift`
  under `search_presets-refused`. Drift on a keyless store raises it under `search_presets-tag`, as
  a keyed store's drift does. The alert is rate-limited per preset, cause and configured key, never a key id read
  from the stored value, about once an hour, best effort and in memory per engine process. The refusal log and audit row name the key id
  the cipher read from the value; the alert does not. A muted repeat of a refusal log line
  is counted in the next one. The store's tag-failed rows, for messages and presets, name a row id
  of the shape the store writes whole rather than a 12-character prefix, so a preset's row links to
  the route's row, and any other id is replaced by a fixed token. The layered-search route's alert, logs and audit row name an id only in that shape. (`BACKLOG #5523`)
- **The web console's layered search shows a refused preset on the search page.** A 423 from the
  engine is rendered with the refusal, as a 400 is. (`BACKLOG #5523`)
