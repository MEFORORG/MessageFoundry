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
  is counted in the next one. Only a key-service failure the cipher reads as unavailable answers
  503; other key-service failures, at least a Vault 401, 403, 404 or 504, answer 423. A failure
  that `gave_no_verdict()` recognises as the key service's raises no alert. Under Vault Transit
  with the default `[security].audit_all_authorization_decisions = true`, a failure that also stops
  the audit MAC, at least a Vault outage or a refused token, fails the grant's own audit write
  first: the request answers 500, with no refusal line, row or alert. What clears a 423 on a stored
  preset depends on its cause. The log line names an error class, and a key id where the cipher
  read one, which does not always tell these causes apart. Under Vault Transit, a key-service
  refusal and a Vault 400 that refuses the value, such as a key-version refusal, can write the same
  `CipherError` line and the same 423 text. Find out from the key service which one it was, for
  example from Vault's audit log, before you re-save or delete the preset. A re-save can replace
  criteria that cannot be opened now but could be later, and a delete can remove them. While the
  cause is not clear, do neither. When more than one cause can apply, follow the "Anything else"
  case last. Do not relax a key policy or an integrity setting only to open a preset. A refused
  recall does not count as a use, so with `[retention].search_preset_days` set, the retention
  purge can still delete a refused preset. A missing key: configure it first, and do not re-save
  or delete the preset until then. With another key configured, a re-save can replace the stored
  criteria. If you know that the key is lost for good or never existed, follow the "Anything else"
  case. A key-service refusal: restore access to the key service, and
  do not re-save or delete the preset. Left as it is, the preset can open again once the key
  service answers. A re-save meanwhile can succeed: where the key service refuses only to decrypt,
  as a Vault policy can, it answers 200 and replaces the stored criteria. A Vault 400 about the
  key, such as a key-version refusal or a key Vault does not find: do not re-save or delete the
  preset before this is settled. A re-save meanwhile can answer 200 and replace the stored
  criteria. Correct a wrong Transit key name, or ask whoever manages that key whether it can be
  restored, or, under its own policy, whether the version may be used again. If Vault accepts the
  key and the version again, the preset can open as it was. If it will not or cannot, follow the
  "Anything else" case. Anything else: investigate first. A log line that names no key id can come
  from a value that still opens elsewhere: one sealed under an old key that is not configured, by
  the other cipher (in-process or Vault Transit), or by a newer engine. Re-save the preset under
  the same name, or delete it, only once you know that correcting the keys, the cipher, the engine
  version or the key service will not open the stored criteria, or that you do not need them.
  `DELETE /search/presets/{id}` takes only an id of the shape the store writes, so it cannot
  delete a preset with any other id. Re-save such a preset only in the "Anything else" case above,
  after you investigate the cause. The web console's delete does not check the id's shape, so
  follow the same advice before you use it. (`BACKLOG #5523`)
- **A tag-failed row names a store-shaped row id whole.** The store's `integrity.*_tag_failed`
  rows, for messages and presets, name a row id of the shape the store writes (32 lowercase hex
  characters) whole rather than by a 12-character prefix, so a preset's row links to the route's
  row; any other id is still named by its first 12 characters. What each output names:
  - the route's `preset.layered_search` refusal row, its refusal log lines and the 423 or 503
    answer: the preset id as sent, whatever its shape, as before;
  - the store's WARNING, its alert and its error text: the id's first 12 characters, whatever its
    shape, as before, so a planted row's own text can appear there;
  - the route's new alert: a 12-character prefix of a store-shaped id, and any other id only as
    the fixed token `<non-conforming id>`;
  - the engine's `uvicorn.access` line: the raw query string, so every preset id the caller sent
    in `presets`, whatever its shape. (`BACKLOG #5523`)
- **The web console's layered search shows a refused preset on the search page.** A 423 from the
  engine is rendered with the refusal, as a 400 is. (`BACKLOG #5523`)
