- **The log chain now hides a double-quoted `Authorization: Basic` credential in more
  JSON-escaped lines, such as an audit tee field with no C0 control.** Every handler printed the
  whole base64 value of a tee field such as `{"Authorization": "Basic <value>"}`, which decodes to
  the user name and password; each now hides it there, though not on every line: a quoted token
  key before "=" and a ";" elsewhere on the line can still make it print. The audit tee's own C0 field scrub and choice of line are
  unchanged: they read the secret scrub as it read before this change
  (`readings_as_before_batch_20052` in `messagefoundry/secretscrub.py` says why), so a field
  holding a C0 control does not get this change's readings in that scrub. At least these still
  ship on every sink, as before: such a Basic field holding a C0 control can ship its value, a
  bare token right after a C0 control, and a Digest `response` or `nonce` in some fields holding
  one. `messagefoundry/store/audit_tee.py` says what else the field scrub leaves. The handlers'
  new readings can also leave a tee line that parsed as JSON unparseable on every sink, with no
  C0 control in it, as for a typed name ending `'token'=`; the tee's parse check does not see
  that, since it models the readings from before this change. (`BACKLOG #6297`)
