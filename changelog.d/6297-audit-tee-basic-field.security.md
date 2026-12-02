- **The log chain now hides a double-quoted `Authorization: Basic` credential in a JSON-escaped
  line, such as an audit tee field with no C0 control.** Every handler printed the whole base64
  value of a tee field such as `{"Authorization": "Basic <value>"}`, which decodes to the user name
  and password; each now hides it. The audit tee's own C0 field scrub and choice of line are
  unchanged: they read the secret scrub as it read before this change
  (`readings_as_before_batch_20052` in `messagefoundry/secretscrub.py` says why), so a field
  holding a C0 control does not get this change's readings in that scrub. At least these still
  ship on every sink, as before: such a Basic field holding a C0 control can ship its value, a
  bare token right after a C0 control, and a Digest `response` or `nonce` in some fields holding
  one. `messagefoundry/store/audit_tee.py` says what else the field scrub leaves. (`BACKLOG #6297`)
