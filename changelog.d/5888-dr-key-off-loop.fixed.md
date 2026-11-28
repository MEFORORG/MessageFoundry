- **A DR activation's restore-verify and a backup pass no longer stall the engine on a slow key
  service.** Under `[store].key_provider` `vault` or `env`, whatever `encryption_key_file` holds,
  and `auto` or `dpapi` with no `encryption_key_file`, they resolve the store key in a thread of
  their own, so the engine keeps serving and the activation's `takeover_timeout_seconds` can
  fire. The timeout ends the wait, not that thread, which runs until the provider answers. Under
  `host`, or `auto` or `dpapi` with a key file set, the key still resolves on the event loop, as
  `restore`'s does. (`BACKLOG #5888`)
