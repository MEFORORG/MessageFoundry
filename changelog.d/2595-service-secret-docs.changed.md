- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory and the store key into a DPAPI
  key file, and the page links to SECURITY-LOOSENING.md for a credential behind an `env`
  provider reference and for what the engine checks in its own environment. SERVICE.md also gives
  numbered steps for clearing the machine-wide environment: read the value from the machine-wide
  environment itself, keep an offline copy of any key, note the `key_id` the posture reports
  and, under the `auto` or `env` key provider, check the store key's fingerprint against it;
  give the value its new home (for the store key under the default cipher and the `auto` or
  `env` key provider, a DPAPI key file under `[store].key_provider = "dpapi"`), and stop where
  the steps name none, a retired store key included; stop every service that
  reads the variable, remove it and restart the host; and only then confirm the move from what
  the engine reports through its API. The steps say what that confirms and what it does not, and
  how to write a new key file from the offline copy. SECURITY-LOOSENING.md's *How to clear them*
  links those steps for the machine-wide environment and names the order for a service's list,
  and its `secret_from_outside_service_lists` remedy points at *How to clear them*.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
