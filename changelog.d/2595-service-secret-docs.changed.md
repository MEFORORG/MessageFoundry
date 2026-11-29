- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory and the store key into a DPAPI
  key file, and the page links to SECURITY-LOOSENING.md for a credential behind an `env`
  provider reference and for what the engine checks in its own environment. SERVICE.md also gives
  numbered steps for clearing the machine-wide environment: read the value from the machine-wide
  environment itself and keep an offline copy of any key, give the value its new home (for the
  active store key, only under the default cipher and the `auto` or `env` key provider, a DPAPI
  key file under `[store].key_provider = "dpapi"`), stop every service that reads the variable,
  remove it and restart the host, and only then confirm the move from what the engine reports
  through its API. The steps say what that confirms and what it does not, and how to back out
  when a start refuses the key file. SECURITY-LOOSENING.md's *How to clear them* names where
  each value goes and how to remove it from a service's list, the machine-wide environment or a
  wrapper, and its `secret_from_outside_service_lists` remedy points at *How to clear them*.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
