- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory and the store key into a DPAPI
  key file, and the page links to SECURITY-LOOSENING.md for a credential behind an `env`
  provider reference and for what the engine checks in its own environment. SERVICE.md also gives
  numbered steps for clearing the machine-wide environment: read the value from the machine-wide
  environment itself and keep an offline copy of any key, move the value to its new home (for the
  store key a DPAPI key file under `[store].key_provider = "dpapi"`, checked with a service
  restart while the variable is still set), stop every service that reads the variable, remove it
  and restart the host, since a service may still start with the removed value until the host
  restarts, and only then confirm the move, since while the variable still reaches the service it
  can supply the value. The steps say what a start does and does not confirm. SECURITY-LOOSENING.md's
  *How to clear them* links those steps, and its `secret_from_outside_service_lists` remedy points
  at *How to clear them*.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
