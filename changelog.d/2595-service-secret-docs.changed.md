- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory and the store key into a DPAPI
  key file, and the page links to SECURITY-LOOSENING.md for a credential behind an `env`
  provider reference and for what the engine checks in its own environment. SERVICE.md also gives
  numbered steps for clearing the machine-wide environment: keep an offline copy of any key, move
  the value to its new home, confirm with a service restart that the engine reads it there, and
  only then stop the service, remove the variable and restart the host, since a service may still
  start with the removed value until the host restarts. SECURITY-LOOSENING.md's *How to clear
  them* and `secret_from_outside_service_lists` remedies link those steps.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
