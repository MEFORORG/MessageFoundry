- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory and the store key into a DPAPI
  key file, and the page links to SECURITY-LOOSENING.md for a credential behind an `env`
  provider reference and for what the engine checks in its own environment. SERVICE.md also gives
  numbered steps for clearing the machine-wide environment: keep an offline copy of any key, move
  the value to its new home, stop the service, remove the variable and restart the host, since a
  service may still start with the removed value until the host restarts, and only then confirm
  the move, since while the variable still reaches the service it can supply the value. The
  steps say what a start does and does not confirm for a store key, under each cipher, and for a
  secrets-directory file. SECURITY-LOOSENING.md's *How to clear
  them* and `secret_from_outside_service_lists` remedies link those steps.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
