- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory, the store key into a DPAPI key
  file, and a credential the directory does not supply through the Vault provider; the page links
  to SECURITY-LOOSENING.md for what the engine checks in its own environment. SERVICE.md also
  says to stop the service and restart the host when removing a variable from the machine-wide
  environment, since a service may still start with the removed value until the host restarts.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
