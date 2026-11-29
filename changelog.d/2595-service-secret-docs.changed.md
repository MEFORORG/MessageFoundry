- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** A secret
  fetched from another source now goes into the secrets directory and the store key into a DPAPI
  key file, and the page links to SECURITY-LOOSENING.md for a credential behind an `env`
  provider reference and for what the engine checks in its own environment. SERVICE.md also says
  to stop the service, remove the variable, then restart the host when clearing the machine-wide
  environment, since a service may still start with the removed value until the host restarts.
  Documentation only; no behaviour changed. (`BACKLOG #2595`)
