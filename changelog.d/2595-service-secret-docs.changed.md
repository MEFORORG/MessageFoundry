- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** It now
  sends a secret fetched from another source to the secrets directory, as a file, except a Vault
  token, whose routes CONFIGURATION.md states, and says not to export one from a wrapper. It also
  says to restart the host after removing a variable from the machine-wide environment, since a
  service may still start with the removed value until then. Documentation only; no behaviour
  changed. (`BACKLOG #2595`)
