- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** For a
  secret fetched from another source it now says to create a file in the secrets directory, or
  the DPAPI key file for the store key, names where a Vault token's routes and an `env`-provider
  reference's remedy are, and says not to export a secret from a wrapper. It also says to restart
  the host after removing a variable from the machine-wide environment, since a service may
  still start with the removed value until then. Documentation only; no behaviour changed.
  (`BACKLOG #2595`)
