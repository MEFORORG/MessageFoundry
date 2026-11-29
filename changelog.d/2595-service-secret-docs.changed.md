- **SERVICE.md no longer recommends exporting a secret from a service-start wrapper.** It now
  sends a secret fetched from another source to the secrets directory, as a file, and says that
  a wrapper-exported engine secret is named as the loosening `secret_from_outside_service_lists`
  where the engine read the service's lists. It also says to restart the host after removing a
  variable from the machine-wide environment, since a service may still start with the removed
  value until then. Documentation only; no behaviour changed. (`BACKLOG #2595`)
