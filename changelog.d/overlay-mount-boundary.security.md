- **A trust anchor on a mount attached directly to an overlay `/` can pass the Linux path check
  again.** Since overlay stopped being trusted, an overlay `/`, as in nearly every container,
  left every anchor *could not settle*, even one on a bind-mounted ext4 volume, so an enforcing
  PHI start in a container would have refused on first deployment: `[logging].forward_tls_ca_file`
  is read again by path and takes no pin escape. The overlay finding is now set aside for an
  anchor on a trusted mount the container's mount table shows attached directly to the overlay,
  reached only through root- or engine-owned overlay folders above it with no group or other
  write bit. The walk now types each path by the mount the table shows it reaching, leaves every
  type unknown where a table line cannot be read, and walks again on the new table without the
  rule if the table changed while it ran. An anchor baked into the image still
  answers *could not settle*, so mount trust files rather than baking them; docker/README.md,
  "Residuals / gotchas", summarises the rule and why the kernel keeps such a mount in place.
  Follow-up to vault BACKLOG #8390 item 31.
