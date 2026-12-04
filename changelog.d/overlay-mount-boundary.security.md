- **A trust anchor on a mount attached directly to an overlay `/` can pass the Linux path check
  again.** Since overlay stopped being trusted, an overlay `/`, as in nearly every container,
  left every anchor *could not settle*, even one on a bind-mounted ext4 volume, so an enforcing
  PHI start in a container would have refused on first deployment: `[logging].forward_tls_ca_file`
  is read again by path and takes no pin escape. The overlay finding is now set aside only where
  the anchor's own mount is a trusted type, the container's mount table shows it attached
  directly to the overlay and not hidden or stacked, every folder above it on the overlay is
  owned by root or the engine with no group or other write bit, and the path reaches no link or
  file on the overlay. An anchor baked into the image still answers *could not settle*, so mount
  trust files rather than baking them; docker/README.md, "Residuals / gotchas", states the rule
  and why the kernel keeps such a mount in place. Follow-up to vault BACKLOG #8390 item 31.
