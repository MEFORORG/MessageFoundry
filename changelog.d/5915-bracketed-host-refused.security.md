- **A bracketed connection `host`, inbound `bind_address`, `[inbound].bind_host` or `[logging].forward_host` is refused.** A connection's
  `host`, an inbound `bind_address`, `[inbound].bind_host` and `[logging].forward_host` written
  with a `[` or `]`, such as `[::1]`, full-width brackets included, are now refused whatever the
  `[egress]` lists say, with an error that names the setting and says to write the IPv6 address
  bare, as `::1`. Without this refusal, a bracketed connection `host` or `forward_host` would match no allowlist
  entry, so it would be refused as unlisted for a reason that did not name the brackets, or, with no
  list in force, would load and be dialled as the platform's resolver read it; a bracketed bind
  address that the listener gates passed would be bound as that resolver read it, which differs between Linux and Windows. The
  brackets are not stripped; keep them for the `[egress]` entry that admits the address, such as
  `[::1]:2575`. (`BACKLOG #5915`)
