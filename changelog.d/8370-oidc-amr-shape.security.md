- **OIDC sign-in reads an `amr` array holding a non-string element as no `amr`, as it already read
  other malformed `amr` shapes.** A token whose MFA evidence, or whose
  `[auth].oidc_callback_floor_exempt_amr` exemption, rested on such an `amr` is now refused.
  (`BACKLOG #8370`)
