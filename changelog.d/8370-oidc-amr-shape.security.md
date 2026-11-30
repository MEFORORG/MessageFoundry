- **OIDC sign-in: an `amr` array holding a non-string element no longer satisfies the MFA gate or
  `[auth].oidc_callback_floor_exempt_amr`.** In the shipped code the non-string element was dropped
  and the strings left were used, so an `amr` carrying `mfa` beside such an element would have
  passed the gate. Such an array is now read as no `amr`. Other malformed `amr` shapes were already
  read as none, and are unchanged but for a WARNING, which every malformed `amr` now logs. With
  `[auth].oidc_require_mfa_claim` on (the default), a token whose only MFA indication sat in such
  an array is refused as `mfa_claim_missing` unless its `acr` satisfies the gate; with it off, the
  token still signs in, with no `amr`. The remedy is at the identity provider: have it send `amr`
  as an array of strings. (`BACKLOG #8370`)
