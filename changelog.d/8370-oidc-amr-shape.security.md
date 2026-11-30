- **OIDC sign-in reads an `amr` that is not an array of strings as no `amr` at all.** In the shipped
  code a non-string element was dropped and the rest of the array was used, so an `amr` carrying
  `mfa` beside a malformed element would have passed the MFA gate, and its strings would have been
  recorded on the audit row and could have met `[auth].oidc_callback_floor_exempt_amr`. Such a token
  now meets the MFA gate's own `mfa_claim_missing` refusal unless its `acr` satisfies the gate. The
  remedy is at the identity provider: have it send `amr` as an array of strings. (`BACKLOG #8370`)
