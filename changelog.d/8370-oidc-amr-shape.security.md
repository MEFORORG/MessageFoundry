- **An OIDC `amr` array holding a non-string element is now read as no `amr`, as other malformed
  `amr` shapes already were, on sign-in and step-up.** So such an array no longer satisfies
  `[auth].oidc_require_mfa_claim` or grants the `[auth].oidc_callback_floor_exempt_amr` exemption.
  With that gate on, a token with no `acr` that satisfies it is refused as `mfa_claim_missing`. A
  callback that needed the exemption, and is not refused for another reason first, is refused as
  `too_early`, with the gate on or off. Other tokens with such an array are not refused for it. An
  accepted sign-in records such an `amr` as an empty list in its audit evidence. A WARNING is logged
  when the check reads an `amr` that is not an array of strings. To fix it, make the identity provider send `amr`
  as an array of strings, then start again. (`BACKLOG #8370`)
