- **The `vault_transit` store cipher now keeps its Vault token alive.** It read the token once, when
  the store opened, and never renewed it, so in a long-running engine a periodic token, or a
  renewable token with a TTL, would lapse and every store encrypt and decrypt would then be
  refused. A thread of the cipher's own now reads the token's TTL (`auth/token/lookup-self`) and
  renews a renewable token (`auth/token/renew-self`) once half its TTL has passed, whether or not
  the store is making calls; no store call and nothing on the event loop waits on it. A failed
  renewal is logged at ERROR by its exception type alone, never the token or Vault's reply, and
  tried again. A token that is not renewable is logged at WARNING with its TTL. Once the token's
  expiry has passed and Vault refuses a lookup with its 403, that is logged at ERROR and every Transit call is
  refused with `StoreVaultTokenExpired`, rather than going on to draw Vault's refusal, until a
  later lookup answers again or the store is opened again with a new token. A failure that
  repeats at each retry is logged at most once in 10 minutes. Vault's max TTL still ends a token that has one; a
  periodic token issued with no explicit max TTL has none, so it, and any copy of it, stays valid
  for as long as the engine keeps renewing it (BACKLOG #5609).
