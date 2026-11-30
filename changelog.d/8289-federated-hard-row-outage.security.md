- **The federated step-up drops its action grant when its hard `auth.reauth` row raises or is
  cancelled, and outside a Vault Transit Outage also asks the store to end the session it rotated.**
  The rotated token is never handed back, so the user signs in again. A raise that is, or carries on
  its cause or context chain, a `CipherError` or a `TransitSealUnavailableError` reads as an Outage,
  and so does a cancel: the rotated session is then left live with no holder, as before, because an
  Outage ends nothing (ADR 0217). Any other raise ends it, whether or not the row committed. The
  password re-auth is unchanged. (`BACKLOG #8289` item 66)
