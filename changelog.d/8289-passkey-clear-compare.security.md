- **A good passkey assertion no longer clears a lockout set while it ran.** The passkey leg's
  counter clear is now a compare-and-set on the account row it re-read before the factor write,
  as the TOTP leg's is. A failure or a lock committed in between is kept; an account gone or
  changed in between ends the stamped session, and the caller signs in again. What the clear
  still does not see is in [SECURITY.md](../docs/SECURITY.md). (vault `BACKLOG #8289`)
