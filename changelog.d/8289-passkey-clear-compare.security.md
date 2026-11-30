- **A good passkey assertion no longer clears a lockout committed after its last account
  read.** The passkey leg's counter clear is now a compare-and-set on the account row it re-read
  before the factor write, as the TOTP leg's is. A failure or a lock committed in between is not
  cleared, though this assertion still completes; an account gone or changed in between writes no
  success row, the session is rotated and the rotated session revoked, best effort, and the caller
  signs in again. What the clear still does not see is in [SECURITY.md](../docs/SECURITY.md).
  (vault `BACKLOG #8289`)
