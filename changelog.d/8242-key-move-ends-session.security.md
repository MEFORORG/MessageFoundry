- **A TOTP verify refused because a directory account's lookup keys moved now ends the
  session.** The refusal answered as a lost session, which the browser treats as signed out, but
  left the server session live. The session is now revoked first; a revoke the store refuses is
  logged and the answer is unchanged. (vault `BACKLOG #8242`)
