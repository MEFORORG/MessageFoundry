- **A stamped session whose revoke does not land no longer resolves in the engine process that
  asked.** A re-auth whose stamp write committed and then raised, with every later store write
  refused, left the old token live, stamped and unrotated. So did a stamp that landed cleanly
  followed by a lapse-check read, load or re-key in the rotation that the store refused, and a
  refused revoke. The engine now records each stamped hash it asks the store to revoke, so a
  refusal, another error or a cancel all leave it recorded. A recorded hash resolves to no session
  in that process, and the store is asked to revoke it again each time the token is presented
  there. The record stops refusing the token when that revoke lands or after one absolute session
  lifetime; an expired record may stay in memory until something removes it, at least the token
  being presented again or another hash being recorded. A rotation that re-keys a recorded hash
  hands back no token and the ceremony answers that the session was lost, rather than reporting
  success with a token that resolves nothing. The record is process-local: a restart forgets it,
  and another process serving the API never saw it, so the store row stays live there until the
  revoke lands. (`BACKLOG #8289`)
