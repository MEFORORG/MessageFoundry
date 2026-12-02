- **A stamped session whose revoke does not land no longer resolves in the engine process that
  asked.** A re-auth whose stamp write committed and then raised, with every later store write
  refused, left the old token live, stamped and unrotated. The engine now records each stamped hash
  it asks the store to revoke, so a refusal, another error or a cancel all leave it recorded. A
  recorded hash resolves to no session in that process, and the store is asked to revoke it again
  each time the token is presented there. The record ends when that revoke lands or after one
  absolute session lifetime. It is process-local: a restart forgets it, and another process serving
  the API never saw it, so the store row stays live there until the revoke lands. (`BACKLOG #8289`)
