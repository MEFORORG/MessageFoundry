- **A stamped session whose revoke does not land no longer resolves in the engine process that
  asked.** A re-auth whose stamp write committed and then raised, with every later store write
  refused, left the old token live, stamped and unrotated. The engine now records each stamped hash
  it asks the store to revoke, and drops the record only when that revoke lands, so a refusal,
  another error or a cancel all leave it recorded. A recorded hash resolves to no session, and the
  store is asked to revoke it again each time the token is presented until that lands. A restart
  forgets the record. (`BACKLOG #8289`)
