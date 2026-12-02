- **A stamped session whose revoke the store refuses no longer resolves in the engine process that
  asked.** A re-auth whose stamp write committed and then raised, with every later store write
  refused, left the old token live, stamped and unrotated. The engine now keeps such a hash in
  memory, resolves it to no session, and asks the store to revoke it again each time the token is
  presented until that lands. A restart forgets the record. (`BACKLOG #8289`)
