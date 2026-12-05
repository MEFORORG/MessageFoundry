- **A stamped session whose revoke does not land no longer resolves in the engine process that
  asked.** A re-auth whose stamp write committed and then raised, with every later store write
  refused, left the old token live, stamped and unrotated. So did a stamp that landed cleanly
  followed by a lapse-check read, load or re-key in the rotation that the store refused, and a
  refused revoke. The engine now records each stamped hash it asks the store to revoke, so a
  refusal, another error or a cancel all leave it recorded. A recorded hash resolves to no session
  in that process, and the store is asked to revoke it again each time the token is presented
  there; a retry the store accepts, when it is the one that drops the record, writes a soft
  `auth.session_owed_revoke_landed` row. The record
  stops refusing the token when that revoke lands or after one absolute session lifetime; an
  expired record may stay in memory until something removes it, at least the token being presented
  again or another hash being recorded. A rotation that re-keys a recorded hash hands back no token
  and the ceremony answers that the session was lost, rather than reporting success with a token
  that resolves nothing; a re-auth's `auth.reauth` row then has `session_lost` true, and its `ok` is
  the password verdict. A sign-out of a recorded session from the account's session list that ends
  its row answers as a revoke and writes `auth.session_revoked`. Not covered, at least: a revoke of
  a recorded hash that the store accepts after a rotation's re-key of that hash has committed
  matches no row but can still drop the record, and when that drop runs before the rotation carries
  the record, the rotation hands back the new token, live, as before; and a session minted before
  `[auth].session_absolute_hours` was lowered and the engine restarted can outlast the record. The
  record is process-local: a restart forgets it, and another process serving the API never saw it,
  so the store row stays live there until the revoke lands. (`BACKLOG #8289`)
