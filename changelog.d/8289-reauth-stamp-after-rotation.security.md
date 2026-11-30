- **A password re-auth now rotates the session before it writes its step-up stamp, and writes the
  stamp to the rotated session.** Under a store fault where that stamp commits and then raises, and
  every later write is refused, the caller's old token is already retired; before, it could be
  left live, stamped and unrotated. A refused stamp asks the store to end the rotated session, best
  effort, and the rotated token is never handed back. The federated step-up now asks for the same
  revoke, and drops its action grant, when its hard `auth.reauth` row raises or is cancelled.
  (`BACKLOG #8289` step 1 and item 66)
