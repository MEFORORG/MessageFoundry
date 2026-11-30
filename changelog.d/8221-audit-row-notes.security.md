- **Three notes on audit rows that commit with their writes, which earlier entries left out.**
  A directory sign-in's `audit_write_failed` page keyed `directory-sign-in:<action>` also fires
  when its role write raises again without the row, whether or not that write wrote anything, not
  only when the row is refused twice. The local account writes, at least creating, editing and
  deleting an account and setting its roles, also commit their audit row in the write's own
  transaction, so a refused row fails the request. Creating an account is two writes, and its
  `user.created` row commits with the second, its roles, so a refused row there can leave an
  account with no role holding its username. And a refused `auth.ad_username_refreshed` row on a
  reconciler pass is logged at ERROR and the pass goes on, as the earlier entry says, and it also
  pages `audit_write_failed` once the pass completes. (`BACKLOG #8221`)
