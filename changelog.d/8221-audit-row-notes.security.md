- **Three notes on audit rows that commit with their writes, which earlier entries left out.**
  A directory sign-in's `audit_write_failed` page keyed `directory-sign-in:<action>` also fires
  when its role write raises again without the row, whether or not that write wrote anything, not
  only when the row is refused twice. At least creating a local account, deleting an account and
  setting its roles also commit their audit row in a write's own transaction, so a refused row
  fails the request. Creating a local account is two writes, and its `user.created` row commits
  with the second, its roles, so a refused row there can leave an account with no role holding
  its username. And a refused `auth.ad_username_refreshed` row on a
  reconciler pass is logged at ERROR and the pass goes on, as the earlier entry says, and it also
  pages `audit_write_failed` once the pass completes. A completed reconciler pass pages
  `audit_write_failed` only for the refused rows it notes. At least the administrator-loss row
  and a revoke's seal-report rows are not noted, so the loss of one is logged and does not page
  `audit_write_failed`, which the earlier entry did not say. (`BACKLOG #8221`)
