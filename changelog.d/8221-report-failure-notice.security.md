- **A reconciler revoke whose seal report fails afterwards still tells the user.** When the
  directory reconciler's revoke of an account returned and only the report of its failed attempts
  then failed, the revoke was taken for one that raised: the account's notice was sent only for a
  role change, and the pass ended. The notice now goes as for any revoke that returned, and the
  failure is logged at ERROR naming the account and raised after it. The pass still ends there,
  as any pass that fails part-way does, so it still loses at least the alerts it would raise once
  it completes, each revocation's `ad_session_revoked` among them, and the revocations and
  renames after this one. Alerts raised as a revocation runs, such as `administrator_granted`,
  still go. (`BACKLOG #8221`)
