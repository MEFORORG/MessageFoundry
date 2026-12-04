- **A service-account bind the directory refuses with invalidCredentials now pages on every
  reconcile pass.** The AD session reconciler read a wrong or expired service password
  (`[auth].ad_bind_password` or `[auth].ad_bind_password_secret`), or a locked `[auth].ad_bind_dn`
  account, only as a directory outage, which paged once the outage lasted
  `[auth].ad_reconcile_outage_passes` passes, although the refusal recurs on every pass while it
  lasts. It still reads as an outage, so it still raises the lasting outage's alert and each
  account's unreached alert as before, and on top of that every pass that meets a refused service
  bind raises `ad_reconcile_aborted` with reason `directory_misconfigured` under a source of its
  own, `directory-reconciler-service-bind`, whose message names `[auth].ad_bind_dn` and its
  password first. Both alerts are raised, so one fault can page twice. A service bind refused with
  noSuchObject, invalidDNSyntax or insufficientAccessRights still raises
  `directory-reconciler-misconfigured` and now raises the new source too. Neither strikes or
  revokes an account. The new instance can resolve itself on a pass that meets no refused bind and
  reaches the directory, as after a lockout ends on its own. It does not where the alert was open
  when the engine process started, or on a `[cluster]` node or in an engine that runs more than
  one engine shard; docs/CONFIGURATION.md, *When the reconciler's alerts resolve themselves*,
  states when it resolves, and an operator resolves it by hand otherwise. A corrected service
  password takes effect only after a restart.
