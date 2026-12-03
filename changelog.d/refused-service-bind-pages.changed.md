- **A service-account bind the directory refuses with invalidCredentials now pages on every
  reconcile pass.** The AD session reconciler read a wrong or expired service password
  (`[auth].ad_bind_password` or `[auth].ad_bind_password_secret`), or a locked `[auth].ad_bind_dn`
  account, as a directory outage, which paged only once the outage lasted
  `[auth].ad_reconcile_outage_passes` passes, although the refusal recurs on every pass while it
  lasts. It now reads as a configuration refusal, like a bind refused for its DN: each such pass
  raises `ad_reconcile_aborted` with reason `directory_misconfigured` and audits
  `auth.ad_reconcile_misconfigured`. Neither reading strikes or revokes an account. The refused
  service bind's instance of that alert can now resolve itself once a pass with no refused bind
  judges an account again, as after a lockout ends on its own, so a suspend of it does not mute a
  later refusal; a refused search's instance still does not. It does not where the alert was open when the engine
  process started or where another reconciler may share the store; docs/CONFIGURATION.md, *When the
  reconciler's alerts resolve themselves*, states when it resolves, and an operator resolves it by
  hand otherwise. The
  alert's message now names `[auth].ad_bind_dn` and its password first. A corrected
  service password takes effect only after a restart. A refused service-account bind raises that
  alert under its own source, `directory-reconciler-service-bind`, apart from a refused search's
  `directory-reconciler-misconfigured`; a service bind refused with noSuchObject, invalidDNSyntax
  or insufficientAccessRights, which raised under `directory-reconciler-misconfigured`, moves to
  the new source too.
