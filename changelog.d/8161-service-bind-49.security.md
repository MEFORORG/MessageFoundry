- **A service-account bind refused with invalidCredentials now reads as a configuration fault.**
  The session reconciler read it as the directory being unavailable, which pages only once an
  outage lasts, though the error already named `[auth].ad_bind_dn` and its password as the setting
  to check. It now reads as misconfigured and pages as `directory_misconfigured`, as a refused
  search base does. A pass with no answered probe and no referral aborts as
  `directory_misconfigured`; a mixed pass still judges the accounts that answered. An account the
  refusal left unjudged is not revoked while the refusal lasts. The alert names no setting to
  check, since that depends on the result code; it points at the engine log's ERROR line for the
  pass, which names the first refusal's operation and code, and, when that refusal is a
  service-bind 49, `[auth].ad_bind_dn` and its password. A user's own bind, the step-up re-bind,
  refused with invalidCredentials is still a refused password, counted as before.
  (`BACKLOG #8161`)
