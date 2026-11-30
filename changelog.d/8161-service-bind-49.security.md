- **A service-account bind refused with invalidCredentials now reads as a configuration fault.**
  The session reconciler read it as the directory being unavailable, which pages only once an
  outage lasts, though the error already named `[auth].ad_bind_dn` and its password as the setting
  to check. It now reads as misconfigured, so every pass it refuses aborts as
  `directory_misconfigured` and pages, and revokes nothing, as a refused search base does. A user's
  own bind refused with invalidCredentials is still a refused sign-in. (`BACKLOG #8161`)
