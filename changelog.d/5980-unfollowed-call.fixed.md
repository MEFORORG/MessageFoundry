- **A rename plan reports a referrer unresolved when a role reads the name through a call it does
  not follow.** A `Send()` target or a router's returned handler name taken from a builtin (`str(TARGET)`), a local lambda, a nested def, a module-level lambda, or a
  helper whose own return goes through one of those, was left on the old name while the plan
  reported no unresolved referrer, so `impact --apply` renamed the object and left that referrer
  naming the old one. The plan now lists such a referrer as unresolved, and `--apply` refuses.
  (`BACKLOG #5980`)
