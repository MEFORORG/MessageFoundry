- **A rename plan reports a referrer unresolved when a role reads the name through a call it does
  not follow.** A `Send()` target or a router's returned handler name taken from the return
  value of a builtin (`str(TARGET)`), a local lambda, a nested def, a module-level lambda, or a
  helper whose own return goes through one of those, was left on the old name while the plan
  reported no unresolved referrer, so `impact --apply` renamed the object and left that referrer
  naming the old one. The plan now lists such a referrer as unresolved, and `--apply` refuses.
  The rule covers at least every role the plan scans, a table accessor's argument included, and
  any call the scan cannot follow, so a role reading through a function from outside the config
  (`os.getenv`, `env()`), an aliased import or a helper with no readable source now refuses too;
  rename those by hand. An empty `set()`, `list()` or `dict()` carries no name and is not counted.
  Some forms still pass unflagged, at least a computed callee (`PICKERS["adt"]()`) and a
  `Send()` inside a nested def that takes the name as an argument. (`BACKLOG #5980`)
