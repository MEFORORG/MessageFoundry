- **A rename plan reports a referrer unresolved in at least some cases where a role reads the name
  through a call no scanned function answers by name.** At least these forms were left on the
  old name while the plan reported no unresolved referrer, so `impact --apply` renamed the object
  and left that referrer naming the old one: a `Send()` target or a router's returned handler
  name taken from a builtin such as `str(TARGET)`, or from a module-level lambda. The plan now
  lists such a referrer as unresolved, and `--apply` refuses. A role that reads through a
  function from outside the config, such as `os.getenv` or `env()`, or through a helper with no
  readable source, now refuses too; rename those by hand. Some forms still pass unflagged, at
  least a method call on a value (`Routes.pick()`, `"OB_OLD".strip()`), a local nested def or
  lambda whose name matches a function the scan reached elsewhere, a computed callee
  (`PICKERS["adt"]()`), and a `Send()` inside a nested def that takes the name as an argument.
  (`BACKLOG #5980`)
