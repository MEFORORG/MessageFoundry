- **A rename plan reports a referrer unresolved in at least some cases where a role reads the name
  through a call no scanned function answers by name.** At least these forms were left on the
  old name while the plan reported no unresolved referrer, so `impact --apply` renamed the object
  and left that referrer naming the old one: a `Send()` target or a router's returned handler
  name taken from a builtin such as `str(TARGET)`, or from a module-level lambda. The plan now
  lists such a referrer as unresolved, and `--apply` refuses. A role that reads through a
  function from outside the config, such as `os.getenv` or `env()`, or through a helper with no
  readable source, now refuses too; rename those by hand. Some forms still pass unflagged, at
  least a `Send()` inside a nested def that takes the name as an argument; a name read out of a
  class body, even in a handler that also names the target directly, at least `Routes.D`,
  `Routes.pick().strip()` and an alias `pick = Routes.pick`; and a handler or router with no
  wiring edge to the target whose only spelling of the name is inside a value the scan does not
  look into, such as a class body (`Routes.pick()`) or a dict of lambdas (`PICKERS["adt"]()`).
  (`BACKLOG #5980`)
