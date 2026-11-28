- **A rename plan resolves a role's callee to the object it names, and tracks more ways a local
  collector is filled.** At least these forms planned clean while `impact --apply` left the
  referrer naming the old object: a nested def, a local lambda, a builtin such as `max` or a
  module function such as `operator.getitem` that shared its name with a helper the scan reached
  elsewhere; a module binding that shadows a builtin (`set = lambda: [...]`); a method on a
  module class (`Routes.pick()`) in a handler that also names the target directly; a collector
  filled by subscript (`out[t] = 1`) or by `+=` from a name; and a dict keyed by an identifier
  (`dict(OB_X=1)`, `out.update(OB_X=1)`). The plan now reports each such referrer unresolved, and
  `--apply` refuses. A collector filled by `out.update(TARGETS)`, `out |= set(TARGETS)` or
  `out.setdefault(k, v)` is now followed, so its module binding is rewritten. A role reading a
  method on a value that carries anything, or a name its function binds itself, may now refuse
  where it did not before; rename those by hand. (`BACKLOG #5980`)
