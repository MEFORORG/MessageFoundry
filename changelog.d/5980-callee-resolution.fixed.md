- **A rename plan resolves a role's callee to the object it names, and tracks more ways a local
  collector is filled.** Before, at least these forms planned clean while `impact --apply` left
  the referrer naming the old object. One is a nested def, a local lambda, a builtin such as
  `max`, or a module function such as `operator.getitem`, that shared its name with a helper the
  scan reached elsewhere. Another is a module binding that shadows a builtin
  (`set = lambda: [...]`). Another is a method on a module class (`Routes.pick()`) in a handler
  that also names the target directly. Others are local collectors filled through a subscript
  store (`out[t] = 1`, also inside a tuple or `for` target, or through `__setitem__`). Others are
  filled by `+=` from a name, or by `update` or `|=` from a value that may be pairs. A dict keyed
  by an identifier (`dict(OB_X=1)`, `out.update(OB_X=1)`) is another. A module list filled in
  place (`TARGETS.append(...)`) is now read both as the global and for what fills it. The plan
  now reports each such referrer unresolved or rewrites it, and `--apply` refuses where it
  reports one. A local collector filled by an `update` or `|=` whose keys the scan can see is
  now followed, so the module bindings it reads are rewritten. Examples are `out.update(set(A))`,
  `out.update({k: v})`, `out |= set(A)` and `out.setdefault(k, v)`. A role reading a method on a
  value that carries anything, or a name its function binds itself, may now refuse where it did
  not before. Rename those by hand. Some forms still pass unflagged; the entry for the
  unfollowed-call rule names at least some. (`BACKLOG #5980`)
