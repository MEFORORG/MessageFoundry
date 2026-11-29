- **The `accepts=` load-time walk follows more reads off `self` and `cls`.** At least these
  shapes now fail `validate` and `check` when they reach `state_get` or `response_get`, as a
  direct read does: a module-level instance's method called unbound (`FILTER.check(msg)`), a
  `partial(Cls.m, obj)` whose method reads it off `obj`, a `functools.partial` (a `Placeholder`
  first slot included) or `functools.partialmethod` held on a class and called off an instance,
  a function a `partialmethod` called off a class names itself, Python 3.14's combined load of
  two locals, `self` read through `EXTENDED_ARG` or `LOAD_DEREF` or a nested function's or class
  body's closure, an attribute held in `__slots__`, and a classmethod's `cls.reader`. Before, a
  suppression filter built that way passed the walk and would see an empty view in the router
  phase, passing every message. A function the walk finds on an object is read as bound to that
  object wherever it is found, as before, so a function passed `self` or `cls` by hand is still
  refused. The walk still misses at least: the reads off `obj` of a function called off a class
  with an explicit first argument (`Cls.m(obj, msg)`, `Cls.pm(obj, msg)` for a
  `partialmethod`), a partial under a `classmethod` or `partialmethod`, a partial or
  `partialmethod` used as `__call__`, a method wrapped by a `functools.wraps` decorator, a
  function held in a slot and passed `self` by hand, a classmethod on a metaclass, a method
  reached through `super()`, any other descriptor, a `@property` read through `self.reader`, and
  a call through `getattr` or another computed name. (`BACKLOG #5514`)
