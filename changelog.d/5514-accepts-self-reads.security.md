- **The `accepts=` load-time walk follows more reads off `self` and `cls`.** A predicate that
  reaches `state_get` or `response_get` through a module-level instance's method called unbound
  (`FILTER.check(msg)`, `partial(Cls.m, obj)`), Python 3.14's combined load of two locals, `self`
  read through `EXTENDED_ARG` or `LOAD_DEREF` or a nested function's closure, an attribute held in
  `__slots__`, or a classmethod's `cls.reader` now fails `validate` and `check`, as a direct read
  does. Before, a suppression filter built that way passed the walk and would see an empty view in
  the router phase, passing every message. The walk still misses at least a plain function called
  off a class with an explicit first argument (`Cls.m(obj, msg)`), a `@property` read through
  `self.reader`, and a call through `getattr` or another computed name. (`BACKLOG #5514`)
