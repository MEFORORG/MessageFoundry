- **An `env()` `reply_from` is refused when the config loads.** An `Http` inbound's `reply_from`
  written as an `env()`, with or without a default, used to load and then fail
  `messagefoundry check` on a deployed connection with an "unknown outbound" refusal that quoted
  the reference, its default included. It is now refused at load, from a `.py` module and from
  `connections.toml`, as an `env()` `reingress_to` already was, including one a module sets after
  the declaration returns and one on a `deployed=False` connection. The refusal withholds the
  value. Settings changed after the load still reach at least the build, which refuses them the
  same way. The static wiring graph marks a connection whose `reingress_to` or `reply_from` holds
  a non-string dynamic, and `graph --json` gains a `dynamic` flag on each inbound and outbound
  entry, rather than drop the edge with no marker. The flag is never true on a graph the loader
  returns, which refuses such a value. The web console's note lists the elements whose data-flow
  edges may be incomplete, routers and handlers included, and leaves out an inbound marked only
  for its `reply_from`. The IDE does not draw that flag yet. A blank string is not refused by
  this change.
