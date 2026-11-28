- **An `env()` `reply_from` is refused when the config loads.** An `Http` inbound's `reply_from`
  written as an `env()`, with or without a default, used to load and then always fail
  `messagefoundry check` with an "unknown outbound" refusal that quoted the reference, its default
  included. It is now refused at load, from a `.py` module and from `connections.toml`, with a
  message that withholds the value, as an `env()` `reingress_to` already was. A `.py` module that
  sets an `env()` on either setting after the declaration returns still loads; the static wiring
  graph now marks that connection dynamic, and `graph --json` gains a `dynamic` flag on each inbound
  and outbound entry, rather than drop the edge with no marker.
