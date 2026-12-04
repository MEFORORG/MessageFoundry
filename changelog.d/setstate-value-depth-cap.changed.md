- **A `SetState` value may nest at most 256 containers deep, checked at construction and again
  when the Handler returns.** A deeper value raises `WiringError`, in every `[sandbox].mode`.
  Before this, the accepted depth was wherever `json.dumps` hit `RecursionError`, so `mode=off`
  stored values the sandbox codec refused at `mode=subprocess`. The rules are in
  [CONFIGURATION.md](../docs/CONFIGURATION.md), under transform-accessible state.
