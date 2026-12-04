- **A `SetState` value may nest at most 256 containers deep.** A `dict`, `list` or `tuple` is one
  level. A deeper value raises `WiringError` at construction, naming the cap and the remedy,
  flattening the value, and never a key or value of the state. Before this, the depth `SetState`
  accepted was whatever `json.dumps` reached before its `RecursionError`, which differed by Python
  version and stack, so a value accepted at construction at `mode=off` was refused by the sandbox
  codec's own 256-level cap at `mode=subprocess`. The engine also checks each returned
  `SetState` value again before it is encoded, at `mode=off` and inside the sandbox worker, so a
  Handler that deepens a `list` or `dict` after building the `SetState`, or adds something
  `json.dumps` refuses, gets the same `WiringError` text in every `[sandbox].mode` rather than a
  codec refusal; outside `mode=off` it arrives inside that Handler's `SandboxError`. See [CONFIGURATION.md](../docs/CONFIGURATION.md).
