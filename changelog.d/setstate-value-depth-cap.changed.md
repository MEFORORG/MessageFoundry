- **A `SetState` value may nest lists, tuples and dicts at most 256 levels deep.** A deeper
  value now raises `WiringError` when the Handler builds the `SetState`, naming the cause and the
  remedy and never the value. Before, the limit was whatever the interpreter's JSON encoder
  reached, so a value accepted at construction could fail later when the store read it back. See
  [CONFIGURATION.md](../docs/CONFIGURATION.md).
