- **A message group can add a repetition to, and list the repetitions of, its own segments.**
  `SegmentGroup.add_repetition` and `SegmentGroup.repetitions` number `occurrence` within the
  group, as `SegmentGroup.set` and `SegmentGroup.field` do. A group's ordinal counts a fieldless
  bare boundary line such as `OBR` alone, and a message occurrence does not. So after one, a
  `Message` read or write at `occurrence=group.ordinal` can silently reach another order. For
  example, `Message.add_repetition(..., occurrence=group.ordinal)` writes to another order or
  raises `KeyError`, and `Message.repetitions` at that occurrence returns another order's values.
  Use the group's own method instead. (`BACKLOG #5917`)
