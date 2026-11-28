- **A message group can add a repetition to, and list the repetitions of, its own segments.**
  `SegmentGroup.add_repetition` and `SegmentGroup.repetitions` number `occurrence` within the
  group, as `SegmentGroup.set` does. After a fieldless bare boundary line such as `OBR` alone, a
  group's ordinal counts that line and a message occurrence does not, so
  `Message.add_repetition(..., occurrence=group.ordinal)` could write to another order or raise
  `KeyError`. (`BACKLOG #5917`)
