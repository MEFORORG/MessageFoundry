- **A message group can add a repetition to its own segments.** `SegmentGroup.add_repetition`
  numbers `occurrence` within the group, as `SegmentGroup.set` does. After a fieldless bare
  boundary line such as `OBR` alone, `Message.add_repetition(..., occurrence=group.ordinal)` lands
  on the next order, because a group's ordinal counts that line and a message occurrence does not.
