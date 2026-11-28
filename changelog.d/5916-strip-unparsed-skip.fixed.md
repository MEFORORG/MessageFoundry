- **The retention document strip logs a stored body it leaves unexamined.** A stored body holding
  `OBX` whose first eight characters hold `MSH` but which does not parse, or whose `MSH` follows
  more leading white space than those eight characters allow for, is still left as stored, so a
  document it may hold stays past its strip window. Before, that skip was silent. Now each
  `strip_embedded_documents` call logs one WARNING naming how many such rows it skipped and the
  first one's message id, never a byte of a body, as it already does for a row whose short MSH-2
  cannot be written. The count is in the log line only; the retention audit row does not carry it.
  (`BACKLOG #5916`)
