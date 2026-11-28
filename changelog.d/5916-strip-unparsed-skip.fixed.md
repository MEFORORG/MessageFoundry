- **The retention document strip reaches a body led by long white space, and logs a body it
  takes for HL7 that does not parse.** A stored body holding `OBX` whose `MSH` follows more than
  five leading white-space characters, which the parser reads, was returned unstripped with no
  record; it is now stripped as the same body with no lead is. A stored body holding `OBX` that
  the strip takes for HL7, because its first eight characters hold `MSH` or it opens with `MSH`
  past leading white space, but which does not parse is still left as stored, so a document it
  may hold stays past its strip window. Before, that skip was silent. Now a
  `strip_embedded_documents` call that skipped any such row logs one WARNING naming how many and
  the first one's message id, never a byte of a body, as it already does for a row whose short
  MSH-2 cannot be written. The count is in the log line only; the retention audit row does not
  carry it. Bodies the strip never takes for HL7, at least FHS- and BHS-led batches, are still
  returned unchanged with no record. (`BACKLOG #5916`)
