- **Strict validation refuses at least four more same-code borrows of an "any HL7 segment"
  structure.** A dropped segment in `MFN^Zebra^MFN_M01`, `MFN^Varies^MFN_M01`,
  `MFN^A01^MFN_M01` or `PGL^P01^PGL_PC6` (2.5) is now refused rather than passed unvalidated.
  A Z event must be "Z" and two capital letters or digits, with trailing spaces allowed. Table
  0003's `Varies` placeholder is not an event code. A non-Z table 0003 event must share the
  borrowed structure's own event's first letter, and must have a digit second where that event
  has a digit and a letter second where it has a letter, judged against that version's table
  0003. That test is a proxy for the event's family, so at least `MFN^M14^MFN_M01` and
  `QBP^Q01^QBP_Q15` still keep the exemption. (`BACKLOG #5920`)
