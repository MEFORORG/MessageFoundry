- **Strict validation refuses at least five more same-code borrows of an "any HL7 segment"
  structure.** A dropped segment in `MFN^Zebra^MFN_M01`, `MFN^Varies^MFN_M01`,
  `MFN^A01^MFN_M01`, `PGL^P01^PGL_PC6` (2.5) or `MFN^Z82^MFN_M01` (2.5.1) is now refused rather
  than passed unvalidated: a Z event must be "Z" and two capital letters or digits that no
  structure is named for, table 0003's `Varies` placeholder is not an event code, and a table
  0003 event must start with the same letter as the borrowed structure's own event, with a digit
  after it where that event has one. That test is a proxy for the event's family, so at least
  `MFR^M02^MFR_M01`, `MFN^M14^MFN_M01` and `QBP^Q01^QBP_Q15` still keep the exemption.
  (`BACKLOG #5920`)
