- **Strict validation refuses at least three more same-code borrows of an "any HL7 segment"
  structure.** A dropped segment in `MFN^Zebra^MFN_M01`, `MFN^Varies^MFN_M01` or
  `MFN^A01^MFN_M01` is now refused rather than passed unvalidated: a Z event must be "Z" and two
  letters or digits, table 0003's `Varies` placeholder is not an event code, and an event that a
  structure under another message code is named for (`ADT_A01`) is that message's. A table 0003
  event that no structure is named for, such as `MFN^M14^MFN_M01`, still keeps the exemption.
  (`BACKLOG #5920`)
