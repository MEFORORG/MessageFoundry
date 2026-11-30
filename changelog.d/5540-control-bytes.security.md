- **Both HL7 anonymizers, the toolkit's and the tee's, refuse more ways a C0 control byte
  reached their output.** In a single message they now refuse a C0 escape or truncation
  character MSH-2 declares, and a field a rule other than a `keep` writes, or an OBX-5 value the
  free-text rule preserves, that holds an undeclared C0 byte or an escape the engine's parser
  decodes to one, such as `\X07\` or `\.br\`. In batch input these checks read only the first
  MSH's delimiters; see [PHI.md](../docs/PHI.md) section 9. (`BACKLOG #5540`)
