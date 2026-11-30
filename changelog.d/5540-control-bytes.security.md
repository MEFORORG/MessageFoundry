- **Both HL7 anonymizers, the toolkit's and the tee's, refuse more ways a C0 control byte
  reached their output: a C0 escape or truncation character a header declares, and an
  undeclared C0 byte or an escape the engine's parser decodes to one in a field a rule other
  than a `keep` writes or an OBX-5 value the free-text rule preserves.** The tee now also
  refuses a message whose first line names other delimiters than its MSH, as the toolkit does.
  See [PHI.md](../docs/PHI.md) section 9 for what is checked and its limits. (`BACKLOG #5540`)
