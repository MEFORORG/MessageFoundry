- **Both HL7 anonymizers, the toolkit's and the tee's, refuse three more ways a C0 control byte
  reached their output.** A message whose MSH-2 declares a C0 control character as its escape
  character is now refused whole. A field a rule other than a `keep` writes is now refused when it
  holds a hex escape that the engine's parser decodes to a C0 byte, such as `\X07\` or `\X09\`,
  whatever the message declares. An OBX-5 value the free-text rule preserves is now checked for
  such an escape and for any C0 byte the message does not declare as a separator; before, it was
  written back unchecked. A field refusal is a body-free `SurrogateSeparatorRefused` naming the
  field; point that field at `drop` in an overlay. See [PHI.md](../docs/PHI.md) section 9.
  (`BACKLOG #5540`)
