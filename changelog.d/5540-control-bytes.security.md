- **Both HL7 anonymizers, the toolkit's and the tee's, refuse more ways a C0 control byte
  reached their output.** A message is now refused whole when the MSH-2 of any MSH, BHS or FHS
  line declares a C0 control character as its escape or truncation character. A field a rule
  other than a `keep` writes, and an OBX-5 value the free-text rule preserves, are now refused
  when they hold an escape sequence that decodes to a C0 byte on the engine's parser, such as
  `\X07\`, `\X09\` or `\.br\`; so is a field the site-code pass rewrites into one. These field
  checks read the escape character and C0 separators from the first MSH, so a later message in a
  batch that declares others is at least not checked by them. A preserved OBX-5 value is now also checked for a raw C0 byte the message
  does not declare as a separator, and for NUL; before, it was written back unchecked. A field
  refusal is a body-free `SurrogateSeparatorRefused` naming the field. The rules are in
  [PHI.md](../docs/PHI.md) section 9. (`BACKLOG #5540`)
