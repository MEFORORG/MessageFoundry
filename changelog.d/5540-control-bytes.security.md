- **Both HL7 anonymizers, the toolkit's and the tee's, refuse more ways a C0 control byte could
  reach their output.** Both now refuse a message whose header lines (MSH, BHS, FHS) name other
  delimiters than its first MSH, or declare a letter or a digit as an encoding character. Such a
  message cannot be anonymized as sent: correct it at its source and capture it again. See
  [PHI.md](../docs/PHI.md) section 9 for what is checked and its limits. (`BACKLOG #5540`)
