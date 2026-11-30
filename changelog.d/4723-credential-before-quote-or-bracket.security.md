- **A credential value glued to an HL7 field run is masked before a closing quote or bracket.** The
  run takes a glued label such as `x|y|z;password:`, so the credential filters find none, and the
  value printed where a closing quote or bracket followed it, as in a JSON string or a repr. It is
  now masked in place where a closing bracket follows, or a closing quote that `,`, `;`, `}`, `]`,
  `)`, `>`, `/` or `<` follows. At least these still print: a value before a quote at the text's
  end or before whitespace, `:` or `=`, before an opening bracket, a comma or a period. The mask
  keeps the value's length and its letter, case and digit layout. (`BACKLOG #4723`)
