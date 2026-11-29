- **An X12 reply whose ISA declares `?` as a delimiter is no longer sent with `?` written over
  characters its charset cannot hold.** A listener reply on a narrow charset has each character
  the charset cannot encode replaced by `?`. An HL7 reply that declares `?` as one of its own
  delimiters was already refused rather than sent, since the `?` would read as structure; an
  `ISA`-led X12 reply was not read at all. Its ISA's element, component, repetition and segment
  delimiters are now read by offset, and the reply is refused the same way when one of them is
  `?` or cannot be encoded. They are read only where the reply bears the offsets out: the ISA
  parses, neither its terminator nor its ISA16 is a non-ASCII whitespace character such as NEL or
  U+2028 that the charset cannot hold, a segment id follows it, and the reply ends with that terminator. Any other `ISA`-led reply is replaced
  and sent as before. In a reply that holds several interchanges, only the first ISA is read.
  A refused reply is handled as a refused HL7 reply already is, as each listener's row in
  [CONNECTIONS.md](../docs/CONNECTIONS.md) says.
  (`BACKLOG #5799`)
