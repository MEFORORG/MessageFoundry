- **An `ISA`-led X12 reply's delimiters are now read, and a reply whose first ISA would put `?`
  into its structure is refused in at least the shapes listed below.** A listener reply on a narrow
  charset has each character the charset cannot encode replaced by `?`. An HL7 reply that
  declares `?` as one of its own delimiters was already refused rather than sent, since the `?`
  would read as structure; an `ISA`-led X12 reply was not read at all. Its ISA's element,
  component and segment delimiters, and from ISA version 00501 its repetition separator (ISA11),
  are now read by fixed offset, and the reply is refused the same way when one of them is `?` or
  a character the charset cannot encode. They are read only where the reply bears those offsets
  out: the ISA parses, a segment id follows it, past any cosmetic whitespace such as a line
  break, with the element separator after that id, the reply ends with the ISA's terminator,
  past any such trailing whitespace, and neither that terminator nor ISA16 is a non-ASCII
  whitespace character the charset cannot encode, such as NEL or U+2028. A reply that fails these
  has no delimiters read, so its delimiters are not refused and it is still sent with `?` for each
  character the charset cannot encode, as before. In a reply that holds several interchanges, only
  the first ISA is read. A
  refused reply is handled as a refused HL7 reply already is, as each listener's row in
  [CONNECTIONS.md](../docs/CONNECTIONS.md) says.
  (`BACKLOG #5799`)
