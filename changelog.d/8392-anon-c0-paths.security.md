- **The anonymizer refuses a C0 control byte on three more paths, the same way on both adapters**
  (BACKLOG #8392, #5540). A C0 byte the message declares as its MSH-2 escape character, copied
  into a field a rule writes, was exempt from the C0 refusal; it is refused now. A hex escape such
  as `\X07\` or `\X09\` in sender text a rule copies decoded to a C0 byte unchecked; the decoded
  text is checked now. An OBX-5 value the free-text rule would have preserved, holding a C0 byte
  as written or as a hex escape, is redacted now instead of kept. A `keep` rule passed straight to
  an adapter, on a field holding NUL, is refused as `SurrogateSeparatorRefused` by both adapters;
  the engine adapter raised a plain `AnonError` before.
