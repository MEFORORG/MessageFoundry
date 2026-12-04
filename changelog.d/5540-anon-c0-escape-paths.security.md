- **The anonymizer refuses a C0 control byte that reached a rule-written field by an escape
  route, on both adapters** (BACKLOG #5540). A field a surrogate rule writes was refused for a raw
  C0 byte, but a byte the message's MSH-2 declared as its escape character was exempt, and an
  escape sequence the engine's reader decodes to a C0 byte was not read, so sender text a rule
  copies, such as a kept CX.4, could carry either one out. Both are now refused with the same
  body-free `SurrogateSeparatorRefused`; the escape sequences refused include at least a hex
  escape such as `\X07\` or `\X09\`, a line-break command such as `\.br\`, which decodes to CR,
  and such a sequence spanning a subcomponent separator. A C0 byte written raw as an MSH-2
  separator the message declares still passes, as the field's structure. An OBX-5 value the free-text rule would
  keep, a number or a code, is redacted when it holds such a byte, raw or escaped, rather than
  kept. DEL and the C1 controls are still not refused. The check runs before the site-code scrub,
  which, with a site prefix configured, can re-pair escapes so that one decodes to a C0 byte in the
  output. On a message's last line the engine trims some trailing control bytes and keeps the OBX-5
  value.
