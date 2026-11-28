- **On an MLLP outbound with `hl7_raw_separators`, a batch member whose escapes could expand past
  the parser's budget is dead-lettered alone, and the rest of the batch is sent.** Before, the
  send's parse of the whole envelope refused it, and every member of the batch failed with it
  (as the head, encode_batch refused the batch before the send), and a shadow (simulate) outbound refused none. The member's refusal is permanent and
  content-free, with code `reencode`, as a single send of it would be. An outbound that does not
  parse the envelope still carries such a member as queued. The envelope's own parse still judges
  the members together, so at least members each under the budget, or one whose escape character
  differs from the head's, can still refuse the whole batch. (`BACKLOG #5919`)
