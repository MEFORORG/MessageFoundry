- **A batch member whose escapes the parser's budget refuses is dead-lettered alone, and the
  rest of the batch is sent.** On an MLLP outbound with `hl7_raw_separators`, the send parses
  the whole envelope. Before, that parse refused the envelope for one such member, so every
  member failed with it, and a shadow (simulate) outbound sent them all. Now each such member is
  refused alone, wherever it sits. On any batched outbound, the batch's header read parses its
  head. Before, an over-budget head failed the whole batch through the internal-error policy,
  which could stop the lane. Now it is refused alone and the next member heads. The refusal is
  permanent and content-free, with code `escape-budget`. An outbound that does not parse the
  envelope still carries such a member as queued when it does not head the batch. The envelope's
  own parse still judges the members together. So at least members each under the budget, or one
  whose escape character differs from the head's, can still fail the whole batch.
  (`BACKLOG #5919`)
