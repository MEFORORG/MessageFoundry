- **A batching outbound lane drained by a pooled dispatcher now counts a row that kills its
  serializer.** The death is charged as a failed send under the lane's retry policy, in both
  claim modes, to the member whose own step was running, to the envelope's head for a death in
  its encode or send, and otherwise to the batch's claimed head. So that row is dead-lettered at
  the lane's `max_attempts`, and the death fires
  `connection_stopped`, as a non-batching lane's does. Below the cap nothing is written for the
  row, as on any pooled lane. A death that dead-letters an outbound row writes the same retry-cap
  WARNING every other cap dead-letter writes. The per-lane delivery, router, transform and
  response worker supervisors and the pooled serializer's done callback now name a dead task's
  exception by its type alone, with no text and no traceback, which can carry the message. The
  pooled dispatcher's claimer and sweep supervisor still logs the traceback. (`BACKLOG #8208`)
