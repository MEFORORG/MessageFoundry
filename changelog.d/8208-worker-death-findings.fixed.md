- **A batching outbound lane drained by a pooled dispatcher now counts a row that kills its
  serializer.** The death is charged to the batch's claimed head, whichever member's step was
  running, as a failed send under the lane's retry policy, as the per-lane path already charged
  it. So the head is dead-lettered at the lane's `max_attempts`, and the death fires
  `connection_stopped`, as a non-batching lane's does. Below the cap nothing is written for the
  row, as on any pooled lane. A death that dead-letters an outbound row writes the same retry-cap
  WARNING every other cap dead-letter writes. The per-lane delivery, router, transform and
  response worker supervisors and the pooled serializer's done callback now name a dead task's
  exception by its type alone, with no text and no traceback, which can carry the message. The
  pooled dispatcher's claimer and sweep supervisor still logs the traceback. (`BACKLOG #8208`)
