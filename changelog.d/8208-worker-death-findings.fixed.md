- **A batching outbound lane drained by a pooled dispatcher now counts a row that kills its
  serializer.** The death is charged to the batch's head as a failed send under the lane's retry
  policy, so the head is dead-lettered at the lane's `max_attempts`, and the death fires
  `connection_stopped`, as a non-batching lane's does. Below the cap nothing is written for the
  row, as on any pooled lane. A counted death on a pooled lane now also holds that lane, as the
  dispatcher's own STOPs are held, so a scheduler window open does not report it started over a
  serializer that is not running. A death that dead-letters an outbound row writes the same
  retry-cap WARNING every other cap dead-letter writes. The worker supervisors and the pooled
  serializer's done callback now name a dead task's exception by its type alone, with no text and
  no traceback, which can carry the message. (`BACKLOG #8208`)
