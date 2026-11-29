- **Replay now answers 409 when a row of the message is still in flight.** A message whose only
  unfinished row was held by a worker read as fully delivered, so replay re-sent its delivered
  legs while that row was still moving. Replay now counts an in-flight row as stuck: it re-queues
  any dead or pending row and leaves the in-flight one to its worker, and a message with nothing
  else to re-queue gets the 409 instead of a re-send. (`BACKLOG #5730`)
