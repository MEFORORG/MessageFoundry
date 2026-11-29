- **Replay no longer re-sends the delivered legs of a message with a row still in flight.** A
  message whose only unfinished row was in flight read as fully delivered, so replay re-sent its
  delivered legs while that row was still moving. Replay now counts an in-flight row as stuck,
  and a message with nothing else to re-queue gets a 409. (`BACKLOG #5730`)
