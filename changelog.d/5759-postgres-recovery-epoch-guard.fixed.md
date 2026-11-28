- With a leader epoch armed, the Postgres on-promotion recovery now carries the claim's
  fail-closed epoch guard, so a node that stalled between its leader check and the write no longer
  re-pends a successor's live rows. A recovery statement already running when the successor's
  acquire commits is not fenced. (`BACKLOG #5759`)
