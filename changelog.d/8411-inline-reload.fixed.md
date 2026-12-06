- **A reload during an inline transform no longer commits that transform's deliveries.** On an
  inbound with `inline` on, a reload that replaced the graph while the single handler's transform
  ran still committed the replaced handler's output. The row now starts again on the new graph, as
  one whose Router met the reload already did. Where it cannot start again, for example because the
  reload removed its inbound, it takes the split path and its handler runs on the graph then served.
  An inline row whose Router chose no handler, or several, during a reload now starts again too,
  rather than committing the replaced graph's decision, and so does one whose replaced Router or
  handler raised, rather than taking the internal-error policy for that error. A row starts again
  at most three times; past that it starts no more, and the decision its Router made on a replaced
  graph is committed through the split path. Where such a row cannot start again, a handler's
  error takes the split path as its output would. A replaced Router's error goes back to the queue
  unrouted, with no attempt spent, while the engine stops or the inbound's log gate is closed, and
  waits for a reload that restores the inbound if the reload removed it; past the three restarts
  it is routed one final time, and only an error on that pass takes the policy. A row put back
  this way keeps the rest of its claimed batch behind it. (`BACKLOG #8411`)
