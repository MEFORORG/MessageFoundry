- **A reload during an inline transform no longer commits that transform's deliveries.** On an
  inbound with `inline` on, a reload that replaced the graph while the single handler's transform
  ran still committed the replaced handler's output. That output is no longer committed: the row
  starts again on the new graph, or, where it cannot start again, goes through the split path
  instead of delivering inline. (`BACKLOG #8411`)
