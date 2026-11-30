- **A file path ending in a separator keeps its own log label.** `redaction.safe_name` read
  `drops/MRN123/` as an empty name, so every such path shared one label, and `safe_exc` left the
  name in the error text. Trailing separators are now dropped first, so the path is labelled, and
  swapped out, by its last component. (`BACKLOG #6130`)
