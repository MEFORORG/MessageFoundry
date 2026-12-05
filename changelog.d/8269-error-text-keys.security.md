- **Two error texts no longer quote a key.** A plain mapping lookup miss, `mapping[key]`
  raising a builtin `KeyError`, now renders through `safe_exc` as the key's length or type
  rather than the key, which in a Router or Handler is usually a message field; a `KeyError`
  whose text is a sentence, as the engine's own are, keeps its words. A code set load or grid
  edit that finds a duplicate key now names the lines or rows it is on, not the key's text.
  (`BACKLOG #8269`)
