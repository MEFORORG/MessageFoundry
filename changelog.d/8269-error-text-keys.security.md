- **Two error texts no longer quote a key.** A plain mapping lookup miss, `mapping[key]`
  raising a builtin `KeyError`, now renders through `safe_exc`, and through a sandbox worker's
  error report, as the key's length or type rather than the key, which in a Router or Handler is
  usually a message field; a `KeyError` whose text is a sentence, as many of the engine's own
  are, keeps its words, and a key padded with spaces at either end is not a sentence. The test is
  by shape, so a library sentence that quotes the key still passes through the pattern redaction
  only, and an engine `KeyError` holding a bare name now shows its length instead of the name. A code set load or
  grid edit that finds a duplicate key now names the lines or rows it is on, not the key's text.
  (`BACKLOG #8269`)
