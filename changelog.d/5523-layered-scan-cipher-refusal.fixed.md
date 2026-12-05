- **`GET /search/layered` answers a cipher error in its content scan with a refusal, not a 500.**
  When the store raised a cipher error while scanning messages, rather than leaving the message
  out, the route answered 500. A message the store leaves out still does not refuse the search. An
  error on which the key service gave no verdict, at least an outage, a TLS failure or a 403 from
  Vault, now answers 503 with `Retry-After`, logged at WARNING. Any other cipher error the store
  raises there answers 423, logged at ERROR; a value written outside the store can cause it. Each
  log line gives the error's class and its cause's class only, and is rate-limited to about one an
  hour per pair. The route tries to write its `preset.layered_search` refusal row for each, naming
  `scan`. Neither answer carries the cipher's text or the key's name. (`BACKLOG #5523`)
