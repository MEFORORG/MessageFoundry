- **`GET /search/layered` answers a cipher error in its content scan with a refusal, not a 500.**
  When the store could not open a message the search scans, the route answered 500. A key-service
  outage now answers 503 with `Retry-After`, logged at WARNING. Any other cipher error the store
  raises there answers 423, logged at ERROR by its class name only; a value written outside the
  store can cause it. The ERROR is rate-limited to about one an hour per error class, and the
  WARNING per distinct outage text. The route tries to write its `preset.layered_search` refusal
  row for each, naming `scan`. Neither answer carries the cipher's text or the key's name.
  (`BACKLOG #5523`)
