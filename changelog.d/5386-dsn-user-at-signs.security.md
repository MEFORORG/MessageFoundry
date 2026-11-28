- **On each line below, the values `tests/test_b20010_dsn_5386_remainder.py` names for it are now
  hidden on every entry point that test checks.**
  - `connect postgres://ops@corp.example@srv:Kv9Sec@srv.example.invalid/x failed`
  - `postgres://a@b@srv:Kv9_Az@srv.example.invalid/x`
  - `x postgres://ops@srv:@Kv9x@db.invalid`

  What still prints includes at least the residuals stated in the comment on `_WIDE_DSN_PASSWORD`
  in `messagefoundry/secretscrub.py`; that list is not complete.
  (`BACKLOG #5386`)
