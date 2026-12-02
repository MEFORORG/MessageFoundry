- **HTTP Digest refuses, at construction, a user or password urllib cannot answer with.** A REST,
  SOAP or FHIR destination whose `http_auth` selects Digest now refuses an `http_auth_user` that is
  blank, or holds anything but printable ASCII, or holds a `"`, or ends in `\`, and an
  `http_auth_password` holding anything but ASCII. The refusal names the setting, never the value.
  A value that is not a string, such as a TOML number or boolean, is refused too, not coerced:
  pass a string or quote it in TOML. Where `env()` supplies a value that reads as a number or
  boolean, change the value: quote it in the environment TOML file, or choose one that is not a
  number or boolean. Before, at least: a `"` in the user, or a `\` ending it, changed the parameters of the
  Digest response, a CR or LF reached the `Authorization` value, and a non-ASCII user or password
  failed every answer with an exception that carried the password. Not screened by this change: at least a Digest web proxy's
  `proxy_user` and `proxy_password`, and the realm and nonce in the peer's challenge, which can
  still raise such an exception. (`BACKLOG #7016`)
