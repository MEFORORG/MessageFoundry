- **HTTP Digest refuses, at construction, at least some users and passwords urllib cannot answer
  with.** A REST, SOAP or FHIR destination whose `http_auth` selects Digest now refuses an
  `http_auth_user` that is blank, or holds anything but printable ASCII, or holds a `"`, or ends in
  `\`, and an `http_auth_password` holding anything but ASCII. The refusal names the setting, never
  the value. A value that is not a string, such as a TOML number or boolean, is refused too, not
  coerced, and the refusal names the remedy, including for a value `env()` supplies. Before, at
  least: a `"` in the user, or a `\` ending it, changed the parameters of the Digest response, a CR
  or LF reached the `Authorization` value, and a non-ASCII user or password failed every answer
  with an exception that carried the password. Not screened by this change: at least a Digest web
  proxy's `proxy_user` and `proxy_password`, the realm and nonce in the peer's challenge, which can
  still raise such an exception, a `\` inside the user, which builds and which a peer that follows
  RFC 7616 reads as an escape, and the user's length. (`BACKLOG #7016`)
