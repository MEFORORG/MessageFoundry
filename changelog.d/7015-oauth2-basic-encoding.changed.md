- **OAuth2 client-credentials `auth_style="basic"` now percent-encodes the client id and secret
  before the Basic join**, so a server that decodes them as RFC 6749 section 2.3.1 describes reads
  back the configured values, and a `:` in the client id no longer moves the user/password split.
  An id and secret made only of ASCII letters, digits and `-._~` are sent as before. A token
  endpoint that does not decode the Basic halves now refuses a client whose id or secret holds any
  other character. When the encoding changed either value, that refusal (HTTP 400, 401 or 403)
  says so and names `auth_style="post"` (the `oauth2_auth_style` setting), which helps only an
  endpoint that accepts `client_secret_post`. That hint follows the token origin (scheme, host and
  port) and status, and comes before the token path, but a long token origin can still cut it
  from a stored error. No setting sends the halves unencoded, so a
  Basic-only endpoint that does not decode them cannot be reached by such a client.
  (`BACKLOG #7015`)
