- **OAuth2 client-credentials `auth_style="basic"` now percent-encodes the client id and secret
  before the Basic join**, so a server that decodes them as RFC 6749 section 2.3.1 describes reads
  back the configured values, and a `:` in the client id no longer moves the user/password split.
  An id and secret made only of ASCII letters, digits and `-._~` are sent as before. A token
  endpoint that does not decode the Basic halves now fails a client whose id or secret holds any
  other character; set `auth_style="post"` for it. (`BACKLOG #7015`)
