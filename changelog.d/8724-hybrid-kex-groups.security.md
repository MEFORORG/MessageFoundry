- **The approved TLS key-exchange groups now prefer hybrid post-quantum key exchange.**
  `APPROVED_KEX_GROUPS` in `messagefoundry/config/tls_policy.py` was three classical groups, so the
  pin that Python 3.15 makes effective would have removed, on every context that calls
  `harden_kex_groups`, the `X25519MLKEM768` key exchange that OpenSSL 3.5's default list already
  negotiates on Python 3.14. Some contexts do not call it, such as the REST connector and the
  PostgreSQL store; docs/PHI.md section 4 names at least those. It now leads with the hybrid ML-KEM
  groups (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`) as one tuple, then
  `X25519`, `secp384r1`, `secp256r1` and `secp521r1`, which a client at TLS 1.2 needs to reach a
  server with a P-521 ECDSA certificate. Where the linked OpenSSL refuses the list, as one older than
  3.5 does, `harden_kex_groups` pins the classical groups alone and says so. Nothing changes on
  Python 3.14, where the pin is still inert. [docs/PHI.md](../docs/PHI.md) section 4 states what each
  list negotiates, and `tests/test_tls_kex_hybrid.py` measures it with real handshakes. NSA advisory
  PP-26-4956, action 2. (`BACKLOG #8724`)
