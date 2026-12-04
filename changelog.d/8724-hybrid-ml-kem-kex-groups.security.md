- **The approved TLS key-exchange groups now lead with hybrid ML-KEM.** `APPROVED_KEX_GROUPS` in
  `config/tls_policy.py` selects `SecP384r1MLKEM1024` or `X25519MLKEM768` whenever the peer offers
  one, as NSA advisory PP-26-4956 action 2 directs, else P-384, else P-256 or P-521. Plain X25519
  left the list; P-256 and P-521 stay for TLS 1.2 peers with P-256 or P-521 ECDSA certificates, so
  the list is not CNSA-compliant. The pin still takes effect only on an interpreter with
  `SSLContext.set_groups` (Python 3.15). Until then contexts inherit OpenSSL's default list, which
  on OpenSSL 3.5 already negotiates `X25519MLKEM768`; [PHI.md](../docs/PHI.md) §4 has the measured
  groups. The `GET /security/posture` `kex_groups` read-out names the new list. Where the linked
  OpenSSL refuses part of the list, the engine pins the subset it accepts, or nothing, and logs
  once what it pinned and dropped. (vault `BACKLOG #8724`)
