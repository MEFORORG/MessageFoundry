- **A cleartext-hop guard built with no hop posture now refuses an off-box hop instead of crossing
  it.** The guard behind plaintext MLLP, raw TCP, X12, plaintext DIMSE, anonymous plain FTP, cleartext
  SMTP and a generic-ODBC connection the engine classifies as cleartext did nothing when no posture
  was stamped. So a connector built with none, for example by an embedding that passes no posture to
  `Engine` or `RegistryRunner`, crossed such a hop with no refusal and no warning. It now judges the
  hop as at `[security].enforcement = enforce`. The refusal names the missing posture and the
  remedy: pass the instance's posture to the engine (`hop_posture=` on `Engine` or
  `RegistryRunner`, `posture=` on `build_check_registry`), or build the connector directly inside
  `tls_policy.active_hop_posture` with it, or declare `tls_hop_attested=true` with a
  `tls_hop_attested_reason` on the connection. A loopback hop, an attested hop and, on an outbound,
  `cleartext_accepted` still cross, as on an enforcing instance, and are now recorded as one records
  them: an attested crossing is logged and audited, and an accepted one warns and writes its
  acceptance record. `serve` always stamps the instance's posture, so a `serve` build is judged as
  before. Cleartext SMTP refuses the same hops as before: off the construction gate it was already
  refused unless attested or accepted. At least the TLS revocation guard (`RevocationHopGuard`)
  still does nothing with no posture. (`BACKLOG #4527`)
