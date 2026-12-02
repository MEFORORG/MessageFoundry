- **A cleartext-hop guard built with no hop posture now refuses an off-box hop instead of crossing
  it.** The guard behind plaintext MLLP, raw TCP, X12, plaintext DIMSE, anonymous plain FTP, cleartext
  SMTP and a generic-ODBC connection the engine classifies as cleartext did nothing when no posture
  was stamped. So a connector built with none, for example by an embedding that passes no posture to
  `Engine` or `RegistryRunner`, crossed such a hop with no refusal and no warning (generic-ODBC
  still logged its TLS-unenforced warning, and cleartext SMTP's own pre-gate refused unless attested
  or accepted). It now judges the hop as at `[security].enforcement = enforce`. The refusal names
  the missing posture and the remedy: pass the instance's posture to the engine (`hop_posture=` on `Engine` or
  `RegistryRunner`, `posture=` on `build_check_registry`, `ai_settings=` on `create_managed_app`), or
  build the connector directly inside `tls_policy.active_hop_posture` with it. Otherwise, on an
  outbound whose hop is cleartext, declare `cleartext_accepted=true` with a `cleartext_reason`; or,
  where the hop is secure by means the engine cannot see, declare `tls_hop_attested=true` with a
  `tls_hop_attested_reason`. A loopback hop, an attested hop and, on an outbound,
  `cleartext_accepted` still cross, as on an enforcing instance, and are now recorded as one records
  them: an attested crossing logs a WARNING (a log line, not a store audit row), and an accepted one
  logs a WARNING and its acceptance record, which is also a WARNING log line, not a store audit row.
  `serve` always stamps the instance's posture, so a `serve` build is judged as before. Cleartext SMTP refuses the same hops as before: off the construction gate it was already
  refused unless attested or accepted. At least the TLS revocation guard (`RevocationHopGuard`)
  still does nothing with no posture. (`BACKLOG #4527`)
