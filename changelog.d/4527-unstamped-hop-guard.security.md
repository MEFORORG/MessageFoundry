- **A cleartext-hop guard built with no hop posture now refuses an off-box hop instead of crossing
  it.** The guard behind at least plaintext MLLP, raw TCP, X12, plaintext DIMSE, anonymous plain
  FTP, cleartext SMTP and a generic-ODBC connection the engine classifies as cleartext did nothing
  when no posture was stamped. So a connector built outside the engine's construction gate, for
  example by an embedding that passes no `hop_posture` to `Engine` or `RegistryRunner`, crossed
  such a hop with no refusal and no warning. It now judges the hop as at
  `[security].enforcement = enforce`. **An embedding that runs at `[security].enforcement = warn`
  is judged as enforcing too, unless it also passes `hop_posture`:** the guard reads the posture
  the engine hands its runners, not the `security_enforcement` argument, so such an embedding now
  has its off-box cleartext lanes refused where they used to cross. The refusal names the missing
  posture and the remedies: pass the instance's posture to `Engine` or `RegistryRunner` as
  `hop_posture=` (wrapping an engine or runner in `tls_policy.active_hop_posture` does not help,
  because the runner stamps its own posture around each build), build a connector you construct
  directly inside `tls_policy.active_hop_posture`, declare `tls_hop_attested=true` with a
  `tls_hop_attested_reason` on the connection, or, on an outbound, declare
  `cleartext_accepted=true` with a `cleartext_reason`. The reason a runner records for a failed
  lane, and the alert that carries it, keep 200 characters: for a short connection name that keeps
  the cause and the `hop_posture=` remedy, never the later remedies, and the refusal itself carries
  the whole text. As on an enforcing instance, the guard lets a loopback hop, an attested hop and
  an accepted hop cross, and an attested or accepted off-box hop is now logged, and an accepted one
  audited, where before it crossed silently. Cleartext SMTP keeps its own earlier check, which
  refuses a hop, loopback included, with no attestation or acceptance, so with no posture it
  crosses or refuses as before; what changes for it is that logging and audit record. `serve`
  always stamps the instance's posture, so a `serve` build is judged as before. The TLS revocation
  guard still does nothing with no posture. (`BACKLOG #4527`)
