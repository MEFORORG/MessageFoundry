- **A cleartext-hop guard built with no hop posture now refuses an off-box hop instead of crossing
  it.** The guard behind at least plaintext MLLP, raw TCP, X12, plaintext DIMSE, anonymous plain
  FTP, cleartext SMTP and a generic-ODBC connection the engine classifies as cleartext did nothing
  when no posture was stamped. So a connector built outside the engine's construction gate, for
  example by an embedding that passes no `hop_posture` to `Engine` or `RegistryRunner`, crossed
  such a hop with no refusal and, beyond the generic-ODBC cell's own TLS-keyword warning, no
  warning. It now judges the hop as at
  `[security].enforcement = enforce`. **An embedding that runs at `[security].enforcement = warn`
  is judged as enforcing too, unless it also passes the posture:** the guard reads the posture the
  engine hands its runners, not the `security_enforcement` argument, so such an embedding now has
  its off-box cleartext lanes refused where they used to cross. The refusal leads with the missing
  posture and the refused host and port, then names the remedies. Pass the instance's posture:
  `hop_posture=` to `Engine` or `RegistryRunner`, `posture=` to `build_check_registry`, or
  `ai_settings=` to `create_managed_app`, whose posture takes its level from `security_settings`,
  not `security_enforcement` (wrapping any of these in
  `tls_policy.active_hop_posture` does not help, because each stamps its own posture around the
  builds). Or build a connector you construct directly inside `tls_policy.active_hop_posture`. Or
  declare `tls_hop_attested=true` with a `tls_hop_attested_reason` on the connection, or, on an
  outbound, `cleartext_accepted=true` with a `cleartext_reason`. A runner's failed-lane reason and
  its alert are cut short, so they may keep only the cause and the host; the remedies are in the
  refusal itself. As on an enforcing instance, the guard lets a loopback hop, an attested hop and
  an accepted hop cross, and an attested or accepted off-box hop is now logged, and an accepted one
  audited, where before it crossed silently. Cleartext SMTP keeps its own earlier check, which
  refuses a hop, loopback included, with no attestation or acceptance, so with no posture it
  crosses or refuses as before; what changes for it is that logging and audit record. `serve`
  always stamps the instance's posture, so a `serve` build is judged as before. The TLS revocation
  guard still does nothing with no posture. (`BACKLOG #4527`)
