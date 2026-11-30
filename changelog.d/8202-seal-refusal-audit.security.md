- **A Vault transit Outage at an approval request's seal check is audited, and the API answers
  more seal refusal types.** Where the audit append still works, the approval gate writes an
  `authority.seal_unavailable` audit row, not a seal failure, for a request an Outage refuses at
  its seal check, at most once per report interval per request in each process, and pages each
  such refusal; its page no longer says that nothing was done. The API's seal backstop now also
  answers the Unverifiable and Outage refusal types that a route lets escape, with a 409 or a 503
  and `Retry-After` in place of the generic 500. It logs each such refusal, and pages and audits
  it, throttled per row, or per route where the refusal names no row. Limits are in
  [ADR 0217](../docs/adr/0217-an-unverifiable-transit-row-seal-is-denied-like-a-failed-one-and-the-ad-reconciler-ends-sessions-rather-than-holding.md).
  (`BACKLOG #8202`)
