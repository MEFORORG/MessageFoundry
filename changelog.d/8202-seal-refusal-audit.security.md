- **A request a Vault transit Outage refuses is audited, and the API answers every seal refusal
  type.** The approval gate writes an `authority.seal_unavailable` audit row, not a seal failure,
  for each request it refuses on an Outage, and its page no longer says that nothing was done.
  The API's seal backstop now answers the Unverifiable and Outage refusal types as well as a
  Forged row, with a 409 or a 503 and `Retry-After` in place of the generic 500, and pages and
  audits the refusal before it answers. See
  [ADR 0217](../docs/adr/0217-an-unverifiable-transit-row-seal-is-denied-like-a-failed-one-and-the-ad-reconciler-ends-sessions-rather-than-holding.md).
  (`BACKLOG #8202`)
