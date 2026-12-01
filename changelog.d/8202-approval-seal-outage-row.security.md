- **An approval request whose seal Vault transit cannot check now writes an audit row.** Under
  `[store].cipher_provider = "vault_transit"`, the approval gate's 503 on a Transit Outage at a
  request's seal check also writes a best-effort, throttled `approval.seal_check_unavailable` row;
  before, it only paged. The row names the request, not who was refused. Its page, log line and
  503 text no longer say the request was refused, that nothing was done, or that Vault did not
  answer. (`BACKLOG #8202`)
