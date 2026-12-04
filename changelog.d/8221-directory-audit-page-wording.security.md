- **Corrected: what the directory audit pages and some account-write rows mean.** An earlier entry
  said a reconciler pass that could not write a rename's `auth.ad_username_refreshed` row logs it
  at ERROR and goes on; it also pages `audit_write_failed` keyed `directory-reconciler:<action>`
  once the pass completes. The `directory-sign-in:<action>` key of that alert also fires when the
  sign-in's role write raises again on its retry without its row, whatever that error was, so it
  does not by itself mean a row was refused. docs/SECURITY.md, *Audit*, now says which local
  account writes commit their row in the write's own transaction, so a refused row fails the
  request, and names at least the writes that do not. No behaviour changed. (`BACKLOG #8221`)
