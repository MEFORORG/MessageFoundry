- **The federated step-up drops its action grant when its hard `auth.reauth` row raises or is
  cancelled, and, when the row raised outside a Vault Transit Outage, also asks the store, best
  effort, to end the session it rotated.** The rotated token is never handed back, so the user signs
  in again. In an Outage, and on a cancel, the rotated session is left live with no holder, as
  before, because an Outage ends nothing (ADR 0217, which says which raises read as an Outage). The
  password re-auth is unchanged. (`BACKLOG #8289` item 66)
