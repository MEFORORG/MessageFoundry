- **The federated step-up drops its action grant when its hard `auth.reauth` row raises or is
  cancelled, and, when the raise does not read as a Vault Transit Outage, also asks the store, best
  effort, to end the session it rotated.** The rotated token is never handed back, so the user signs
  in again. When the raise reads as an Outage the rotated session is left live with no holder, as
  before, because an Outage ends nothing (ADR 0217, which says which raises read as one). A cancel
  is treated the same way, because it can land while the row's audit MAC call waits on an Outage, so
  a cancel with Vault healthy also leaves the session live. The password re-auth is unchanged.
  (`BACKLOG #8289` item 66)
