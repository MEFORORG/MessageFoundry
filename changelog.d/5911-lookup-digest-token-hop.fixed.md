- **A `FhirLookup` with SMART behind a web proxy set up for Digest is refused before its proxy
  credential's crossing is judged.** Its `https://` token endpoint could never answer the proxy's
  407 on the `CONNECT`, and the lookup was refused only when its SMART provider was built, after an
  accepted crossing of that credential had been logged and recorded for a lookup that never ran.
  It now takes the early refusal the REST and FHIR outbounds take. A lookup built earlier in the
  same loop can still leave its own crossing record. (`BACKLOG #5911`)
