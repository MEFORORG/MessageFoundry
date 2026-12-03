# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Operator-supplied trust-anchor integrity (ASVS 6.7.1, BACKLOG #285).

With OIDC and/or AD federation enabled the engine holds operator-supplied CA anchors on the LIVE
authentication path:

* ``[auth].oidc_tls_ca_cert_file`` — trusts the OIDC IdP legs (token endpoint + JWKS); loaded into the
  one opener both legs share (:func:`messagefoundry.auth.oidc_http.build_idp_opener`). Substituting this
  PEM permits JWKS substitution and forged id_tokens.
* ``[auth].ad_tls_ca_cert_file`` — trusts the AD LDAPS bind (:mod:`messagefoundry.auth.ldap`).
  Substituting this PEM permits an LDAPS MITM. ``LdapAuthenticator`` checks it at construction and
  hands ``ldap3`` the checked bytes (BACKLOG #2034), and the central preflight below checks it again at
  start and at every real reload (a dry-run reload runs no settings preflight).
* ``[api].tls_client_ca_file`` — the in-process mTLS console client-CA (:mod:`messagefoundry.api.tls`),
  which maps a verified peer cert to a principal with no bearer token. Substituting it admits a forged
  client cert.

The engine previously applied **no** integrity control to any of these. This module adds the
controls below, and is **dormant when no anchor is configured** — zero anchors set means
byte-identical behaviour (no preflight runs, no audit rows, no new settings effects):

1. A **read-only ACL preflight**: a group-/world-**writable** anchor (anyone who can write the file can
   substitute the anchor and defeat the TLS check that trusts it) is **refused** at ``[security].enforcement = enforce``
   and **warned + audited** at ``warn``. It reads the DACL with ``icacls`` as a *verify-only*
   check — it inspects the DACL and never changes it. Readability is deliberately not
   the threat (a CA certificate is public); tamperability is. The verdict is **tri-state**: a DACL the
   engine could not read is ``acl_indeterminate``, audited, and never reported as owner-only (BACKLOG
   #1142). Item 6 says when it refuses.
2. An **optional SHA-256 fingerprint pin** per anchor. A configured pin that the PEM's SHA-256 does not
   match **refuses** — always, independent of the enforcement dial — at construction and at reload.
   A pin may name its digest, as ``sha256:<hex>``; a bare pin is read as SHA-256. Each audit row
   names the digest of its fingerprint in ``algorithm``. The change check compares the anchor in
   the digest of the newest row that names a compiled-in digest. So a release that changed the
   digest, and kept the old one compiled in, would neither refuse a pin written for the old one
   nor record a false ``changed`` (BACKLOG #3425). A digest name this release does not compile in
   is refused (:data:`ANCHOR_DIGESTS`): a pin naming one refuses, and a row naming one is skipped.
3. An **anchor-changed audit event**: when a configured anchor's fingerprint differs from the previously
   observed load's, a first-class ``auth.trust_anchor`` audit row is written (reusing
   :meth:`~messagefoundry.store.base.Store.record_audit`, mirroring the ``config_reload`` fingerprint row).
4. A **path check** (BACKLOG #1142, the directory arm): every object from the volume root down to the
   anchor, links included, read in-process by SID on Windows and by ``lstat`` on POSIX
   (:mod:`messagefoundry.auth.anchor_path`). A directory that lets an untrusted principal delete or
   rename an entry lets it replace the anchor without any right on the file itself. ``path_ok`` is
   ``False`` then, and it refuses at ``enforce`` and warns at ``warn``, as ``acl_ok`` does. So
   does, on POSIX, a finding the check refuses without confirming replacement: at least the
   missing-entry rule ``anchor_path.posix_path_verdict`` states, which is that rule's one
   statement, and the type and write-bit findings on a file the path continues past (vault
   BACKLOG #6063); an owner finding on such a file stays a confirmed one. Its message shows the
   unconfirmed ones, and the past-a-file reason, apart from the replaceable ones. A chain that
   could not otherwise be read is
   ``path_indeterminate`` and audited; item 6 says when it refuses. The file
   arm (1) still runs beside it, so the combined verdict is never weaker than the file arm alone.
5. **The checked bytes are the loaded bytes** (BACKLOG #1142, slice 2). :func:`evaluate_anchor` reads
   the file once and keeps the bytes it hashed. :func:`verified_anchor_cadata` hands those bytes to the
   TLS context as ``cadata=``, so no consumer that loads through it opens the file a second time.
   Before this, a file swapped between the check and the load was trusted unchecked. The AD anchor
   joined in BACKLOG #2034: ``ldap3`` used to read it by path on every bind, and now gets the checked
   bytes as ``ca_certs_data``. **Not covered:** the audit row of the central preflight, which records
   its own read rather than the consumer's, and the anchors of items 9 to 12, which still load
   by path.
6. **An indeterminate read refuses at ``enforce``, and a matching pin is the escape** (BACKLOG #1142,
   slice 3). When the ACL or the path could not be settled, the engine cannot say who else can
   replace the anchor, so ``enforce`` refuses to load it. A configured SHA-256 pin that matches the
   bytes read lets it load anyway, with a warning and the audit row: since item 5 those bytes are the
   bytes the context loads, so the pin already defeats a substitution. ``warn`` warns and loads.
   A Windows path whose spelling the walk does not read as the object the open reaches is not
   such a read: the causes in :data:`~messagefoundry.auth.anchor_path.DEFINITE_CAUSE_KINDS`, at
   least a device prefix the walk does not read, a DOS device name it would open as the device,
   and a reserved name after a device prefix that the walk reaches, are definite findings, which
   no pin escapes (vault BACKLOG #5197). Their refusal offers no pin: it names one fix, to move
   the anchor and name it by a plain spelling. A walk that stops first, at a share or at a name or
   volume the host could not read, stays indeterminate. The POSIX findings item 4 names are
   definite too, so no pin escapes them. That covers only what the path check's own read saw, as
   the missing-entry rule states: an anchor removed after the check read its entry is not refused
   by that rule, and a failed re-read of a parent after ``..`` stays indeterminate.
   The refusal of an indeterminate read names both fixes: move the anchor, or set the pin. Under a
   mount the check cannot vouch for, it names no move, and offers the pin only where the path has
   no definite finding and the anchor's consumer loads the verified bytes. Where the path continues
   past a file, or carries a POSIX finding item 4 names, it offers neither: the path's own fix
   comes first (vault BACKLOG #6063).
7. **The per-connection inbound CAs** (BACKLOG #1142, slice 3). Every inbound connection whose server
   context requires a peer certificate (``tls`` and ``tls_ca_file`` set: MLLP, the HTTP listener and
   the DICOM SCP) gets the same checks. The connector loads its CA through
   :func:`inbound_ca_cadata` when it builds its context, and :func:`registry_anchor_specs` feeds the
   audited preflight each time a graph is loaded.
8. **A changed settings anchor takes a restart, and a reload says so** (BACKLOG #2185). The three
   settings anchors above are loaded once, when their consumer is built, and no reload rebuilds
   one. A reload still re-checks each file. :func:`verified_anchor_cadata` records the fingerprint
   of the bytes it hands each consumer. When the bytes on disk differ from those, the settings
   preflight logs a WARNING and audits a ``restart_required`` row. It does so on every reload whose
   anchor check passes, until the engine restarts. Item 3's ``changed`` row cannot do this job. It
   compares with the last AUDITED fingerprint, so it goes quiet after one reload while the
   consumers still trust the start-time bytes.
9. **The dialling CAs** (vault BACKLOG #2371). A connection that dials out reads its
   ``tls_ca_file`` to verify the server: every outbound that takes the key, a ``FhirLookup``, and
   an inbound ``Ftp`` poller. Each takes the checks of items 1 to 4 under the label
   ``outbound:<name>``, ``fhir_lookup:<name>`` or ``inbound:<name>``, on the inbound dial. A pin
   mismatch always refuses, and an exposed or unjudged CA refuses at ``enforce``. **When** a
   refusal lands follows ADR 0031, as amended on 2026-10-06, and for a ``FhirLookup`` on
   2026-11-11:

   * An outbound or an ``Ftp`` poller is checked when its lane is built, at start and at an
     operator start (:func:`make_lane_anchor_check`). A refusal fails that lane only, with the
     audit row, and the rest of the graph comes up.
   * A ``FhirLookup`` is checked as the runner builds the lookup executor at start, through the
     same lane check under its own label (vault BACKLOG #3582). An engine started with no graph
     takes its first one by reload. That load checks each lookup CA before its build check,
     which leaves out one the check refused, so that one is isolated as at a start. A refusal fails that lookup only,
     with the audit row, as a lookup that fails to build is isolated (vault BACKLOG #3008): it is
     recorded failed and alerted, every Handler call to it fails closed, and the rest of the graph
     comes up. Nothing is dialled for it.
   * Before a reload quiesces, the runner checks each lane the reload builds or keeps running, and
     a refusal refuses the whole reload. It does not read an idle lane: one not deployed, an
     ``auto_start=False`` lane not running, one below a DR threshold, a poller outside its
     schedule window, or a lane its CA failed whose config has not changed. A reload leaves that
     last kind failed. A config change or an operator start builds it, and checks it then.
     Only these checks skip an idle lane. A reload's build check still builds every deployed
     connector, and those that read the file as they are built refuse one they cannot load.
   * A reload builds every ``FhirLookup`` again, so before its build check the runner checks
     each one the new graph declares, idle or not, and a refusal refuses the whole reload. A DR
     activation checks them inside its bounded preflight instead, and its reload checks them
     again only if another reload changed the graph in between. Its build still loads each
     lookup's file, with no bound, as a lane's build loads its own. In a reload, a check the
     store stopped refuses only once no lookup or lane CA is refused, and ahead of a
     build-check failure (BACKLOG #3091). In a
     DR activation's preflight it refuses there, as the preflight's other checks do.

   **Not covered: the checked bytes are not the loaded bytes here.** These hops build their
   context from the path, with ``cafile=``, after the check. So a file swapped between the check
   and the build would be trusted unchecked until that connection is built again. A reload
   re-checks the file on disk, not the bytes a live hop loaded, and rebuilds only a connection
   whose config changed. For that reason the spec carries ``loads_verified_bytes=False``: a
   matching pin is NOT the item 6 escape here, and the PEM shape checks are skipped, since
   ``cafile=`` loads what ``cadata=`` refuses. Only the private-key refusal runs (BACKLOG
   #3745, :func:`_refuse_a_private_key`), on the bytes the check read. Item 5 closed the same gap for the inbound CAs.
   A CA the hop never reads, such as one behind ``use_tls=False`` or an ``http://`` url, is not
   checked, and a pin beside it is refused (:func:`unread_ca_reason`).
10. **The dialling settings CAs** (vault BACKLOG #3188). At least three settings name a CA that an
    engine hop verifies its server with: ``[tls].internal_ca_file``, ``[alerts].email_tls_ca_file``
    and ``[logging].forward_tls_ca_file``. :func:`collect_anchor_specs` adds each to the settings
    preflight when its hop reads it, so it takes the checks of items 1 to 4 at start and at every
    reload. An exposed or unjudged CA refuses the start or the reload at ``enforce``. A CA its hop
    does not read is not checked: the internal CA under ``trust_anchor_mode = "system"``, and the
    other two when their sender is off, sends in cleartext or verifies nothing.

    **Not covered**, as in item 9: these hops load the file by path with ``cafile=``, so the
    checked bytes are not the loaded bytes. The specs carry ``loads_verified_bytes=False`` and no
    pin, so no pin can stand in for an unjudged read, and the PEM shape checks are skipped but
    for the private-key refusal (BACKLOG #3745). The
    hops read the file on their own schedule, not at the check. The SMTP hop reads it at every
    send, so a file swapped between reloads is trusted by the next send, and this check finds the
    swap at the next reload. A connection that falls back to the internal CA reads it when it is
    built, and the log forwarder reads it once, when ``serve`` builds it. Those keep the bytes they
    read until they are built again, but item 8's restart report skips these anchors, since no
    consumer records a fingerprint for them: a reload writes ``changed`` and no
    ``restart_required``. The internal CA is checked under ``augment`` or ``pinned`` even when every
    hop is loopback or names its own ``tls_ca_file``, and so never reads it.

    **The hops built before this preflight take the checks first** (BACKLOG #3470), through
    :func:`anchor_refusal`, which writes no audit row. At least four are covered:

    * ``serve`` checks ``[logging].forward_tls_ca_file`` before it builds the log forwarder. A
      refusal builds no forwarder and logs a WARNING that forwarding is off. ``serve`` hands the
      refusal to the API lifespan, which refuses the start once this preflight has run. It has
      its rows when the file can be read, and is marked ``unaudited`` if this preflight passed.
      At least these run first: the API TLS pair is minted or renewed, the store is created and
      migrated, and the startup attestation runs and may alert. Their log records reach stdout
      and the log file but no collector. No listener binds, since uvicorn binds after the
      lifespan. A start refused for another reason before uvicorn runs the lifespan, such as at
      the API TLS context build, runs no attestation and no lifespan, though the API TLS pair may
      already be minted or renewed. Such a start writes **no** audit row for either anchor: it
      opens no store (BACKLOG #5391). ``serve``'s exit hook logs a WARNING with the refusal's
      reason for at least the collector CA and a client CA the build refused as an anchor refusal
      or as an ``OSError`` naming that file. Other refusals may log nothing, at least a client CA
      path that is a directory, pipe or device, a path the OS rejects, and the CRL's other build
      refusals. So may at least these exits: an interrupt, an exit uvicorn takes before the
      lifespan starts, and an exit inside the lifespan before this preflight runs.
    * ``supervise`` checks the same CA before it builds its own forwarder, and refuses on stderr
      before any engine shard spawns. Its process has no audited preflight, so no row is written.
    * The API lifespan checks the CA of :func:`smtp_hop_anchor_spec` before it builds an alert
      notifier with an email transport. It checks only a CA this preflight is given. A refusal
      builds no email transport, and no alert is suppressed for it. A rule that sent only by
      email uses the other transports instead. With none there is no notifier, and the logging
      sink logs each alert, so an email page becomes a log line. This preflight then refuses the
      start, with its rows when the file can be read. If it passes instead, the file changed or a
      read failed once. The first refusal is raised then, marked ``unaudited``: no row records
      it.
    * The offline security notifier of the recovery commands checks the same CA. A refusal drops
      the notice with a WARNING and never refuses the recovery.

    Under ``warn`` an exposed or unjudged CA warns and goes on. A file that cannot be read still
    refuses, at either setting. The forwarder's check prints its warning scrubbed to stderr, since
    no log handler is installed yet. ``supervise`` logs it again once its forwarder is up, and in
    ``serve`` this preflight logs it again.

    **Accepted:** these checks keep the check-then-load gap above, since each hop still loads the
    file by path after its check. A reload adds no second check; this preflight is the reload's.

    **Declined** (BACKLOG #3470). The internal CA check stays for an instance whose hops never
    read the file, as the paragraph above says. This preflight runs before any graph is loaded,
    so it cannot tell. A reload can also add a hop that reads the CA. It errs toward refusing.
    And each spec builder restates its hop's enable conditions rather than sharing one predicate
    with the hop's builder. One predicate would run
    through the alert sinks, the security notifier and the forwarder builder. That is a refactor
    of three modules for a drift no finding has shown. The read and unread tests pin each
    builder's conditions, not their agreement with the hop.
11. **The store's own trust anchors: the SQL Server pin and the PostgreSQL CA** (vault BACKLOG
    #3714, #4203). The PostgreSQL CA is the last paragraph of this item; the rest is the pin.
    ``[store].ssl_root_cert`` on SQL Server is
    sent as the ODBC ``ServerCertificate`` pin, under ``Encrypt=strict``, so it is the store hop's
    only trust anchor. :func:`collect_anchor_specs` adds it under the label
    ``store_sqlserver_pin`` (:func:`store_pin_anchor_spec`), so it takes the audited checks of
    items 1 to 4 at start and at every real reload (a dry-run reload runs no settings
    preflight). The store checks it too at each open, before any
    connect, with no audit row, because the store that holds the rows is not open yet. So a pin
    the store refuses stops the start with no row: for an ACL or path finding at ``enforce``, and
    for an unreadable file or refused content at either setting.
    **Not covered**, as in item 9: the driver reads the file by path at each connect, so the
    checked bytes are not the loaded bytes, and the spec carries ``loads_verified_bytes=False``
    and no fingerprint pin. A changed file is used by the next connect. The next start or reload
    (a dry-run reload runs none of this preflight) compares it with the last audited
    fingerprint, and writes ``changed`` and no ``restart_required``, over the hop the next
    paragraph limits.

    **The pin's audit rides the hop the pin protects.** The baseline that compare reads
    (:func:`_last_fingerprint`), and every row this check writes (:func:`_record`), go over the
    store's own connections, which this pin secures. So a swapped pin that lets another server
    answer the hop can keep its own change out of the real store:

    * At a start, the store is opened before this check runs, and every connection it opens reads
      the pin on disk. When the new pin matches the real server, as after a certificate renewal,
      the read and the rows reach the real store. When it admits another server instead, and
      that server passes the store open, the read and the rows go to that server. It may relay
      them to the real store, as a proxy would, so a ``changed`` row in the real store does not
      by itself show a harmless renewal.
    * At a reload, a pooled connection opened before the swap may still reach the real store,
      and one opened after it reaches whichever server the swapped pin admits. One baseline read
      can take up to :data:`_FINGERPRINT_PAGES` store calls, and each row is a call of its own, so
      at least the read and a row, or two pages of one read, can go to different servers.
    * A reload checks only the engine process that runs it. At least under ``supervise`` each
      engine shard reloads on its own (ADR 0073), and an engine shard that has not reloaded has
      not run this check, though each new connect of its store reads the swapped file too.
    * A server that answers has at least three ways to keep the change out of the real store. It
      can answer the read with the new fingerprint: then the change check writes no row and logs
      nothing, and where the file passes its other checks too, no row this preflight writes
      records the swap; only the in-process compare below logs it, and only for a swap made
      after the process first checked the pin. It can answer with no row: then a fresh ``observed`` row is written in place of
      ``changed``. Or it can acknowledge the ``changed`` row, which the real store never
      receives. Where a row is written and its commit returns, the audit tee
      (:mod:`messagefoundry.store.audit_tee`) still logs a copy. A collector receives it only
      where a log forwarder is configured and up, and the first way writes no ``changed`` or
      ``observed`` row to copy.

    So the change audit in the store is only as good as the hop it is meant to catch. **The
    in-process compare** (vault BACKLOG #3714 step 9) does not read the store: each settings
    preflight of the pin compares the file with the first pin bytes this engine process checked
    and passed, at a store open or else at a preflight (:data:`_STORE_PIN_FIRST_CHECKED`), and logs
    a WARNING at each check that finds them different; the baseline does not move until a
    restart. It writes no row and refuses nothing. It reads the file only when a check runs, so
    at least a swap undone before the next check is not seen. A restart starts a new baseline, so
    it does not see a swap made before the process first checked the pin, and each engine process
    holds its own. A pin that passes a preflight with only a warning, such as an expired one, can
    become the baseline where no store open in this process passed one first. The file
    checks are judged on the file, not on the store, and refuse or warn as they do elsewhere (the
    next paragraph says which a reload runs); only their rows travel the hop. A file that cannot
    be read refuses before this anchor writes any row. **A refusal at a reload refuses the
    reload, and at ``enforce`` it also stops new store connects** in the engine process that ran
    the check (vault BACKLOG #3714 step 11, :data:`_STORE_PIN_REFUSED`). **This paragraph is
    where the hold is stated; the code and messages that act on it point here.** What sets it: a
    refusal at ``enforce`` that is a verdict on the file's content, its ACL or its path, a pipe or
    device at the path refused as not a regular file among them (:func:`_transient_read_fault`),
    or an ACL or path that could not be read, since whoever swapped the file can make its
    ACL unreadable. Some file read faults set nothing
    (:func:`_transient_read_fault`, which lists at least which and names the known residuals,
    and says which of them reach a read at ``enforce``). Any other ``OSError`` sets the hold.
    What the hold refuses: at least the new connects the
    SQL Server store's pool makes, those of its claim holders and sync handoff pools, and the
    store open's own database-options connects
    (:func:`~messagefoundry.store.sqlserver.refuse_connect_after_pin_refusal`). A store call that
    needs one of those connects fails while the hold stands. What lifts it: a later settings check
    at ``enforce`` that passes the pin with no content warning, or a store open in that process
    whose checks pass the pin at ``enforce``, in each case only where the pin is unchanged from
    this process's in-process baseline (:func:`release_store_pin_refusal`). A changed pin keeps the
    hold, with one ERROR, so a swapped pin cannot lift it by passing after an ACL fix; a renewal
    then takes a restart. Where no baseline was held before such a check, the pin it passes
    becomes the baseline first, and so lifts the hold. A restart once the file is corrected lifts
    it too, since the hold is held in memory. A reload may not reach the pin's check: at least an
    earlier anchor's refusal ends the preflight first, and a reload route that makes a store call
    before the check fails there whenever that call needs a new connection, such as when no
    pooled connection is free and the pool is below its size. Once no pooled connection is left,
    as after a server restart or a failover, each such call needs one, so only a restart lifts
    the hold. The store is not
    closed: the connections already in its pool can stay open, whichever server they reach, and
    the store goes on using them. At ``warn`` a new connect reads the file on disk then, as
    above. So where the refusal follows a swap, correcting the file does not by itself end the
    pooled connections opened under the swapped pin; a restart after the file is corrected does. Every
    login and query those connections carried went to the server the swapped pin admitted, so
    the store login and that traffic are to be treated as exposed. A
    restart with the swapped file still in place does not undo the swap: the start opens the
    store with that file unless a file check refuses it. Where the refusal follows an ACL or path
    finding on unchanged bytes, the fix is the one its message names. The refusal's own rows
    travel the hop like any other row.

    **The rule at a settings check, such as a reload.** It reads the whole pin file. A private-key
    PEM label refuses, with a ``pem_refused`` row (BACKLOG #3745). Other content problems the
    store open would refuse, the pin's size and validity period included
    (:func:`_server_pin_warning`), **warn and do not refuse**: a WARNING and a
    ``pin_content_warning`` row whose ``reason`` names the check. A repeat with unchanged
    fingerprint and outcome writes no further row (:data:`_STORE_CONTENT_RECORDED`). The ACL, a
    change and the path (items 1, 3 and 4) behave as for every anchor; the spec has no pin.
    The store open refuses as before. At ``warn`` the start logs the pin's ACL or path warning
    once: the preflight skips one the store open just logged (:data:`_WARNED_AT_OPEN`).

    **The PostgreSQL ``ssl_root_cert``** (vault BACKLOG #4203) is a CA bundle the store loads by
    path at each new connection. :func:`collect_anchor_specs` adds it under the label
    ``store_postgres_ca`` (:func:`store_postgres_ca_anchor_spec`), so in ``serve`` it takes the
    audited checks of items 1 to 4 and the private-key refusal at start and at every real reload
    (a dry-run reload runs no settings preflight), with no pin. It reads at most its own cap,
    :data:`POSTGRES_CA_MAX_BYTES` (16 MiB, not the pin's), and one byte more, and refuses a
    longer file, with a ``pem_refused`` row, written once per fingerprint and outcome as for the
    pin. For a longer file, the fingerprint in its rows covers only the bytes read, not the
    whole file. Unlike the SQL Server pin, the store runs none of these checks when it opens. At a
    start the store has already been opened with this file when this check runs, so its
    connections may have trusted the file and sent the store login. A command that opens the
    store and runs no preflight does not check the file at all. What the paragraphs above say of the pin's audit riding its own hop, and of a refused reload
    leaving the pool open, holds for this CA too, except the in-process compare and the refusal
    of new connects, which run for the pin alone: a swap of this CA that the store's answer hides
    is not logged, and a refused reload leaves the store connecting.
12. **A generic DATABASE connection's driver CA** (vault BACKLOG #3090, step 7). The CA file a
    generic-dialect ``Database`` outbound or ``DatabasePoll`` names as ``odbc_params`` ``sslca``
    is a lane CA, as in item 9 (:func:`database_ca_anchor_spec`), under the lane's own label. It
    takes the checks of items 1 to 4, and the build's own content checks: the encryption-header
    refusal and the private-key refusal. When those land follows item 9: a group- or
    world-writable file, or one whose bytes fail, refuses that lane when the lane is built or an
    operator starts it, and refuses the whole reload when a reload pre-check finds it on a lane it
    keeps running. ``warn`` warns instead for the ACL and path. A file swapped since the last
    check writes a ``changed`` row. A CA the driver never reads under ``sslmode=disable`` is not
    checked (:func:`unread_ca_reason`), and neither is a missing file or a directory, which the
    build leaves to the driver. A value the build's remote-path check refuses is refused here as a
    setting, in every ``sslmode`` (BACKLOG #2705), for ``sslcapath``, ``sslcert`` and ``sslkey``
    too, though none of those is an anchor; ``docs/CONNECTIONS.md``, Generic ODBC, states that
    check's limits.
    A pipe or device is refused unread, since :func:`evaluate_anchor` reads only a regular file;
    that holds for every anchor here since vault BACKLOG #3090. Unread is not unopened on Windows:
    the stat that judges the path opens it there, so a named pipe's server sees a connect first
    (:func:`read_if_regular`). Only a driver file's value goes through the remote-path check before
    that stat; a ``tls_ca_file`` does not.

    **Each connect the lane's pool opens checks the file again** (vault BACKLOG #3090, step 7):
    its first fill, every grow and every replacement. The pool's executor
    (``transports.database._CaGatedExecutor``) runs :func:`refuse_lane_anchor_at_connect`, this
    check's judgement less its store, on the worker thread right before ``pyodbc.connect``, at the
    ``[security].enforcement`` dial the connection was built under. A file it refuses, or cannot
    read, refuses that connect. On an outbound lane that is a ``config_fault``, as a build refusal
    fails the lane, except a read fault the next read may not repeat (:class:`AnchorReadFault`),
    which is retried; a ``DatabasePoll`` tries again at its next tick.

    **Not covered**, at least, as in item 9: the driver reads the file by path. A connection the
    pool already holds is not closed when its file fails a later check; it was opened on the file
    as it was then. A connect's re-check writes no audit row and keeps no baseline, so a file
    swapped for another that passes connects, with no ``changed`` row until the next lane check.
    It checks only the spelling the driver is handed, as the lane check does. Any check-then-load
    leaves a swap window, as for ``sslkey``: here it runs from the re-check's read of the file to
    the driver's own open of it inside ``pyodbc.connect``, which comes during the TLS handshake,
    after the dial, so it spans at least the path and ACL reads and the dial. There is no pin:
    ``odbc_params`` has no pin setting. An ``sslcapath`` CA directory, which a driver also reads
    to choose whom to trust, is not an anchor at all: no ACL, path, content or audit check covers
    it or its entries, only the remote-path check of the folder and, on Windows, the check of its
    listing and entries (``transports.database._capath_entries_leave_host``). Nor
    is the lane check skipped for a TLS-off keyword other than ``sslmode``, such as ``Encrypt``.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import json
import logging
import os
import posixpath
import re
import shlex
import ssl
import stat
import subprocess  # nosec B404 — used only to read a DACL via icacls (fixed tool, no shell)
import time
from collections.abc import Awaitable, Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, NamedTuple, Protocol, runtime_checkable

from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS
from messagefoundry.auth.anchor_path import (
    LINK,
    MISSING_ENTRY,
    OVERLAY_HOLDS_AN_ENTRY,
    OVERLAY_TABLE_CHANGED,
    PAST_A_FILE,
    PATH,
    POSIX_TRUSTED_FS,
    TRAILING_AFTER_A_FILE,
    ChainFinding,
    PathVerdict,
    anchor_path_verdict,
)
from messagefoundry.childenv import system_tool_environment
from messagefoundry.config.models import ConnectorType, bool_setting, remote_file_protocol
from messagefoundry.connection_names import fhir_lookup_record_name, inbound_record_name
from messagefoundry.credential import constant_time_equal
from messagefoundry.path_reach import is_unreachable
from messagefoundry.redaction import codec_safe_str, log_timestamp, safe_exc
from messagefoundry.service_status import _system_exe
from messagefoundry.threadhop import to_thread_or_loop

if TYPE_CHECKING:
    from messagefoundry.config.settings import (
        AlertsSettings,
        ApiSettings,
        AuthSettings,
        LoggingSettings,
        StoreSettings,
        TlsSettings,
    )
    from messagefoundry.config.wiring import Registry, WiringError
    from messagefoundry.pki import PinReason
    from messagefoundry.store.base import Store

log = logging.getLogger(__name__)

#: The audit action for every trust-anchor observation. One action so an operator can filter the whole
#: family, and so :func:`_last_fingerprint` can find the prior load. The ``event`` field in the detail
#: carries which one: ``observed`` (baseline), ``changed``, ``pin_mismatch``, ``acl_insecure``,
#: ``acl_indeterminate`` (the ACL could not be determined, BACKLOG #1142), ``path_insecure`` and
#: ``path_indeterminate`` (the path check, BACKLOG #1142 directory arm), and ``pem_refused`` (the
#: file is not text the TLS library loads as trust anchors: no PEM block or a TRUSTED CERTIFICATE
#: block since BACKLOG #1142 slice 3, and anything its ``cadata=`` load refuses since #2025; and,
#: since BACKLOG #3745, a file naming a private-key label, which the TLS library would load, on
#: every anchor; at least the other refusals of :func:`_refuse_by_path_content` write it too; its
#: ``reason`` is the refusal's :attr:`TrustAnchorError.scope`, vault BACKLOG #4569, #3714), ``pin_content_warning`` (a SQL Server
#: pin the store open would refuse, found by a settings check, which warns and does not refuse;
#: its ``reason`` is the warning's ``scope``; module item 11, vault BACKLOG #3714), and
#: ``restart_required`` (a reload found a settings anchor whose bytes differ from the ones its
#: consumer loaded, BACKLOG #2185).
AUDIT_ACTION = "auth.trust_anchor"


class TrustAnchorError(Exception):
    """An operator-supplied trust anchor failed its integrity preflight: at least a configured
    SHA-256 pin mismatch, a file that holds no loadable PEM block or names a private-key label,
    content its own checks refuse, such as an oversized PostgreSQL store CA, a file that cannot
    be read, or, under ``[security].enforcement = enforce``,
    an ACL or path that lets another principal replace it or that could not be read. Raised at
    construction and at reload so the engine refuses a tampered/exposed anchor rather than silently
    trusting it.

    ``unaudited`` is True in two cases where the refusal may have no row behind it. One is when the
    preflight refused the anchor while the store refused one of its ``auth.trust_anchor`` rows
    (BACKLOG #3091). The other is when a check before the store opened refused an anchor that the
    preflight then passed (BACKLOG #3470, module item 10). False does not prove a row exists: a
    file that cannot be read is refused before any row is written.

    ``setting`` names what was refused the way :attr:`AnchorSpec.setting` does, such as
    ``inbound connection 'IB_X' tls_ca_file``, with no path: the pin's setting where the pin did
    not parse. At least these set it: the audited check (:func:`_preflight_one`), a reload's lane
    check (:func:`connection_anchor_failure`), and the API context build for its
    ``[api].tls_client_crl_file`` refusal, which has no audit row behind it (BACKLOG #5391). So
    a set ``setting`` does not mean a row was written. ``None`` where the raiser did not know it.
    A caller that may not show the refusal's own text, such as a DR activation's abort, shows this
    instead (vault BACKLOG #3498).

    ``fixed_text`` is True for a message built from fixed words, a connection's name and a
    setting key, never from a refusal's own text, such as a lane's status line. A caller may then
    keep more of it than its usual length limit (vault BACKLOG #3498).

    ``scope`` is a fixed word naming the content check that refused, such as ``private_key``, set
    by those checks. A ``pem_refused`` row carries it in place of the refusal's text, which names
    the path (vault BACKLOG #3714). ``None`` for any other refusal."""

    unaudited: bool = False

    def __init__(
        self,
        *args: object,
        setting: str | None = None,
        fixed_text: bool = False,
        scope: str | None = None,
    ) -> None:
        super().__init__(*args)
        self.setting = setting
        self.fixed_text = fixed_text
        self.scope = scope


class AnchorReadFault(TrustAnchorError):
    """A trust anchor that could not be read, refused as :func:`_unreadable_anchor` words it, with
    ``transient`` saying whether the next read may not repeat the fault: what
    :func:`_transient_read_fault` counts, less any ``PermissionError``, since a file the engine is
    denied may stay denied, and a refusal that stops the lane keeps its queue where a retry would
    drain it. Raised by :func:`refuse_lane_anchor_at_connect`, so a connect that met such a fault
    can be retried rather than stop its lane (vault BACKLOG #3090, step 7)."""

    transient: bool = False

    @classmethod
    def of(cls, spec: AnchorSpec, exc: OSError) -> AnchorReadFault:
        refusal = cls(str(_unreadable_anchor(spec, exc)), setting=spec.setting)
        refusal.transient = not isinstance(exc, PermissionError) and _transient_read_fault(exc)
        return refusal


class AnchorSettingRefused(ValueError):
    """A lane's CA settings were refused before any audit row was written: at least a
    ``tls_ca_pin`` that is blank, not text, does not parse, or is set beside a CA the hop never
    reads, and a CA path the OS will not take, such as one holding a NUL.
    :func:`make_lane_anchor_check` raises it, since that check knows which of its steps refused,
    so a caller tells a setting to fix from a file to fix by this class and not by a bare
    ``ValueError``, which a ``WiringError`` also is (vault BACKLOG #3498). A pin that does not
    parse is raised from the :class:`TrustAnchorError` naming the pin's setting."""


def explicit_cause[E: BaseException](exc: BaseException, kind: type[E]) -> E | None:
    """The first ``kind`` on ``exc``'s explicit ``__cause__`` chain, ``exc`` itself included, or
    ``None``. It is how the settings, registry and lane checks raise a refusal or a store fault,
    and how ``build_test_connector`` wraps one.

    An implicit ``__context__`` is not followed: an unrelated error raised while a refusal was
    being handled would then lose its own text. A cycle ends the walk. The DR activation's abort
    and the API's reload, connection-test and connection-control routes share it (vault BACKLOG
    #3498, #3746)."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, kind):
            return cur
        seen.add(id(cur))
        cur = cur.__cause__
    return None


def trust_anchor_cause(exc: BaseException) -> TrustAnchorError | None:
    """The first :class:`TrustAnchorError` on ``exc``'s explicit cause chain
    (:func:`explicit_cause`)."""
    return explicit_cause(exc, TrustAnchorError)


class AnchorStoreUnavailable(Exception):
    """The store refused an audit read or write that a trust-anchor check needs (BACKLOG #3091).

    It is **not** a :class:`TrustAnchorError`. It is raised only for an anchor that passed its
    checks, or for the advisory ``restart_required`` row after every anchor passed, so a reload it
    stops audits ``reason="store_unavailable"``, not ``trust_anchor``. Its ``__cause__``
    is the backend's own exception; this is the one class a caller can catch."""


@dataclass(frozen=True)
class AnchorSpec:
    """One operator-supplied trust anchor to preflight.

    ``label`` is the stable, PHI-free audit key (``"oidc"`` / ``"ad"`` / ``"api_client"`` /
    ``"tls_internal_ca"`` / ``"alerts_email_ca"`` / ``"logging_forward_ca"`` /
    ``"store_sqlserver_pin"`` / ``"store_postgres_ca"`` / ``"inbound:<connection>"`` /
    ``"outbound:<connection>"`` / ``"fhir_lookup:<name>"``);
    ``setting`` is the human-facing config key for messages; ``path`` is the configured PEM; ``pin``
    is the optional configured pin, as :func:`parse_anchor_pin` reads it; ``pin_setting``
    names where that pin is set, so a refusal can name the escape.

    With ``loads_verified_bytes`` True, the default, the consumer must load the bytes the check
    read (slice 2's ``cadata=``), never the file again. That is what lets a matching pin stand in
    for an unreadable ACL or path, and why the anchor takes the PEM shape checks of
    :func:`anchor_cadata`. **A consumer that reads the file again by path must not reuse a spec
    with this True**: the pin would vouch for bytes it never loaded. The AD anchor did exactly that
    until BACKLOG #2034. The anchors of module items 9 to 12 still read by path, so their specs
    carry ``False``.

    ``refuses_encryption_header`` adds the encryption-header refusal to a ``False`` spec's content
    checks (module item 12). A spec with ``loads_verified_bytes`` True takes it in
    :func:`anchor_cadata` already.

    ``server_pin`` gives a ``False`` spec the SQL Server pin's content checks, the ones the store
    runs at open; module item 11 says which of them warn and which refuse.

    ``max_bytes`` bounds the read of a ``False`` spec: :func:`evaluate_anchor` reads at most that
    many bytes and one more, and the settings preflight's content checks
    (:func:`_refuse_by_path_content`) refuse a longer file. :func:`enforced_anchor`,
    :func:`enforce_anchor` and :func:`anchor_refusal` run no content check, so they pass a longer
    file, and the bytes and fingerprint they judge stop at that bound. ``None``, the default,
    reads the whole file."""

    label: str
    setting: str
    path: str
    pin: str | None = None
    pin_setting: str | None = None
    loads_verified_bytes: bool = True
    refuses_encryption_header: bool = False
    server_pin: bool = False
    max_bytes: int | None = None

    def __post_init__(self) -> None:
        if self.max_bytes is not None and self.max_bytes < 1:
            raise ValueError("max_bytes must be at least 1, or None for an unbounded read")
        if self.server_pin and self.loads_verified_bytes:
            raise ValueError("server_pin needs loads_verified_bytes=False, or its checks never run")
        if self.server_pin and self.max_bytes is not None:
            raise ValueError("server_pin reads the whole file, so it takes no max_bytes")
        if self.max_bytes is not None and self.loads_verified_bytes:
            raise ValueError("max_bytes needs loads_verified_bytes=False, or its check never runs")
        if self.server_pin and self.refuses_encryption_header:
            raise ValueError(
                "server_pin judges an encryption header in the pin's own words, so it takes no "
                "refuses_encryption_header"
            )


@dataclass(frozen=True)
class AnchorVerdict:
    """The pure result of inspecting an anchor file (no enforcement, no I/O side effects)."""

    fingerprint: str
    acl_ok: bool | None  # None = the DACL could not be determined (refuses at enforce, unpinned)
    pin_ok: bool | None  # None = no pin configured
    # False = a definite path finding: another principal can replace the anchor through its path,
    # or, on Windows, the path is spelled in a way the walk does not read (a ``path`` kind finding,
    # anchor_path.DEFINITE_CAUSE_KINDS, vault BACKLOG #5197); None = could not tell.
    path_ok: bool | None = None
    path_check: PathVerdict | None = None  # the findings behind path_ok, for messages and audit
    # The exact bytes ``fingerprint`` was computed over. A consumer loads THESE, never the file again
    # (BACKLOG #1142, slice 2). Kept out of repr and equality: a verdict is compared by what it found.
    data: bytes = field(default=b"", repr=False, compare=False)


# --- fingerprint --------------------------------------------------------------------------------


@dataclass(frozen=True)
class AnchorDigest:
    """One digest a pin or an audited observation may name (BACKLOG #3425)."""

    title: str  # how a message spells it
    hex_chars: int


#: The digest this release fingerprints an anchor with.
ANCHOR_DIGEST = "sha256"

#: What a bare pin, and an ``auth.trust_anchor`` row with no ``algorithm`` field (every row written
#: before BACKLOG #3425), are read as. It names what was written before the marker existed, so it
#: stays SHA-256 when :data:`ANCHOR_DIGEST` moves.
UNMARKED_DIGEST = "sha256"

#: Every digest a pin or a stored observation may name: the ones compiled into this release, each
#: with an arm in :func:`anchor_digest_hex`. A marker only chooses from this table and never reaches
#: ``hashlib.new``, so a name the table does not hold is refused rather than computed. A release
#: that changes :data:`ANCHOR_DIGEST` adds its digest here and keeps the old one, so a pin written
#: for the old digest still matches. :data:`UNMARKED_DIGEST` must stay in it.
ANCHOR_DIGESTS: Mapping[str, AnchorDigest] = MappingProxyType(
    {"sha256": AnchorDigest("SHA-256", 64)}
)


def anchor_digest_hex(algorithm: str, data: bytes) -> str:
    """Lowercase hex of ``data`` under ``algorithm``, a key of :data:`ANCHOR_DIGESTS`.

    Each arm calls ``hashlib`` by name, so the crypto inventory sees the hash and no stored or
    configured name can select one. A name with no arm raises :class:`TrustAnchorError`."""
    if algorithm == "sha256":
        return hashlib.sha256(data).hexdigest()
    raise TrustAnchorError(f"the digest {algorithm!r} is not compiled into this release")


class Fingerprint(NamedTuple):
    """Lowercase hex and the digest it is in: a parsed pin, or an audited observation."""

    algorithm: str
    digest: str


def _is_hex(text: str) -> bool:
    return bool(text) and all(c in "0123456789abcdef" for c in text)


def parse_anchor_pin(pin: str) -> Fingerprint:
    """Parse a configured pin. ``sha256:<hex>`` names its digest; a bare ``<hex>`` is read as
    :data:`UNMARKED_DIGEST`, so every pin written before BACKLOG #3425 still reads. Either form takes
    any case and ``:`` between the hex pairs. A digest name this release does not hold, or hex of
    the wrong length, raises :class:`TrustAnchorError` (fail loud, never silently never-match).

    The text before the first ``:`` is a marker when it starts with a letter, is not two
    characters long, and is not all hex. A bare pin grouped in pairs therefore reads a typo in its
    first pair, such as ``3g:9a:...``, as malformed. Other groupings can read a typo as a marker,
    so that refusal names both causes."""
    cleaned = pin.strip().lower()
    algorithm = UNMARKED_DIGEST
    head, sep, rest = cleaned.partition(":")
    head = head.strip()
    if sep and len(head) != 2 and head[:1].isalpha() and not _is_hex(head):
        if head not in ANCHOR_DIGESTS:
            raise TrustAnchorError(
                f"a trust-anchor pin names a digest this release does not support, or it is not a "
                f"hex digest (value withheld). Supported prefixes: "
                f"{', '.join(sorted(ANCHOR_DIGESTS))}. A pin with no prefix is read as "
                f"{UNMARKED_DIGEST}"
            )
        algorithm, cleaned = head, rest.strip()
    digest = cleaned.replace(":", "")
    want = ANCHOR_DIGESTS[algorithm]
    if len(digest) != want.hex_chars or not _is_hex(digest):
        raise TrustAnchorError(
            f"a trust-anchor pin must be a {want.title} hex digest ({want.hex_chars} hex chars, "
            f"optional ':', optionally prefixed '{algorithm}:') (value withheld)"
        )
    return Fingerprint(algorithm, digest)


def anchor_fingerprint(path: str | os.PathLike[str]) -> str:
    """Lowercase-hex :data:`ANCHOR_DIGEST` of the anchor PEM's bytes.

    A missing/unreadable anchor raises the underlying :class:`OSError` — the engine already refuses to
    start on a missing/unreadable CA (``build_idp_opener`` / ``load_verify_locations`` do), and this
    preserves that fail-closed contract rather than masking it as a softer error."""
    return anchor_digest_hex(ANCHOR_DIGEST, Path(path).read_bytes())


# --- the verified bytes as the text a TLS context loads (BACKLOG #1142, slice 2) -----------------

_UTF8_BOM = b"\xef\xbb\xbf"
_PEM_BEGIN = b"-----BEGIN "
_PEM_END = b"-----END "
_PEM_DASHES = b"-----"
_PEM_TRUSTED = b"-----BEGIN TRUSTED CERTIFICATE-----"
#: The most bytes one read of OpenSSL's PEM reader takes: ``BIO_gets`` into its 255-byte line
#: buffer, so 254 bytes, or fewer when an LF comes first (BACKLOG #5229, :func:`anchor_cadata`).
_PEM_PIECE = 254
#: What OpenSSL's PEM reader strips from the end of each read before it compares the text: at
#: least every byte up to and including the space.
_PEM_TRAILING = bytes(range(0x21))
#: The oldest OpenSSL whose byte-order-mark rule :func:`anchor_cadata` follows, as measured: 3.5.7
#: on CPython 3.14. Below it a file where the text would drop a mark refuses (BACKLOG #5229).
_MARK_RULE_MEASURED_FROM = (3, 5, 0)
#: Each byte at or above 0x80 as ``?``, so the text keeps every offset and every LF of the file.
_HIGH_AS_QUERY = bytes(range(0x80)) + b"?" * 0x80
#: The RFC 1421 headers of an encrypted PEM block, lower-cased (BACKLOG #2270, :func:`anchor_cadata`).
_PEM_ENCRYPTION_HEADERS = ("proc-type:", "dek-info:")
#: What :func:`has_encryption_header` matches, in the words :func:`anchor_cadata`'s refusal uses
#: (BACKLOG #3105). It names no block on purpose: the check models none. ``strict_requests`` keeps
#: an identical literal, since its marked refusals may interpolate only that module's own
#: literals; ``tests/test_trust_anchors.py`` compares the two exactly. Public because the refusals
#: in ``pki`` and ``transports.database`` that use :func:`has_encryption_header_bytes` quote it too.
ENCRYPTION_HEADER_SCOPE = (
    'names an encryption header ("Proc-Type:" or "DEK-Info:", in any case) somewhere after the '
    "first -----BEGIN in its PEM text, even outside a block, as in a comment"
)
#: The tail of every private-key PEM label OpenSSL writes, lower-cased: ``PRIVATE KEY``,
#: ``ENCRYPTED PRIVATE KEY``, ``RSA PRIVATE KEY``, ``EC PRIVATE KEY`` and the rest (BACKLOG #3745).
#: :mod:`messagefoundry.keywrap` also treats a block whose label ends in ``PRIVATE KEY`` as a key.
_PEM_PRIVATE_KEY_LABEL = "private key-----"
#: What :func:`has_private_key_label` matches, in the words every refusal of it uses (BACKLOG
#: #3745). Like :data:`ENCRYPTION_HEADER_SCOPE`, ``strict_requests`` keeps an identical literal and
#: ``tests/test_trust_anchors.py`` compares the two exactly.
PRIVATE_KEY_SCOPE = (
    "names a PEM label ending in PRIVATE KEY somewhere after the first -----BEGIN in its PEM text, "
    "even outside a block, as in a comment"
)
#: The source-location tail CPython appends to an ``ssl.SSLError`` message, dropped from a refusal.
_SSL_WHERE = re.compile(r"\s*\(_ssl\.c:\d+\)$")


def has_encryption_header(text: str) -> bool:
    """Whether an RFC 1421 encryption header name appears anywhere after the first ``-----BEGIN ``
    in ``text``, the exact text the TLS load is handed (BACKLOG #2270).

    It models no block structure, on purpose. OpenSSL finds a BEGIN in 254-byte pieces of a long
    line, and ends a block where its own reader says, so a line model here disagrees with it at the
    edges. A code review measured two such bypasses of an earlier line-based check, each ending in
    a ``cadata=`` load that did not return. Every header OpenSSL could act on follows a BEGIN it
    read, and that BEGIN is in the text verbatim. So this errs wide: a header name in a comment
    between two blocks refuses too. A base64 body holds no ``:``, so no certificate line matches."""
    begin = text.find("-----BEGIN ")
    if begin < 0:
        return False
    tail = text[begin:].lower()
    return any(header in tail for header in _PEM_ENCRYPTION_HEADERS)


def has_encryption_header_bytes(data: bytes) -> bool:
    """:func:`has_encryption_header` on a file's raw bytes, for a file the engine hands to another
    TLS stack by path (BACKLOG #3090). latin-1 maps every byte, and the check looks only for ASCII
    header names, so no byte is lost or refused on the way."""
    return has_encryption_header(data.decode("latin-1"))


def has_private_key_label(text: str) -> bool:
    """Whether a PEM label ending in ``PRIVATE KEY`` appears anywhere after the first
    ``-----BEGIN `` in ``text`` (BACKLOG #3745).

    A trust anchor is public trust material, so a private key of any kind, plain, PKCS#8
    ``ENCRYPTED PRIVATE KEY`` or a legacy ``RSA PRIVATE KEY``, does not belong in one. It errs wide
    for the reason :func:`has_encryption_header` gives: no line model, since OpenSSL finds a BEGIN
    mid-line, so the label in a comment between two blocks refuses too. A key block always starts
    with a BEGIN, so the search from the first one sees every such label. It matches the label
    OpenSSL writes and reads, ending ``PRIVATE KEY-----``; a shape it does not read as a key, such
    as ``PGP PRIVATE KEY BLOCK`` or a space before the dashes, is not matched."""
    begin = text.find("-----BEGIN ")
    if begin < 0:
        return False
    return _PEM_PRIVATE_KEY_LABEL in text[begin:].lower()


def has_private_key_label_bytes(data: bytes) -> bool:
    """:func:`has_private_key_label` on a file's raw bytes, decoded as
    :func:`has_encryption_header_bytes` decodes them."""
    return has_private_key_label(data.decode("latin-1"))


def _refuse_a_private_key(data: bytes, spec: AnchorSpec) -> None:
    """Refuse an anchor whose bytes hold a private-key label (BACKLOG #3745). It reads the raw
    bytes, not the text :func:`anchor_cadata` builds from them. The refusal names the setting and
    the path, never the content."""
    if has_private_key_label_bytes(data):
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} {PRIVATE_KEY_SCOPE}. A trust anchor "
            "is public trust material and needs only certificate blocks, so a private key, "
            "encrypted or not, does not belong in it. Move the key to its own file, readable only "
            "by the account that uses it, and keep only the CA certificates here",
            scope="private_key",
        )


def _refuse_by_path_content(data: bytes, spec: AnchorSpec) -> PinReason | None:
    """The content checks of an anchor its hop reads by path (``loads_verified_bytes`` False):
    the encryption-header refusal when ``spec`` asks for it (module item 12), then the private-key
    refusal (BACKLOG #3745), in the order the DATABASE build runs them. A spec with ``max_bytes``
    refuses a longer file first. A server pin (``spec.server_pin``) takes
    the private-key refusal, then the store open's checks, which warn (:func:`_server_pin_warning`,
    module item 11). The refusal names the setting and the path, never the content. The return
    value is a server pin's warning, or ``None``."""
    if spec.server_pin:
        _refuse_a_private_key(data, spec)  # refused, as it was before the pin's checks joined
        return _server_pin_warning(data, spec)
    if spec.max_bytes is not None and len(data) > spec.max_bytes:
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} is larger than {spec.max_bytes} "
            "bytes, so the engine does not read it whole. A CA bundle needs only its CA "
            "certificates; name a file holding only those",
            scope="oversize",
        )
    if spec.refuses_encryption_header and has_encryption_header_bytes(data):
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} {ENCRYPTION_HEADER_SCOPE}. Its hop "
            "hands it to a driver that loads it with its own TLS library, which can wait for a "
            "password on an encrypted block. Keep only the CA certificates here",
            scope="encryption_header",
        )
    _refuse_a_private_key(data, spec)
    return None


#: The wall clock the server pin's validity check reads; a test replaces it.
_clock: Callable[[], float] = time.time


def _server_pin_warning(data: bytes, spec: AnchorSpec) -> PinReason | None:
    """Why the store open would refuse these SQL Server pin bytes, as a warning, or ``None`` when
    it would take them (vault BACKLOG #3714, module item 11). It runs the store open's checks:
    :func:`~messagefoundry.pki.pinned_server_certificate`, then the validity period at
    :data:`_clock`, where notAfter itself still counts as valid. A ``MemoryError`` is raised, not
    returned, since it is no verdict on the file. The warning's ``scope`` names the check."""
    # lazy: pki loads cryptography
    from messagefoundry.pki import PinReason, pinned_server_certificate

    cert = pinned_server_certificate(data, raise_memory_error=True)
    if isinstance(cert, PinReason):
        return PinReason(f"{spec.setting} {spec.path!r} {cert}.", cert.scope)
    moment = _clock()
    try:
        not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    except ValueError as exc:  # a date the parser read but Python cannot hold: content, not I/O
        return PinReason(
            f"{spec.setting} {spec.path!r} is not a usable SQL Server pin: its validity period "
            f"could not be read ({type(exc).__name__}), and the store open fails on it.",
            "unreadable_validity",
        )
    if moment > not_after.timestamp():
        return PinReason(
            f"{spec.setting} {spec.path!r}: the pinned certificate expired at "
            f"{log_timestamp(not_after)}. Pin the server's renewed certificate.",
            "expired",
        )
    if moment < not_before.timestamp():
        return PinReason(
            f"{spec.setting} {spec.path!r}: the pinned certificate is not valid until "
            f"{log_timestamp(not_before)} (notAfter {log_timestamp(not_after)}). A store open "
            "before that date refuses it.",
            "not_yet_valid",
        )
    return None


#: The store anchors whose content rows :data:`_STORE_CONTENT_RECORDED` deduplicates.
_STORE_ANCHOR_LABELS = frozenset({"store_sqlserver_pin", "store_postgres_ca"})

#: The last content outcome audited for each store anchor, keyed by label and path: the
#: fingerprint of the bytes read and the full text of the warning or refusal its row was
#: written for. A check whose fingerprint and outcome both match it writes no further
#: row for that outcome, so retries, such as a convergence retry's, add no content row; their
#: ACL and path rows are still written (module item 11).
_STORE_CONTENT_RECORDED: dict[tuple[str, str], tuple[str, str]] = {}


def _pem_reads(data: bytes) -> Iterator[tuple[int, int]]:
    """The start and end of each read OpenSSL's PEM reader makes of ``data``: up to
    :data:`_PEM_PIECE` bytes, ending after the first LF within them. A CR ends nothing. The reads
    depend on the bytes alone, never on what the reader made of an earlier one."""
    start = 0
    while start < len(data):
        lf = data.find(b"\n", start, start + _PEM_PIECE)
        end = lf + 1 if lf >= 0 else min(start + _PEM_PIECE, len(data))
        yield start, end
        start = end


def anchor_cadata(data: bytes, spec: AnchorSpec) -> str:
    """The verified anchor bytes as the PEM text ``SSLContext.load_verify_locations(cadata=)`` takes.

    ``cadata=`` takes ASCII text only, while ``cafile=`` reads a file with any bytes between its PEM
    blocks. Measured on CPython 3.14.6 / OpenSSL 3.5.7: a ``cafile`` with a UTF-8 comment above the
    block (a PKCS#12 export's ``friendlyName``) or a UTF-8 byte-order mark loads, and the same bytes
    as ``cadata`` raise. **So the text is the file with each byte at or above 0x80 replaced by ``?``
    where it stands** (BACKLOG #5229). Every LF stays where it is, so OpenSSL's reader, which reads
    at most 254 bytes at a time and finds a BEGIN only at the start of one of those reads, starts
    and ends each read of the text where it does in the file. For at least the comparisons OpenSSL
    makes outside a block, ``?`` reads as the byte it replaced, with at least two exceptions: the
    byte-order mark, handled next, and a read OpenSSL tests as a BEGIN, refused below. An earlier
    version dropped non-ASCII lines and modelled OpenSSL's reader line by line; that model did not
    match ``cafile=`` in every shape, and could trust a certificate ``cafile=`` does not show.

    **One byte-order-mark rule is left.** OpenSSL drops a UTF-8 byte-order mark at the start of the
    first read of each PEM object it looks for: the start of the file, and the read straight after
    the one that ended a block. Elsewhere it keeps the mark, and a kept mark in front of a BEGIN
    hides that block. To find those reads this follows OpenSSL's reads with two states, looking for
    a BEGIN and inside a block, using the same tests OpenSSL applies to each read after stripping
    its trailing bytes (:data:`_PEM_TRAILING`): a BEGIN read starts ``-----BEGIN `` and ends
    ``-----``, and an END read starts ``-----END ``. Where OpenSSL drops a mark and the rest of that
    read is a BEGIN, the text drops the mark too and puts three spaces at the end of the read, which
    OpenSSL strips, so the read keeps its start and its end. Where the rest is not a BEGIN, ``???``
    reads as the dropped mark would. Everything else this follows only decides which reads those
    are.

    **A non-ASCII byte refuses where OpenSSL could read it differently from ``?``.** That is at
    least any read inside a block, from its BEGIN read to its END read, where the base64 decoder
    and the blank-line test read it, and any read outside a block that starts ``-----BEGIN ``,
    which OpenSSL tests as a BEGIN. This errs wide: it refuses at least some files ``cafile=``
    reads. **A NUL anywhere refuses**, after the header and key checks: a PEM file
    holds none. The text is derived from ``data`` alone and nothing here opens a file, which is the
    point.

    This rests on OpenSSL's PEM reader as measured on CPython 3.14 with OpenSSL 3.5.7, and
    ``tests/test_trust_anchor_byte_binding.py`` holds it against ``cafile=`` itself. Another
    OpenSSL, a later 3.5 or 3.x included, that reads differently can make the two differ again.
    Below OpenSSL 3.5 (:data:`_MARK_RULE_MEASURED_FROM`) a file where this would drop a mark in
    front of a BEGIN refuses instead.

    **No PEM block refuses.** ``create_default_context`` tests ``cadata`` for truth, so an empty
    string loads the WHOLE OS trust store: measured, 87 anchors on one Windows host. ``cafile=``
    refused an empty file, and so does this, before an empty string can reach a context.

    **A ``TRUSTED CERTIFICATE`` block refuses.** ``cafile=`` reads one with its OpenSSL trust
    settings, and ``cadata=`` skips it without a word: measured, the lone block raises ``no start
    line``, and beside a plain block it would be dropped silently. Rewriting it as a plain block
    would drop a ``reject`` setting and so widen trust. ``openssl x509 -in <one cert> -out
    <plain.pem>`` writes a plain ``CERTIFICATE`` block, one certificate per run. The full marker
    ``-----BEGIN TRUSTED CERTIFICATE-----`` refuses anywhere on a line, even outside a block, as in
    a comment.

    **Text the TLS library will not load refuses here** (BACKLOG #2025). The central preflight runs
    this and builds no context of its own to verify a peer with, so before this a reload passed a
    file that only the consumer's ``load_verify_locations(cadata=)`` refused, at the next start. The
    case the item names is a CRL in the CA slot: ``cadata=`` skips every block that is not a
    certificate, and with none left it raises ``no start line: cadata does not contain a
    certificate``. Matching PEM labels here would re-implement OpenSSL's parser and disagree with it
    at the edges, such as a damaged block beside a good one, a certificate block with a bad body, or
    a control byte after a BEGIN line. So this loads the exact text into a throwaway context, and
    the verdict is OpenSSL's own. Measured on CPython 3.14.6 / OpenSSL 3.5.7: a lone ``X509 CRL``
    block refuses, and a well-formed CRL beside a certificate, in either order, loads the one
    certificate and no CRL, so that file still passes. The throwaway context is discarded. It checks
    that the text loads, not that a certificate in it is a CA; a leaf still loads here. A load that
    stops at a damaged block without an error refuses too (:func:`_reads_to_the_end`, BACKLOG
    #5229), since ``cafile=`` refuses that file, and so does text holding the certificate that check
    appends. Not every damaged block refuses: at least an ``X509 CRL`` block whose base64 decodes
    to bytes that are no CRL still loads.

    **An encryption header name after the first BEGIN refuses, before that load** (BACKLOG
    #2270), whether or not it sits inside a block. A
    ``Proc-Type: 4,ENCRYPTED`` header sends OpenSSL to its password callback, and ``cadata=`` sets
    none, so OpenSSL falls back to its default one, which reads the terminal. Measured on Windows,
    on CPython 3.14.6 / OpenSSL 3.5.7 in a child process with stdin on the null device: the
    ``cadata=`` load of a certificate block carrying ``Proc-Type: 4,ENCRYPTED`` and ``DEK-Info:``
    did not return within 20 seconds and was killed, while ``cafile=`` on the same bytes refused at
    once with ``PEM lib``. So a start or a reload could hang on this file. A later run, off-version,
    under a POSIX pseudo-terminal (BACKLOG #3090) saw the same ``cadata=`` load write the password
    prompt and wait. ``tests/test_encrypted_pem_cafile_pin.py`` holds that run's table, with its
    versions. It pins the path loads on each CI platform, and the pseudo-terminal case on POSIX
    only. A CA certificate never carries an RFC 1421 encryption header, so ``Proc-Type:`` and
    ``DEK-Info:`` both refuse, in any case, anywhere after the first BEGIN of the text the load
    would get, and OpenSSL is never handed that text (:func:`has_encryption_header`). That is wider
    than the hang: a private-key
    block encrypted in that legacy header format beside a certificate loads through ``cadata=``,
    and refuses here, and so does the header name in a comment between two blocks or after the
    last one. The
    same header in a comment above the first block still passes, unless a ``-----BEGIN `` comes
    anywhere before it, on its own line or an earlier one. The check reads the text the load would
    get, which keeps every line, so a header name on a line that also holds a non-ASCII byte is
    checked too.

    **A private-key label after the first BEGIN refuses, after the header check and before the
    load** (BACKLOG #3745, a Manager decision to refuse rather than warn). ``cadata=`` skips a key
    block and loads the certificate beside it, so without this a key of any label, a plain
    ``PRIVATE KEY``, a PKCS#8 ``ENCRYPTED PRIVATE KEY`` with no RFC 1421 header, or an ``RSA`` or
    ``EC PRIVATE KEY``, passed every check and sat in a file the engine reads as public trust
    material. :func:`has_private_key_label` says what it matches; it reads the raw bytes. A
    legacy-encrypted key is refused by the header check first, with that check's text. Both checks
    run ahead of the non-ASCII refusal, so a block that holds a non-ASCII byte as well still names
    the header or the key."""
    if _PEM_TRUSTED in data:
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} names the trusted-certificate "
            "BEGIN marker, even outside a block, as in a comment. Converting such a block "
            "discards its trust settings, so confirm the CA should be trusted without them. "
            "The engine does not load such a block. Remove a comment that names the marker, "
            "or convert: openssl x509 -in <one cert> -out <plain.pem> writes one plain "
            "CERTIFICATE block per run",
            scope="trusted_certificate",
        )
    text_bytes = bytearray(data.translate(_HIGH_AS_QUERY))
    inside = False  # between a BEGIN read and its END read
    first = True  # the first read of a search for a BEGIN: OpenSSL drops a mark here
    blocks = 0
    non_ascii = False
    mark_dropped = False
    for start, end in _pem_reads(data):
        piece = data[start:end]
        if first and len(piece) > len(_UTF8_BOM) and piece.startswith(_UTF8_BOM):
            piece = piece[len(_UTF8_BOM) :]
            dropped = True
        else:
            dropped = False
        first = False
        if (inside or piece.startswith(_PEM_BEGIN)) and not piece.isascii():
            non_ascii = True
        line = piece.rstrip(_PEM_TRAILING)
        if inside:
            if line.startswith(_PEM_END):  # a bad END line fails the load, as it fails cafile=
                inside, first = False, True
        elif line.startswith(_PEM_BEGIN) and line.endswith(_PEM_DASHES):
            inside = True
            blocks += 1
            if dropped:  # drop the mark too, and pad the read so no later offset moves
                mark_dropped = True
                body = piece.removesuffix(b"\n")
                text_bytes[start:end] = body.translate(_HIGH_AS_QUERY) + b"   " + piece[len(body) :]
    if not blocks and not non_ascii:  # a non-ASCII byte that hid the only BEGIN refuses as such
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} holds no PEM block, so it names no "
            "certificate to trust",
            scope="no_pem_block",
        )
    text = text_bytes.decode("ascii")
    if has_encryption_header(text):
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} {ENCRYPTION_HEADER_SCOPE}. An "
            "encrypted certificate carries one, as does a private key encrypted in the legacy PEM "
            "format. A trust anchor needs only plain "
            "CERTIFICATE blocks, and loading an encrypted one can make the TLS library wait for a "
            "password. Remove the encrypted block and any comment that names one of those headers, "
            "or export the CA certificate as a plain CERTIFICATE block",
            scope="encryption_header",
        )
    _refuse_a_private_key(data, spec)
    if b"\0" in data:
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} holds a NUL byte. A PEM file holds "
            "no NUL, so the engine does not load it: remove that byte",
            scope="nul",
        )
    if mark_dropped and ssl.OPENSSL_VERSION_INFO < _MARK_RULE_MEASURED_FROM:
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} has a UTF-8 byte-order mark in front "
            "of a -----BEGIN line, and the engine has measured where OpenSSL drops such a mark "
            f"only for OpenSSL 3.5 and later, while this interpreter uses {ssl.OPENSSL_VERSION}. "
            "Save the file without a byte-order mark",
            scope="byte_order_mark",
        )
    if non_ascii:
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} has a non-ASCII byte inside a PEM "
            "block, or on a line holding a -----BEGIN that the TLS library would test as the "
            "start of one. Remove that byte, or the -----BEGIN text if that line is a comment",
            scope="non_ascii",
        )
    trial = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        trial.load_verify_locations(cadata=text)
    except ssl.SSLError as exc:
        why = _SSL_WHERE.sub("", str(exc))
        raise TrustAnchorError(
            f"{spec.setting}: the TLS library cannot load the trust anchor {spec.path!r} ({why}). "
            "Every PEM block in it must be well-formed, and at least one must be a plain "
            "CERTIFICATE block. A file holding only a CRL names no certificate to trust; a hop "
            "that checks revocation reads its CRL from its own CRL setting",
            scope="unloadable",
        ) from exc
    loaded = trial.get_ca_certs(binary_form=True)
    if _READ_TO_END_PROBE_DER in loaded:  # reaching the probe would then prove nothing
        raise TrustAnchorError(
            f"{spec.setting}: the trust anchor {spec.path!r} holds the certificate the engine "
            "appends to test that the TLS library reads a trust anchor to its end. That "
            "certificate is never trusted, so remove it",
            scope="holds_probe",
        )
    try:
        reaches_the_end = _reads_to_the_end(text, len(loaded))
    except ssl.SSLError as exc:
        why = _SSL_WHERE.sub("", str(exc))
        raise TrustAnchorError(
            f"{spec.setting}: the TLS library loads the trust anchor {spec.path!r} on its own, but "
            f"raised an error ({why}) when the engine appended a test certificate to check that it "
            "reads the file to its end, so the engine cannot tell what it would trust. Check that "
            "each PEM block in it is well-formed",
            scope="unloadable",
        ) from exc
    if not reaches_the_end:
        raise TrustAnchorError(
            f"{spec.setting}: the TLS library stops reading the trust anchor {spec.path!r} at a PEM "
            "block it cannot use, without an error, so it would trust only the certificates before "
            "that block, and a load by path refuses the file. Remove or repair the block at "
            "which it stops",
            scope="unloadable",
        )
    return text


#: A throwaway self-signed CA, whose key was discarded when it was made, that
#: :func:`_reads_to_the_end` appends to an anchor's text. It is loaded only into a context that is
#: thrown away, so it is never trusted for anything (BACKLOG #5229).
_READ_TO_END_PROBE = """-----BEGIN CERTIFICATE-----
MIIBiDCCAS+gAwIBAgIUfBy5qrAZ0eAJzWkSztPHI0P6OoUwCgYIKoZIzj0EAwIw
OjE4MDYGA1UEAwwvTWVzc2FnZUZvdW5kcnkgcmVhZC10by1lbmQgcHJvYmUsIG5l
dmVyIHRydXN0ZWQwHhcNMjYwMTAxMDAwMDAwWhcNMjYwMTAyMDAwMDAwWjA6MTgw
NgYDVQQDDC9NZXNzYWdlRm91bmRyeSByZWFkLXRvLWVuZCBwcm9iZSwgbmV2ZXIg
dHJ1c3RlZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKgx1XhF2xxCko9DB3z2
6JrpcakJcGDUz6nDkHWSjGIjYQiZrNgqDHW55rydRcAPS4TROVKVryOiRK8Cf/CA
7G6jEzARMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgRxcGFzLQ
LiyM+nx5SJtd7AHmNRRBO7ZA7lLrUDniuvECIBGFmLR4OxJFX+jrhGQtrNxabwcB
JTQ7zlQBG0UQeXnz
-----END CERTIFICATE-----
"""
_READ_TO_END_PROBE_DER = base64.b64decode("".join(_READ_TO_END_PROBE.splitlines()[1:-1]))


def _reads_to_the_end(text: str, loaded: int) -> bool:
    """Whether OpenSSL's ``cadata=`` load of ``text`` reads to its end (BACKLOG #5229).

    At some damaged PEM blocks, at least a block that decodes to no data or holds a header line
    OpenSSL cannot use, the ``cadata=`` load stops reading without an error and keeps the
    certificates before that block, while ``cafile=`` refuses the whole file with ``PEM lib``. So
    this loads ``text`` with :data:`_READ_TO_END_PROBE` after it into a throwaway context: a load
    that stopped early never reaches the probe. A load that raises here raises its
    :class:`ssl.SSLError` to the caller, which refuses with OpenSSL's reason.
    ``loaded`` is how many CA certificates the load of ``text`` alone holds, and the load with the
    probe must hold exactly one more and hold the probe. OpenSSL does not always drop a
    certificate it is given twice (:func:`messagefoundry.pki._refuse_unless_openssl_loads` records
    a case), so where ``text`` already holds the probe, the load may or may not count it twice, and
    neither the count nor the probe's presence would show whether the load reached the end. The
    caller refuses such ``text`` first.
    It does not judge a block's contents once decoded: at least a ``X509 CRL`` block whose base64
    decodes to bytes that are no CRL loads here and refuses under ``cafile=``."""
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    probe.load_verify_locations(cadata=text + "\n" + _READ_TO_END_PROBE)
    reached = probe.get_ca_certs(binary_form=True)
    return len(reached) == loaded + 1 and _READ_TO_END_PROBE_DER in reached


# --- read-only DACL inspection (icacls, verify-only) ---------------------------------------------

#: Group/world principals whose members are not the file owner — a WRITE grant to any of them means a
#: non-owner can substitute the anchor. SYSTEM and Administrators are deliberately absent: they are
#: already trusted (they can rewrite any file regardless).
#:
#: The English display names, in two sets, both matched WHOLE rather than as substrings. A substring
#: match read an ordinary account such as ``DESKTOP-A\usersync`` as ``\Users``, and a false "broad"
#: refuses a secure anchor under enforce. This half is **at least** these and can never be complete:
#: ``icacls`` resolves a SID to its *localized* name by default, so a German ``Jeder`` or a Spanish
#: ``Todos`` is Everyone under a name this set does not carry. The SID half below is the
#: locale-invariant matcher; this one is a convenience for the host that speaks English.
#:
#: Whole principal tokens. ``NT AUTHORITY\`` stays on the pseudo-groups so an account named
#: ``DOMAIN\Service`` is not read as ``NT AUTHORITY\SERVICE``, and ``Local account`` is whole so
#: ``Local account and member of Administrators group`` (trusted, as Administrators) is not caught.
_BROAD_PRINCIPAL_NAMES: frozenset[str] = frozenset(
    {
        "everyone",
        "nt authority\\authenticated users",
        "nt authority\\interactive",
        "nt authority\\service",
        "nt authority\\batch",
        "nt authority\\network",
        "nt authority\\anonymous logon",
        "nt authority\\local account",
    }
)

#: Group names matched whole against the part after the LAST ``\`` of the token, under any qualifier:
#: ``BUILTIN\Users``, ``DOMAIN\Users`` and ``DOMAIN\Domain Users`` all match.
_BROAD_GROUP_LEAF_NAMES: frozenset[str] = frozenset(
    {"users", "domain users", "guests", "domain guests", "authenticated users"}
)

#: The locale-invariant half: well-known SIDs, matched **whole** against the principal token, with or
#: without a leading ``*`` (plain ``icacls`` printed an unresolvable SID with none, measured on
#: Windows 11). Whole-token matching is load-bearing rather than tidiness: as substrings,
#: ``S-1-5-3`` (BATCH) is a prefix of ``S-1-5-32-544`` (``BUILTIN\Administrators``, deliberately
#: trusted) and ``S-1-5-11`` (Authenticated Users) of ``S-1-5-114`` (local administrators), so a
#: substring set would report the administrators ACE that sits on every ordinary Windows file as a
#: broad-principal write.
_BROAD_PRINCIPAL_SIDS: frozenset[str] = frozenset(
    {
        "s-1-1-0",  # Everyone
        "s-1-5-11",  # Authenticated Users
        "s-1-5-32-545",  # BUILTIN\Users
        "s-1-5-32-546",  # BUILTIN\Guests
        "s-1-5-2",  # NT AUTHORITY\NETWORK
        "s-1-5-3",  # NT AUTHORITY\BATCH
        "s-1-5-4",  # NT AUTHORITY\INTERACTIVE
        "s-1-5-6",  # NT AUTHORITY\SERVICE
        "s-1-5-7",  # NT AUTHORITY\ANONYMOUS LOGON
        "s-1-5-113",  # NT AUTHORITY\Local account (every local user)
    }
)

#: Domain-relative RIDs that are broad in every domain: an unresolved ``S-1-5-21-<domain>-<rid>``.
_BROAD_DOMAIN_RIDS: frozenset[str] = frozenset({"513", "514"})  # Domain Users, Domain Guests

# INTERACTIVE, SERVICE and BATCH are broad here, as ``_evaluate_config_dacl``
# (``messagefoundry/config/wiring.py``) also refuses them. Commit 0adde6059 measured why on
# Windows 11: ``icacls C:\Users\Public`` lists ``NT AUTHORITY\INTERACTIVE:(OI)(CI)(IO)(M,DC)`` and
# the same for SERVICE and BATCH, which object-inherit propagates as ``(I)(M)`` onto every file
# created there. An anchor placed in that directory is modifiable by every interactive logon, and
# before BACKLOG #1142 it read as owner-only.
#
# CREATOR OWNER and OWNER RIGHTS are NOT broad, matching wiring.py's trusted set. OWNER RIGHTS
# (S-1-3-4) carries the current owner's rights. CREATOR OWNER (S-1-3-0) is a placeholder that no
# logon token ever carries, so an ACE for it on a file grants nobody anything.

#: icacls right tokens that permit modifying or replacing the file (simple + specific write masks).
#: DELETE (``D``/``DE``) is here because deleting an anchor and planting a new one replaces it, and
#: wiring.py's write mask counts DELETE too.
_WRITE_RIGHTS: frozenset[str] = frozenset(
    {"F", "M", "W", "D", "DE", "WD", "AD", "WEA", "WA", "WO", "WDAC", "GA", "GW"}
)


def _is_broad_sid(token: str) -> bool:
    """Whether a lowercased token is a broad SID, matched whole, with or without a leading ``*``."""
    sid = token.lstrip("*")
    if sid in _BROAD_PRINCIPAL_SIDS:
        return True
    return sid.startswith("s-1-5-21-") and sid.rsplit("-", 1)[-1] in _BROAD_DOMAIN_RIDS


def _is_broad_principal(principal: str) -> bool:
    """Whether an already-lowercased icacls principal token names an identity broader than the file's
    owner. Every match is whole: the SID after any leading ``*``, the display name as a whole token,
    or a group name as the part after the last ``\\``."""
    if _is_broad_sid(principal) or principal in _BROAD_PRINCIPAL_NAMES:
        return True
    return principal.rsplit("\\", 1)[-1] in _BROAD_GROUP_LEAF_NAMES


def _ends_in_broad_principal(text: str) -> bool:
    """Whether lowercased line-1 text, path echo and all, ENDS in a broad principal.

    The parser uses this on line 1 whenever the path echo was not verbatim, so it cannot be sure
    where the principal starts. The principal always comes last, after whitespace, so a broad one
    is a whole-word suffix: a SID as the last word, a display name after a space, or a group leaf
    after the last ``\\``. This keeps a line-1 broad grant visible whatever the echo looked like.

    It errs toward broad on purpose. It cannot tell ``<path> Everyone`` from ``<path> CORP\\Not
    Everyone``, and a missed broad grant is the failure to avoid. The leaf is taken after the last
    ``\\`` only, never after the last space, so ``CORP\\Power Users`` does not read as ``Users``."""
    flat = " ".join(text.split())
    if flat and _is_broad_sid(flat.rsplit(" ", 1)[-1]):
        return True
    if any(flat == name or flat.endswith(" " + name) for name in _BROAD_PRINCIPAL_NAMES):
        return True
    return flat.rsplit("\\", 1)[-1] in _BROAD_GROUP_LEAF_NAMES


def _echoed_path_pattern(anchor_path: str) -> re.Pattern[str]:
    """A fixed-width pattern for the path as ``icacls`` echoes it at the start of line 1.

    icacls writes the OEM code page, so a character outside it does not come back as itself.
    Measured on Windows 11 (OEM 437): two CJK characters echoed as ``??``, an emoji as ``??``, and
    ``l-stroke`` as a best-fit ``l``. So an ASCII character must match itself, ignoring case, and any
    other character matches one character of any kind: two outside the BMP, which icacls counts as
    two UTF-16 units. Every width in the path part is fixed. Whitespace or the end of the line must
    follow the path, and that trailing ``\\s+`` is the one repetition: nothing follows it, so a
    failed ``.match`` has nothing to backtrack into.

    The template is written inside the ``re.compile`` call on purpose: the ReDoS blind-spot pin in
    ``tests/test_security_static.py`` records the argument's source text, so an edit to how each
    character is rendered reds that pin rather than hiding behind a local name."""
    return re.compile(
        "".join(
            re.escape(ch) if ch.isascii() else (".." if ord(ch) > 0xFFFF else ".")
            for ch in anchor_path
        )
        + r"(?:\s+|$)",
        re.IGNORECASE,
    )


def _continuation_indent(lines: list[str]) -> int | None:
    """The indent of the first ACE line after line 1, or ``None`` if there is none.

    icacls pads each continuation line to the width of the path it ECHOED, plus one space. Measured
    on Windows 11: a CJK, an emoji and a best-fit path each padded to the echo, not to the path
    passed. So this column is where line 1's principal starts, whatever the echo looked like."""
    seen_first = False
    for raw in lines:
        if not raw.strip():
            continue
        if not seen_first:
            seen_first = True
            continue
        if ":(" in raw:
            return (len(raw) - len(raw.lstrip())) or None
    return None


def _path_echo_end(line: str, anchor_path: str, indent: int | None) -> tuple[int, bool] | None:
    """Where the echoed path ends on line 1, and whether the echo was verbatim.

    ``None`` when the end cannot be found reliably. A verbatim echo is trusted as it stands. A
    lenient match (:func:`_echoed_path_pattern`) must agree with the continuation indent when there
    is one, because an echo narrower than the path would let the pattern run into a principal that
    contains a space, such as ``NT AUTHORITY\\INTERACTIVE``."""
    n = len(anchor_path)
    if line[:n].lower() == anchor_path.lower() and (len(line) == n or line[n].isspace()):
        return n, True
    echo = _echoed_path_pattern(anchor_path).match(line)
    if echo is None or (indent is not None and echo.end() != indent):
        return None
    return echo.end(), False


#: Bare (unqualified) principal names that are the owner, or that grant nobody anything, so a write
#: grant to them is not a non-owner write. Matched whole against the lowercased principal token.
_OWNER_BARE_NAMES: frozenset[str] = frozenset({"owner rights", "creator owner"})


def _is_bare_name(principal: str) -> bool:
    """Whether an icacls principal token is a bare display name: no ``DOMAIN\\`` qualifier and no
    SID form. The file's owner is always an account, and icacls always prints an account
    qualified (``COMPUTER\\user``, ``DOMAIN\\user``, ``AzureAD\\user``). Bare names are the
    well-known groups icacls prints unqualified, such as ``Everyone`` -- and their localized forms,
    such as the German ``Jeder``, which no name set can list in full.

    A SID is excluded with or without the leading ``*``: measured on Windows 11, plain ``icacls``
    prints an unresolvable SID bare (``S-1-5-21-...:(I)(M)``), and the well-known broad SIDs are
    already matched whole by :data:`_BROAD_PRINCIPAL_SIDS`. The names in :data:`_OWNER_BARE_NAMES`
    are excluded too. ``OWNER RIGHTS`` is the owner: measured on Windows 11, a pytest temp file
    carries ``OWNER RIGHTS:(I)(F)`` beside SYSTEM and Administrators and nothing else. Only their
    English names are listed, so a host that localizes them reads such a file as ``None``."""
    if "\\" in principal or principal.lstrip("*").startswith("s-1-"):
        return False
    return principal not in _OWNER_BARE_NAMES


def owner_only_from_icacls(text: str, *, anchor_path: str) -> bool | None:
    """Parse ``icacls <path>`` output into a **tri-state** verdict. Pure — unit-tested with synthetic
    icacls output.

    * ``True`` — at least one ACE was read and no broad group/world principal holds a write-capable
      right (owner-only-writable).
    * ``False`` — such a principal does hold one.
    * ``None`` — the DACL could **not be determined**.

    **Determined means exactly this: at least one line parsed as an ACE, i.e. a non-empty principal
    token followed by a ``:(rights)`` blob.** Empty output, a read cut off before its first ACE, a
    banner or trailer with no ACE under it, and text that is not icacls output at all therefore all
    answer ``None``. A read cut off AFTER an ACE is not detected: the only end marker is the success
    trailer, which is localized, and :func:`dacl_is_owner_only` already answers ``None`` on the
    non-zero exit a killed ``icacls`` returns. Before
    BACKLOG #1142 this returned ``bool`` and fell through to ``True``, so "no broad principal has
    write" and "I parsed nothing" were the same answer — and the second is an affirmative assertion of
    owner-only storage the parser has no basis for. ``None`` is never read as owner-only: under
    ``enforce``, :func:`_enforce_verdict` refuses the anchor unless a configured SHA-256 pin matches
    the bytes read, and under ``warn`` it warns and loads (item 6 of the module docstring).

    Broad principals are matched by locale-invariant SID and by **at least** the English display names
    in :data:`_BROAD_PRINCIPAL_NAMES`. Because ``icacls`` resolves SIDs to localized names by default,
    that name set cannot be complete across locales. So a write-capable ACE held by a **bare** name
    the set does not recognise (no ``DOMAIN\\`` qualifier and not a SID, e.g. the German ``Jeder``
    for Everyone) answers ``None``, not ``True``: the owner never prints bare, so such a principal is
    an unrecognised group and the parser has no basis to call it harmless. A localized *qualified*
    group (e.g. ``VORDEFINIERT\\Benutzer`` for ``BUILTIN\\Users``) is still not caught by name, so a
    ``True`` from a non-English host remains weaker than one from an English host. Closing that needs
    a SID-form read (the in-process DACL walk ``config/wiring.py`` already ships) and is not done here.

    The known ``anchor_path`` is stripped from line 1, and from line 1 only, so a path that
    legitimately contains ``\\Users`` (e.g. ``C:\\Users\\svc\\anchor.pem``) is never mistaken for a
    ``BUILTIN\\Users`` ACE. icacls echoes that path in the OEM code page, so where the echo is not
    verbatim it is matched leniently and checked against the continuation indent
    (:func:`_path_echo_end`). On any line 1 that is not a verbatim echo, a broad principal at the
    end of the line answers ``False``. Where the end of the echo cannot be found at all, any other
    write grant on line 1 answers ``None``, so an unmatched echo never yields ``True`` for a write.

    Lines split on ``\\n`` only. ``str.splitlines`` also splits on U+2028 and its kin, which a path
    may contain, and that would move line 1's ACE onto a line with the path still on its front."""
    lines = text.split("\n")
    indent = _continuation_indent(lines)
    saw_ace = False
    unattributed_write = False
    first_line = True
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        is_first, first_line = first_line, False
        low = line.lower()
        if low.startswith("successfully processed") or low.startswith("failed processing"):
            continue
        # Line 1 carries the path prefix; skip it so its characters can't be read as a principal.
        # Only line 1: a short relative path such as "NT" would cut the front off "NT AUTHORITY\..."
        # on a later line.
        start = 0
        echo_verbatim = True
        path_left_on = False
        if is_first:
            found = _path_echo_end(line, anchor_path, indent)
            if found is None:
                path_left_on, echo_verbatim = True, False
            else:
                start, echo_verbatim = found
        idx = line.find(":(", start)
        if idx == -1:
            continue
        principal = line[start:idx].strip().lower()
        if not principal:
            continue  # a rights blob with nothing in front of it is attributable to nobody
        rights_blob = line[idx:]
        tokens = {t.strip().upper() for t in re.split(r"[(),]", rights_blob) if t.strip()}
        # A DENY reduces access; it never grants write.
        grants_write = "(deny)" not in rights_blob.lower() and bool(tokens & _WRITE_RIGHTS)
        if grants_write and not echo_verbatim and _ends_in_broad_principal(line[:idx].lower()):
            return False  # the echo was not verbatim, so check the line's end as well as the split
        if path_left_on:
            # Nobody knows where the echo ends. This ACE counts toward nothing determined, and a
            # write in it that is not visibly broad is unattributable.
            unattributed_write = unattributed_write or grants_write
            continue
        saw_ace = True
        if not grants_write:
            continue
        if _is_broad_principal(principal):
            return False  # a broad write settles it; the rest of the DACL cannot take it back
        if _is_bare_name(principal):
            unattributed_write = True
    if not saw_ace or unattributed_write:
        return None
    return True


#: How long :func:`dacl_is_owner_only` lets ``icacls`` run (vault BACKLOG #5901). A local read
#: answers in well under a second, and with no bound a stall in icacls held its caller forever.
#: Running out answers ``None``, the undeterminable verdict, handled as every other ``None`` is
#: (module item 6).
#:
#: It bounds icacls only, and not fully. :func:`evaluate_anchor` reads the anchor's bytes and its
#: path in-process before this runs, with no bound, so a share that stalls those reads still holds
#: the caller. And ``subprocess.run`` kills the child on the timeout, then waits for it to exit, and
#: on Windows for its pipes, with no bound, so a child that cannot be terminated, for example one
#: held in a non-cancellable I/O request, still holds it. :func:`evaluate_anchor` says how a caller
#: on the event loop keeps such a stall off the loop.
_ICACLS_TIMEOUT_S = 30.0


def dacl_is_owner_only(path: str | os.PathLike[str]) -> bool | None:
    """Whether the anchor is writable only by its owner (+ the always-trusted SYSTEM/Administrators),
    i.e. no group/world principal can modify it. READ-ONLY: it never changes the file's ACL (unlike
    ``_secure_file``). ``None`` when the DACL cannot be
    determined. An inconclusive read is not a pass: under ``enforce``, :func:`_enforce_verdict`
    refuses the anchor unless a configured SHA-256 pin matches the bytes read, and under ``warn`` it
    warns and loads.

    At least these make it undeterminable on Windows, and answer ``None``: ``icacls`` could not be
    run, it did not finish within :data:`_ICACLS_TIMEOUT_S`, it exited non-zero, it returned no
    output, or (BACKLOG #1142) the parser answered ``None``. That
    last covers three causes the warning names together: no ACE it could attribute to a principal,
    a write grant to a bare principal name it does not recognise, or a write grant on line 1 whose
    principal could not be split from the echoed path.

    * POSIX: no group- or other-WRITE bit (``mode & 0o022 == 0``).
    * Windows: read the DACL with ``icacls <path>`` (no modifying flags) and flag any broad-group ACE
      that grants a write-capable right."""
    name = os.fspath(path)  # the one string icacls or stat checks, and every log line names
    if os.name == "nt":
        try:
            # icacls is pinned to its absolute System32 path and invoked without a shell; the path is
            # a single argv token, never a shell word (low-27/STORE-5).
            # No modifying flags. The pin is what makes "fixed system tool" true: CreateProcess
            # resolves an unqualified name through a search path that reaches the caller's working
            # directory, and this call's OUTPUT is what decides the verdict below, so a planted
            # icacls.exe printing a clean DACL would turn a group-writable anchor into an accepted
            # one (BACKLOG #1769).
            result = subprocess.run(  # nosec B603 B607
                [_system_exe("icacls.exe"), name],
                check=False,
                env=system_tool_environment(),  # the platform's start-up names only (#2716)
                capture_output=True,
                # icacls writes the OEM code page to a pipe. Decoding it with the default ANSI code
                # page failed on a non-ASCII path (measured: "Schluessel" with u-umlaut came back as
                # byte 0x81, stdout arrived as None, and the parse raised AttributeError, which no
                # caller catches). "oem" decodes it so the echoed path matches the one passed;
                # errors="replace" keeps a stray byte from ever making the read crash.
                encoding="oem",
                errors="replace",
                timeout=_ICACLS_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired:
            log.warning(
                "icacls did not read the DACL of %r within %g seconds; the DACL could not be "
                "determined",
                name,
                _ICACLS_TIMEOUT_S,
            )
            return None
        except OSError as exc:
            log.warning("icacls could not read the DACL of %r: %s", name, exc)
            return None
        if result.stdout is None:
            log.warning("icacls returned no readable output for %r", name)
            return None
        if result.returncode != 0:
            log.warning(
                "icacls could not read the DACL of %r (exit %s): %r",
                name,
                result.returncode,
                (result.stderr or result.stdout or "").strip(),
            )
            return None
        parsed = owner_only_from_icacls(result.stdout, anchor_path=name)
        if parsed is None:
            log.warning(
                "icacls exited 0 for %r but its output carried no readable ACE, granted write to a "
                "bare principal name it does not recognise, or granted write on a first line whose "
                "path echo did not match; the DACL could not be determined",
                name,
            )
        return parsed
    try:
        mode = Path(name).stat().st_mode
    except OSError as exc:
        log.warning("could not stat %r to check its permissions: %s", name, exc)
        return None
    return (mode & 0o022) == 0


# --- evaluation + enforcement -------------------------------------------------------------------


def read_if_regular(path: str, limit: int = -1) -> bytes | None:
    """The bytes of the regular file at ``path``, at most ``limit`` of them, or ``None`` when the
    path names anything else: a directory, a device or a pipe (vault BACKLOG #3090). A failure to
    stat, open or read raises ``OSError``. A path ``os.stat`` cannot take raises ``ValueError``,
    as it does: at least a path holding a NUL, and on POSIX one with a character the filesystem
    encoding cannot spell.

    The path is stat'ed first, so on POSIX a device or pipe in place is never opened, since
    opening some devices has effects of its own. On Windows that stat is not such a control:
    ``os.stat`` opens the path itself, so a named pipe's server sees a client connect and a device
    name is opened, before this function can judge either. The file is then opened once and
    judged again by its own descriptor, so nothing swapped in between is read. A ``limit`` is
    first read as the descriptor's size plus one byte, so a small file under a large ``limit`` is
    read without a buffer of ``limit`` bytes; a file longer than its reported size is read on, up
    to ``limit``. ``O_NONBLOCK``,
    where the platform has it, keeps that open from waiting on a pipe with no writer, and
    ``O_NOCTTY`` keeps a terminal from becoming the engine's controlling terminal. A regular file
    is read blocking. The descriptor is closed here, once, whatever happens: ``fdopen`` never
    owns it."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        return None
    nonblock = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | nonblock | getattr(os, "O_NOCTTY", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        first = limit if limit < 0 else min(limit, info.st_size + 1)
        if nonblock:
            os.set_blocking(fd, True)  # a buffered read of a non-blocking descriptor may get None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(first)
            if first < limit and len(data) == first:  # it grew, or its size understates it
                data += handle.read(limit - first)
            return data
    finally:
        os.close(fd)


def _read_regular_file(path: str, limit: int = -1) -> bytes:
    """The file at ``path``, at most ``limit`` bytes of it (all of it when negative), read by
    :func:`read_if_regular`. Anything but a regular file
    raises ``OSError``, which every caller reports as an anchor it cannot read, so a pipe swapped
    in for a CA is refused rather than waited on (vault BACKLOG #3090)."""
    data = read_if_regular(path, limit)
    if data is None:
        raise OSError(errno.EINVAL, "not a regular file")
    return data


def evaluate_anchor(spec: AnchorSpec) -> AnchorVerdict:
    """Inspect one anchor file: compute its fingerprint, its DACL verdict, and (if pinned) whether the
    fingerprint matches the pin. Pure inspection — no enforcement, no audit. Reads the file + the DACL,
    so callers on the event loop should dispatch it via :func:`asyncio.to_thread`.

    The file is read ONCE, and the verdict carries those bytes as ``data``, so a consumer can load
    what was hashed rather than open the file again (BACKLOG #1142, slice 2). It reads only a
    regular file (:func:`_read_regular_file`), so a pipe never makes the check wait. A spec with
    ``max_bytes`` set is read to at most that many bytes and one more (vault BACKLOG #3714,
    #4203), so the content checks can judge a longer file without reading it whole."""
    if spec.max_bytes is not None:
        data = _read_regular_file(spec.path, spec.max_bytes + 1)
    else:
        data = _read_regular_file(spec.path)
    fingerprint = anchor_digest_hex(ANCHOR_DIGEST, data)
    pin_ok: bool | None = None
    if spec.pin is not None:
        # The pin is compared in the digest it names (BACKLOG #3425), so a release that changes
        # ANCHOR_DIGEST still matches a pin written for the old one.
        try:
            pin = parse_anchor_pin(spec.pin)
        except TrustAnchorError as exc:
            pin_setting = spec.pin_setting or spec.setting
            raise TrustAnchorError(f"{pin_setting}: {exc}", setting=pin_setting) from exc
        same = pin.algorithm == ANCHOR_DIGEST
        seen = fingerprint if same else anchor_digest_hex(pin.algorithm, data)
        # Constant-time (ASVS 11.2.4, BACKLOG #1167). A CA's fingerprint is public, so this hides no
        # secret; it keeps a short-circuit `==` off the pin check. Both sides are lowercase hex of
        # one digest: `hexdigest` emits that form, and `parse_anchor_pin` produces it or raises.
        pin_ok = constant_time_equal(seen, pin.digest)
    path_check = anchor_path_verdict(spec.path)
    return AnchorVerdict(
        fingerprint=fingerprint,
        acl_ok=dacl_is_owner_only(spec.path),
        pin_ok=pin_ok,
        path_ok=path_check.ok,
        path_check=path_check,
        data=data,
    )


def _pin_mismatch_message(spec: AnchorSpec, verdict: AnchorVerdict) -> str:
    algorithm = UNMARKED_DIGEST
    with contextlib.suppress(TrustAnchorError):  # a mismatch needs a pin that parsed
        algorithm = parse_anchor_pin(spec.pin or "").algorithm
    title = ANCHOR_DIGESTS[algorithm].title
    return (
        f"{spec.setting}: the trust anchor {spec.path!r} does not match its configured {title} pin "
        f"(loaded {ANCHOR_DIGEST}:{verdict.fingerprint}); refusing to load a substituted anchor"
    )


def _acl_message(spec: AnchorSpec) -> str:
    """The file arm's finding, with its fix in the message itself. It used to cite
    ``docs/security/OFF-LOOPBACK-DEPLOYMENT.md``, which ships in neither a checkout nor a wheel. The
    fix names only what :func:`dacl_is_owner_only` checks on this platform: a broad group's write
    ACE on Windows, and the group and other write bits on POSIX. Each fix takes write away and
    leaves read, so an engine account that reads the anchor through that group still can. The
    rights it names are :data:`_WRITE_RIGHTS`, so the text cannot drift from the check."""
    lines = [
        f"{spec.setting}: the trust anchor {spec.path!r} is writable by a non-owner (a group or "
        "world principal can write it). Anyone who can modify it can substitute the anchor and "
        "defeat the TLS check that trusts it. Restrict it to owner-only write."
    ]
    if os.name == "nt":
        q = _ps_quote(spec.path)
        rights = "/".join(sorted(_WRITE_RIGHTS))
        lines += [
            "Fix, from an elevated PowerShell. List the DACL, and note each group or world "
            "principal, such as Everyone or Users (or Authenticated users), that holds a write right "
            f"({rights}):",
            f"  icacls {q}",
            "Turn inherited entries into explicit ones, so the next command reaches them:",
            f"  icacls {q} /inheritance:d",
            "Then, for each principal you noted, replace its grant with read (R), which removes "
            "write. Write a principal listed as a SID with a leading *, as '*S-1-1-0:(R)':",
            f"  icacls {q} /grant:r '<principal>:(R)'",
            f"Then run icacls {q} again. No principal you noted should hold a right from that "
            "list.",
        ]
    else:
        lines += ["Fix: drop the group and other write bits, keeping read:"]
        lines += [f"  chmod go-w {shlex.quote(spec.path)}"]
    return "\n".join(lines)


def _findings(verdict: AnchorVerdict, *, insecure: bool) -> list[ChainFinding]:
    check = verdict.path_check
    return [f for f in (check.findings if check else ()) if f.insecure is insecure]


def _past_a_file(verdict: AnchorVerdict) -> list[ChainFinding]:
    """The POSIX findings that the path continues past a file (vault BACKLOG #6063)."""
    check = verdict.path_check
    return [f for f in (check.findings if check else ()) if f.reason.startswith(PAST_A_FILE)]


def _shown_findings(verdict: AnchorVerdict, *, insecure: bool) -> list[ChainFinding]:
    """:func:`_findings`, and beside definite ones, the past-a-file reasons too: a definite
    finding on a file the path continues past is fixed only once the path is (vault BACKLOG
    #6063), so the audit row and :func:`_warned_state` carry that reason with it."""
    found = _findings(verdict, insecure=insecure)
    if insecure and found:
        found += [f for f in _past_a_file(verdict) if not f.insecure]
    return found


def _anchor_kind(spec: AnchorSpec) -> tuple[str, str]:
    """What the anchor file holds, for a fix's text, and what a restored copy is checked against:
    the SQL Server store's server-certificate pin (``server_pin``), the API listener's CRL
    (:func:`api_client_crl_spec`), or else a CA. A fix that said "the CA" of every anchor was
    false for the other two (vault BACKLOG #6063). A pin is checked against the certificate
    installed on the server, never the one a connection presents, which is what the pin guards
    against."""
    if spec.server_pin:
        return (
            "pinned server certificate",
            "the certificate installed on the server, obtained from its administrator rather "
            "than from a connection to it",
        )
    if spec.label == API_CLIENT_CRL_LABEL:
        return "CRL", "the CRL its CA publishes"
    return "CA", "the CA itself"


def _past_a_file_fix(spec: AnchorSpec, verdict: AnchorVerdict) -> list[str]:
    """The fix where the path continues past a file, or ``[]``. The engine reads the file before
    it checks the path, and that read refuses a path that continues past a file, so this is
    reached only where the path changed between the read and the walk: check again first. Then
    correct the path, check again, and only then fix the permissions still reported, since a
    permission change made first could change the wrong file (vault BACKLOG #6063)."""
    found = _past_a_file(verdict)
    if not found:
        return []
    noun, _ = _anchor_kind(spec)
    lines = [
        "The engine read the file before it checked the path, and that read refuses a path that "
        "continues past a file, so the path changed while it was checked: at least a link on it "
        "may have been pointed elsewhere, or a file put where a folder was. If it may still be "
        "changing, such as during a package or volume update, check again once that is done.",
        "If the check then refuses the file as unreadable, or still reports this, fix it in this "
        "order. First, correct the path, or the target of the link on it, so it names the "
        f"{noun} file itself and nothing after it. Next, run the check again. Then fix only the "
        "permissions it still reports: a permission change made first could change the wrong file.",
    ]
    if any(f.reason == TRAILING_AFTER_A_FILE for f in found):
        lines.append(
            "A '/' or '/.' follows the file as the path now resolves; the check cannot tell which "
            "of the two, or where. The read refuses one in the setting itself, so when you "
            "correct the path, look in the target of each link on it and remove it from "
            "whichever holds it."
        )
    return lines


def _missing_entry_fix(
    spec: AnchorSpec, mount: ChainFinding | None, *, below_overlay_root: bool
) -> list[str]:
    """The fix for the missing-entry rule's finding (``anchor_path.posix_path_verdict`` states the
    rule). It never suggests changing the shared folder's mode, and says that no command for
    another finding fixes it (vault BACKLOG #6063). The limits an untrusted mount sets are said
    only of a copy that stays under it, or of every copy where no location passes. Under an overlay
    ``/`` a copy on another mount can pass (the overlay root rule, also stated there)."""
    noun, source = _anchor_kind(spec)
    refresh = (
        " Whatever refreshes the CRL must then write the restored copy, or the engine keeps a CRL "
        "that no longer changes."
        if noun == "CRL"
        else ""
    )
    lines = [
        "If an update may be replacing the file, such as a package or volume update, check again "
        "after it finishes; if the entry is still missing, take the steps below.",
        f"Fix the missing entry: restore a copy of the {noun} that you have checked against "
        f"{source}, then point the setting, or the link on the path, at the restored copy.{refresh} "
        "Do not change the shared folder's mode for it: no command for another finding fixes the "
        "missing entry.",
    ]
    if not spec.loads_verified_bytes:
        # Named for this anchor, which a pin never helps, rather than as a pin of the CRL or
        # server certificate that has no setting (vault BACKLOG #6063).
        pin = (
            "no pin helps: a pin helps only an anchor that loads the checked bytes, and only if "
            f"its permission check does not refuse it, and this {noun} is read again by path"
        )
    else:
        pin = (
            f"a pin made from the verified {noun} helps only an anchor that loads the checked "
            "bytes, and only if its permission check does not refuse it"
        )
    if mount is None:
        lines.append(
            "Restore it into a folder only administrators and the engine's account can change, "
            f"such as a root-owned 755 folder like {_POSIX_FOLDER}, whose whole path is on mounts "
            "the check trusts. That location must still pass every other check."
        )
    elif mount.path == "/" and not mount.overlay_root:
        kind = mount.fstype or "unread mount table"
        lines += [
            f"No location passes on this host: the check cannot vouch for the mount at '/' "
            f"({kind}), and every path is below it.",
            "Restoring the file in a safe folder can clear the missing entry, but not the mount "
            f"finding. After that, {pin}. An anchor read again by path cannot pass at enforce "
            "there.",
        ]
    else:
        under = "on the overlay" if mount.overlay_root else f"under {mount.path!r}"
        lines += [
            "A copy on another mount can pass, as the last lines here say, if it passes every "
            "other check."
            if below_overlay_root
            else "A copy whose whole path is on mounts the check trusts, outside "
            f"{mount.path!r}, can pass, if it passes every other check.",
            f"A copy left {under} clears the missing entry but not the mount finding, and "
            f"an anchor read again by path cannot pass at enforce {under}.",
            f"For a copy left {under}, {pin}.",
        ]
    return lines


def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


#: The folder a POSIX fix suggests moving an anchor into.
_POSIX_FOLDER = "/etc/messagefoundry/"
_OVERLAY_NOTE = (
    "the overlay note under 'Residuals / gotchas' in docker/README.md, in the MessageFoundry source"
)
#: Where an anchor can pass under an overlay ``/``: the overlay root rule
#: ``anchor_path.posix_path_verdict`` states, for an operator.
_OVERLAY_ROOT_PASS = (
    "An anchor can pass where its file is on another mount, of a type the check trusts "
    f"({', '.join(sorted(POSIX_TRUSTED_FS))}), if no link on its path is on the overlay and every "
    "other mount its path crosses is of such a type."
)


def _untrusted_mount(verdict: AnchorVerdict) -> ChainFinding | None:
    """The finding that a mount's type is one the check cannot vouch for, or could not be read.
    The walk runs from ``/`` down, so the first is the topmost. An overlay ``/`` comes after any
    other, since an anchor below it can pass and one below another cannot."""
    found = [f for f in _findings(verdict, insecure=False) if f.mount]
    return next((f for f in found if not f.overlay_root), found[0] if found else None)


#: The fix for a finding on an overlay ``/`` that stands although the table puts the anchor's file
#: on another mount the check trusts, by the reason it stands for. Any other reason gets
#: :data:`_OVERLAY_ROOT_PASS`.
_OVERLAY_ROOT_REMEDY = {
    OVERLAY_HOLDS_AN_ENTRY: "Point the setting at the file itself, or keep every link on its path "
    "off the overlay.",
    OVERLAY_TABLE_CHANGED: "Check again once no mount is being made or removed; the file need not "
    "move for this.",
}


def _safe_posix_folder(verdict: AnchorVerdict) -> str:
    """The folder a POSIX fix suggests moving an anchor into where no mount finding stands. Where
    the overlay root rule passed over ``/``, a folder such as :data:`_POSIX_FOLDER` is on that
    overlay, where no anchor passes, so none is named."""
    check = verdict.path_check
    if check is not None and check.overlay_passed:
        return (
            "a root-owned 755 folder on another mount the check trusts, not on the overlay at '/'"
        )
    return f"a root-owned 755 folder like {_POSIX_FOLDER} on a file system the check trusts"


def _below_overlay_root(verdict: AnchorVerdict) -> bool:
    """Whether the finding on an overlay ``/`` stands (``anchor_path.posix_path_verdict``)."""
    return any(f.overlay_root for f in _findings(verdict, insecure=False))


_NO_PIN = (
    "A pin does not help here: this anchor is read again by path when it is used, so a pin "
    "cannot vouch for the bytes loaded"
)


def _pin_verb(spec: AnchorSpec) -> str:
    return f"set {spec.pin_setting} to" if spec.pin_setting else "pin it to"


def _pin_offer(spec: AnchorSpec, verdict: AnchorVerdict) -> str:
    """The pin to set, with no digest of a file whose path was found replaceable, or that a
    non-owner can write, since those bytes may be substituted. Never called with a matching pin:
    :func:`_enforce_verdict` loads such an anchor before it builds a fix, and a replaceable path
    gets no pin offer."""
    if verdict.path_ok is False or verdict.acl_ok is False:
        return (
            f"{_pin_verb(spec)} the {ANCHOR_DIGESTS[ANCHOR_DIGEST].title} of the CA you mean to "
            "trust, taken from that CA, since this file could have been replaced."
        )
    return (
        f"{_pin_verb(spec)} the {ANCHOR_DIGESTS[ANCHOR_DIGEST].title} of the CA you mean to trust; "
        f"this file's is {ANCHOR_DIGEST}:{verdict.fingerprint}. Check it against the CA first. With "
        "a matching pin the engine loads exactly those bytes, so it may load them without this check."
    )


def _mount_fix(
    spec: AnchorSpec,
    verdict: AnchorVerdict,
    mount: ChainFinding,
    fixes: list[str],
    *,
    offer_pin: bool = True,
) -> list[str]:
    """The fix under a mount the check cannot vouch for. Its own lines say nothing about moving the
    anchor: each wording that did turned out false for some layout. ``fixes`` is what the path
    itself needs, where it has a definite finding, and may say where a copy can pass, as the
    missing-entry fix does (:func:`_missing_entry_fix`). A pin is offered only where the path has
    no definite finding (``path_ok`` is not ``False``), and not where ``offer_pin`` is off, as for
    a path that continues past a file."""
    kind = mount.fstype or "unread mount table"
    reach = "this anchor" if mount.overlay_root else "any anchor below that mount"
    lines = [
        f"The check cannot vouch for the mount at {mount.path!r} ({kind}), so it cannot settle "
        f"{reach}.",
        *fixes,
    ]
    if offer_pin and verdict.path_ok is not False and spec.loads_verified_bytes:
        offer = _pin_offer(spec, verdict)
        lines.append(offer[0].upper() + offer[1:])
    elif not spec.loads_verified_bytes and spec.pin:
        lines.append(f"{_NO_PIN}.")
    lines.append(
        "As it stands, at warn the anchor is used with a warning; at enforce it is refused."
    )
    root = next((f for f in _findings(verdict, insecure=False) if f.overlay_root), None)
    if root is not None:
        # Another mount that blocks first is said above; the remedy for the overlay's own reason
        # applies only where nothing else blocks.
        remedy = (
            None
            if root is not mount
            else next((v for k, v in _OVERLAY_ROOT_REMEDY.items() if root.reason.endswith(k)), None)
        )
        lines.append(remedy or _OVERLAY_ROOT_PASS)
    elif mount.path != "/" and mount.fstype:
        lines.append(f"An anchor on a mount the check trusts, outside {mount.path!r}, can pass.")
    if mount.fstype == "overlay" or _below_overlay_root(verdict):
        lines.append(f"For an overlay mount, {_OVERLAY_NOTE}, says more.")
    return lines


def _path_fix(spec: AnchorSpec, verdict: AnchorVerdict) -> list[str]:
    """The fix, as commands, for each insecure finding that a command can fix. The message must
    carry its own fix, as the file arm's (:func:`_acl_message`) does: the runbook that message once
    cited ships in neither a checkout nor a wheel.

    Every command is narrow. It removes the grants or write bits the check named, or hands
    ownership to Administrators or root, and leaves every other entry alone. A blanket reset such as
    ``/inheritance:r /grant:r`` would strip the engine's own modify grant from its data folder,
    or the user's rights from a profile folder."""
    check = verdict.path_check
    bad = _findings(verdict, insecure=True)
    objects: dict[str, str] = {}
    for f in bad:
        objects.setdefault(f.path, f.kind)
    move = "Fix: move the anchor into a folder that only administrators and the engine's account "
    if check is not None and check.platform == "windows":
        if any(f.kind == PATH for f in bad):
            # A path-wide definite finding: no command on an object clears it, only another
            # spelling or another folder does (vault BACKLOG #5197).
            return [
                move + "can change, such as the engine's data folder under C:\\ProgramData, and "
                "name it by a plain drive path with no device prefix. Keep every name on the way, "
                "a link's or subst drive's target included, a plain name: at least no DOS device "
                "name such as NUL or COM1, no trailing dot or space, no colon, wildcard or other "
                "character Windows reserves, and no drive with no separator after it, such as "
                "C:ca.pem. A link or subst drive on the way must point at a plain drive path too."
            ]
        lines = [
            move + "can change, such as the engine's data folder under C:\\ProgramData. Or, "
            "from an elevated PowerShell, for each object named above:"
        ]
        for obj, kind in objects.items():
            q = _ps_quote(obj) + (" /L" if kind == LINK else "")
            here = [f for f in bad if f.path == obj]
            granted = sorted({sid for f in here if not f.owner for sid in f.sids})
            if granted:
                # /inheritance:d turns inherited entries into explicit ones, so /remove:g reaches them.
                lines.append(f"  icacls {q} /inheritance:d")
                lines.append(
                    f"  icacls {q} /remove:g " + " ".join(_ps_quote("*" + s) for s in granted)
                )
            if any(f.owner for f in here):
                lines.append(f"  icacls {q} /setowner '*S-1-5-32-544'")
        lines.append("Then read each one back with: icacls <path>")
        return lines
    # Each finding gets only its own command. A mode finding gets the chmod that drops the group and
    # other write bits, never a chown: the object may be the engine's own data folder, such as the
    # container's /var/lib/mefor, and a chown to root would take it away from the engine.
    #
    # An owner finding gets a chown to root, the owner an anchor's folder wants: the engine only
    # reads an anchor. It names no group, because root:root would also take the group, and with it
    # any access the engine holds through that group. The finding says the account the check ran
    # as is not the owner, and the message says to run the check as the service account, so
    # handing ownership to root takes nothing from the engine.
    #
    # Always -h: on a link it re-owns the link and not its target, and on anything else it acts
    # the same. The owner the finding names can swap its entry for a link before root runs this.
    #
    # Under a mount the check cannot vouch for, a fix in place does not make the anchor pass, so
    # only the anchor's own file gets its commands, and its own folder the chmod alone: never a
    # chown of a folder, which may be a user's home folder, nor a command on a folder above them.
    # Both are the regular file the walk reached, resolved as the kernel resolves the path; a path
    # that names no regular file has neither.
    mount = _untrusted_mount(verdict)
    past = _past_a_file_fix(spec, verdict)
    if past:
        # The path continues past a file: no command comes first, since it could change the wrong
        # file, and no pin is offered (vault BACKLOG #6063).
        return past if mount is None else _mount_fix(spec, verdict, mount, past, offer_pin=False)
    reached = check.regular_file if check is not None else None
    own = {reached} if reached else set()
    own_folders = {posixpath.dirname(reached)} if reached else set()
    cmds: list[str] = []
    for obj in objects:
        q = shlex.quote(obj)
        here = [f for f in bad if f.path == obj]
        if any(f.owner for f in here) and (mount is None or obj in own):
            cmds.append(f"  chown -h root {q}")
        if any(f.writable for f in here) and (mount is None or obj in own | own_folders):
            cmds.append(f"  chmod go-w {q}")
    if any(f.reason == MISSING_ENTRY for f in bad):
        fix: list[str] = []
        if any(not f.unconfirmed for f in bad):
            # The replaceable findings beside it come first, said to be theirs alone: a restored
            # copy or a new link that still runs through them is not yet safe to trust.
            others = (
                "First fix the other findings named above, not the missing entry, on any part of "
                "the path or link you will keep using, before you trust a restored copy or a new "
                "link"
            )
            fix += [others + ":", *cmds] if cmds else [others + "."]
        fix += _missing_entry_fix(spec, mount, below_overlay_root=_below_overlay_root(verdict))
        return fix if mount is None else _mount_fix(spec, verdict, mount, fix)
    if mount is not None:
        lead = "The path is also replaceable; fix that first"
        fixes = [lead + ":", *cmds] if cmds else [lead + "."]
        return _mount_fix(spec, verdict, mount, fixes)
    lead = move + f"can change, such as {_safe_posix_folder(verdict)}."
    return [lead + " Or, to fix it in place:", *cmds] if cmds else [lead]


def _path_message(spec: AnchorSpec, verdict: AnchorVerdict) -> str:
    bad = _findings(verdict, insecure=True)
    replaceable = [f for f in bad if f.kind != PATH and not f.unconfirmed]
    # Refused without the check confirming replacement (vault BACKLOG #6063), so shown apart. That
    # the path continues past a file is no proof of replacement either, so it gets its own heading.
    unconfirmed = [f for f in bad if f.unconfirmed]
    unwalkable = [f for f in bad if f.kind == PATH]
    past = [f for f in _past_a_file(verdict) if not f.insecure]
    lines: list[str] = []
    if replaceable or not (unwalkable or unconfirmed or past):
        lines.append(
            f"{spec.setting}: the trust anchor {spec.path!r} can be replaced through its path, and "
            "anyone who replaces it can substitute the anchor and defeat the TLS check that "
            "trusts it:"
        )
        lines += [f"  {f.kind} {f.path!r}: {f.reason}" for f in replaceable]
    if unconfirmed:
        lines.append(
            f"{spec.setting}: the path of the trust anchor {spec.path!r} has a condition the check "
            "refuses, though it did not confirm that anyone can replace the anchor through it:"
        )
        lines += [f"  {f.kind} {f.path!r}: {f.reason}" for f in unconfirmed]
    if past:
        lines.append(
            f"{spec.setting}: the path of the trust anchor {spec.path!r} continues past a file, "
            "so the open does not reach that file as the anchor:"
        )
        lines += [f"  {f.kind} {f.path!r}: {f.reason}" for f in past]
    if unwalkable:
        # A definite path-wide finding (anchor_path.DEFINITE_CAUSE_KINDS): the walk cannot open
        # an object the way the open reads it, so no pin stands in for the read (vault BACKLOG
        # #5197).
        lines.append(
            f"{spec.setting}: the trust anchor {spec.path!r} is reached through a spelling, in "
            "the path or in a link or subst drive on it, that the check does not read as the "
            "object the TLS context reads, so it cannot say who can replace it, and a pin does "
            "not stand in for that:"
        )
        lines += [f"  {f.kind} {f.path!r}: {f.reason}" for f in unwalkable]
    check = verdict.path_check
    if check is not None and check.engine:
        lines.append(
            f"The check trusted the account it ran as ({check.engine}) as the engine's own. Run "
            "it as the account the service runs as, or it can answer differently."
        )
    return "\n".join(lines + _path_fix(spec, verdict))


def _indeterminate_message(spec: AnchorSpec, verdict: AnchorVerdict) -> str:
    """What could not be read, object by object. The caller adds the outcome."""
    lines = [
        f"{spec.setting}: could not settle whether anyone else can replace the trust anchor "
        f"{spec.path!r}:"
    ]
    if verdict.acl_ok is None:
        lines.append(
            f"  file {spec.path!r}: its permissions could not be read, or they grant write to a "
            "principal the engine could not identify"
        )
    if verdict.path_ok is None:
        lines += [f"  {f.kind} {f.path!r}: {f.reason}" for f in _findings(verdict, insecure=False)]
    return "\n".join(lines)


def _indeterminate_fix(spec: AnchorSpec, verdict: AnchorVerdict) -> str:
    """The two ways out of an indeterminate read: a folder the engine can read, or a pin. Under a
    mount :func:`_untrusted_mount` finds, :func:`_mount_fix` says what is left instead. The pin is
    offered with this file's own digest, and with the warning that goes with it: pinning bytes the
    engine could not vouch for is only as good as the operator's check of them. The digest is left
    out where the path was found replaceable or the file is writable by a non-owner, since those
    bytes may be substituted (:func:`_pin_offer`)."""
    check = verdict.path_check
    windows = check.platform == "windows" if check is not None else os.name == "nt"
    mount = _untrusted_mount(verdict)
    # Where the path has a definite finding, the path warning logged with this one lists it, and
    # the path's own fix below speaks of it, so this warning points there (vault BACKLOG #6063).
    pointer = (
        ["The path findings this fix names are listed in the path warning logged with this one."]
        if verdict.path_ok is False
        else []
    )
    if _past_a_file(verdict) or any(f.unconfirmed for f in _findings(verdict, insecure=True)):
        # A path past a file, or the missing-entry rule's finding: the path's own fix, which comes
        # first and offers no pin (vault BACKLOG #6063).
        return "\n".join(pointer + _path_fix(spec, verdict))
    if mount is not None and verdict.path_ok is False:
        # The ACL could not be read beside a replaceable path: the path's own fix, which offers no
        # pin for a replaceable path and no folder below the mount.
        return "\n".join(pointer + _path_fix(spec, verdict))
    if mount is not None:
        return " ".join(_mount_fix(spec, verdict, mount, []))
    if any(f.kind == PATH for f in _findings(verdict, insecure=True)):
        # A definite spelling finding beside the unread read: no pin clears it, so the fix is the
        # path's own move and respell, with no pin offer (vault BACKLOG #5197).
        return "\n".join(pointer + _path_fix(spec, verdict))
    folder = (
        "the engine's data folder under C:\\ProgramData" if windows else _safe_posix_folder(verdict)
    )
    if not spec.loads_verified_bytes:
        return (
            f"Fix: move the anchor into a folder whose permissions the engine can read, such as "
            f"{folder}. {_NO_PIN}."
        )
    return (
        f"Fix: move the anchor into a folder whose permissions the engine can read, such as "
        f"{folder}. Or {_pin_offer(spec, verdict)}"
    )


#: The last line of an enforced refusal and of a warning (BACKLOG #3714 item 4). Neither says
#: "start": the same check runs at a reload, a lane build and a store open.
_REFUSED = "[security].enforcement=enforce refuses it"
_WARNED = "[security].enforcement=warn, using it anyway"


def _log_warning(text: str) -> None:
    """The default ``warn`` of :func:`_enforce_verdict`: this module's logger, at WARNING."""
    log.warning("%s", text)


def _silent(_text: str) -> None:
    """A ``warn`` for :func:`_enforce_verdict` that says nothing: for a check whose caller already
    logged the same warning (:data:`_WARNED_AT_OPEN`). Every refusal is still raised."""


def _enforce_verdict(
    spec: AnchorSpec,
    verdict: AnchorVerdict,
    *,
    enforcing: bool,
    warn: Callable[[str], None] = _log_warning,
) -> None:
    """Apply the owner fork to a verdict. Raises :class:`TrustAnchorError` on a fatal violation.

    * A pin mismatch always refuses.
    * A group/world-writable DACL, or a path another principal can replace the anchor through,
      refuses at ``enforce`` and warns at ``warn``. A pin does not change this: an anchor anyone can
      replace is a finding, not an unknown.
    * An ACL or path that could not be read refuses at ``enforce`` and warns at ``warn`` (BACKLOG
      #1142, slice 3). **A configured pin that matches is the escape**: it warns and loads, at either
      dial, because the bytes it matched are the bytes the context loads. Not for an anchor whose
      consumer reads the file again (``loads_verified_bytes`` False, the outbound CAs, vault
      BACKLOG #2371): there the pin matched bytes the consumer does not load.

    ``warn`` takes each warning's text in place of this module's logger. A caller that runs
    before logging is configured passes it, so it can scrub the text and log it again later.
    :func:`_silent` logs none of them."""
    if verdict.pin_ok is False:
        raise TrustAnchorError(_pin_mismatch_message(spec, verdict))
    if verdict.acl_ok is False:
        if enforcing:
            raise TrustAnchorError(f"{_acl_message(spec)}\n{_REFUSED}")
        warn(f"{_acl_message(spec)}\n{_WARNED}")
    if verdict.path_ok is False:
        if enforcing:
            raise TrustAnchorError(f"{_path_message(spec, verdict)}\n{_REFUSED}")
        warn(f"{_path_message(spec, verdict)}\n{_WARNED}")
    if verdict.acl_ok is not None and verdict.path_ok is not None:
        return
    # BACKLOG #1142, slice 3. Slice 2 made the checked bytes the loaded bytes, which is what lets a
    # pin stand in for a read the file system would not give.
    unknown = _indeterminate_message(spec, verdict)
    if verdict.pin_ok is True and spec.loads_verified_bytes:
        pin = spec.pin_setting or "the configured SHA-256 pin"
        warn(
            f"{unknown}\n{pin} matches the bytes read, and those are the bytes loaded, so it is "
            "loaded anyway"
        )
        return
    fix = _indeterminate_fix(spec, verdict)
    if enforcing:
        raise TrustAnchorError(f"{unknown}\n{fix}\n{_REFUSED}")
    warn(f"{unknown}\n{fix}\n{_WARNED}")


def _is_clean(verdict: AnchorVerdict) -> bool:
    """Whether ``verdict``'s ACL and path are both plainly fine. A verdict that passes logs an
    ACL or path warning from :func:`_enforce_verdict`, and gets an ``acl_insecure``,
    ``acl_indeterminate``, ``path_insecure`` or ``path_indeterminate`` row from
    :func:`_audit_verdict`, exactly when this is False. The lane check remembers only a clean pass
    (vault BACKLOG #3188), so a change to which pass gets one of those rows must change this too,
    or the lane check's repeats would skip that row."""
    return verdict.acl_ok is True and verdict.path_ok is True


def _warned_state(verdict: AnchorVerdict) -> tuple[object, ...] | None:
    """What a warning :func:`_enforce_verdict` logged was about, or ``None`` when it logged none
    (every verdict it passes with a warning has an ACL or path that is not plainly fine)."""
    if _is_clean(verdict):
        return None
    path_findings = tuple((f.path, f.reason) for f in _shown_findings(verdict, insecure=True))
    return (verdict.fingerprint, verdict.acl_ok, verdict.path_ok, verdict.pin_ok, path_findings)


#: The open-time warnings the settings preflight need not repeat (vault BACKLOG #3714). The SQL
#: Server store checks its pin when it opens, before the store that holds audit rows exists, and
#: at ``warn`` that check logs its warning. ``serve``'s lifespan preflight then checks the same
#: file moments later. So :func:`enforced_anchor` with ``remember_warning`` records the verdict
#: it warned about, keyed by label and path, and the next preflight of that anchor writes its row
#: but skips the warning when its verdict matches. It is used once: a reload warns again. A
#: command that opens the store and runs no preflight still logs the warning at open.
_WARNED_AT_OPEN: dict[tuple[str, str], tuple[object, ...]] = {}

#: The SQL Server store pin's in-process baseline (vault BACKLOG #3714 step 9), keyed by label and
#: path: the fingerprint of the first pin bytes this process checked and passed, at a store open
#: or, failing that, at a settings preflight (:func:`note_store_pin_checked`). Only the first is
#: kept, so a later open or preflight of a swapped file cannot move it. The settings
#: preflight compares the file with it (:func:`_warn_off_hop_pin_change`) without reading the
#: store, so the compare does not ride the hop the pin secures (module item 11).
_STORE_PIN_FIRST_CHECKED: dict[tuple[str, str], str] = {}


def note_store_pin_checked(spec: AnchorSpec, fingerprint: str) -> None:
    """Record ``fingerprint`` as the SQL Server pin's in-process baseline unless one is already
    held (:data:`_STORE_PIN_FIRST_CHECKED`). The store open and the settings preflight call it once
    their checks of the pin pass, so a file the open or the preflight refuses never becomes the
    baseline."""
    _STORE_PIN_FIRST_CHECKED.setdefault((spec.label, spec.path), fingerprint)


def _warn_off_hop_pin_change(spec: AnchorSpec, fingerprint: str) -> None:
    """Log a WARNING when the SQL Server pin's bytes differ from its in-process baseline
    (:data:`_STORE_PIN_FIRST_CHECKED`); with no baseline held, do nothing. It reads no store row,
    so a server the swapped pin admits cannot answer it. Module item 11 states its limits."""
    first = _STORE_PIN_FIRST_CHECKED.get((spec.label, spec.path))
    if first is None or first == fingerprint:
        return
    log.warning(
        "%s: the SQL Server pin %r on disk (%s %s) differs from the pin this engine process first "
        "checked (%s). This compare reads no store row, so it does not depend on the store hop "
        "the pin secures. Connections the store opened since the change trust the new file. If "
        "the change is not a certificate renewal you made, treat the store login and the traffic "
        "on those connections as exposed, correct the file, and restart each engine process that "
        "uses this store. If it is a renewal you made, restart each engine process that uses this "
        "store, so that it takes the renewed pin as its baseline: the baseline moves only at a "
        "restart, so until then each check of the pin logs this warning",
        spec.setting,
        spec.path,
        ANCHOR_DIGEST,
        fingerprint,
        first,
    )


#: SQL Server store pins an ``enforce`` settings preflight refused (vault BACKLOG #3714 step 11, as
#: re-scoped by decision d20261122T111258871-87279a), keyed by label and path, each holding the
#: refusal's text (:func:`store_pin_connect_refusal`). Module item 11 states what sets, refuses
#: and lifts the hold. Holding and lifting each log once.
_STORE_PIN_REFUSED: dict[tuple[str, str], str] = {}

#: The held pins whose release was refused because their bytes differ from the baseline
#: (:func:`release_store_pin_refusal`), so that ERROR is logged once per hold.
_STORE_PIN_RELEASE_REFUSED: set[tuple[str, str]] = set()


def store_pin_connect_refusal(spec: AnchorSpec) -> str | None:
    """The text of the ``enforce`` settings refusal that holds ``spec``'s new store connects shut,
    or ``None`` when none does (:data:`_STORE_PIN_REFUSED`)."""
    return _STORE_PIN_REFUSED.get((spec.label, spec.path))


def hold_store_pin_refused(spec: AnchorSpec, refusal: str) -> None:
    """Hold ``spec``'s new store connects refused (:data:`_STORE_PIN_REFUSED`, module item 11),
    logging an ERROR when that starts, since the reload's own refusal does not say that connects
    stopped."""
    key = (spec.label, spec.path)
    if key not in _STORE_PIN_REFUSED:
        _STORE_PIN_RELEASE_REFUSED.discard(key)
        log.error(
            "%s: a settings check at enforce refused the SQL Server pin %r, so this engine "
            "process's store now refuses new connections; the ones already open stay open. "
            "Fix what the refusal names; item 11 of the messagefoundry.auth.trust_anchors module docstring "
            "says which checks then let it connect again, and a restart does. The refusal: %s",
            spec.setting,
            spec.path,
            refusal,
        )
    _STORE_PIN_REFUSED[key] = refusal


def release_store_pin_refusal(spec: AnchorSpec, fingerprint: str) -> None:
    """Lift ``spec``'s hold (:data:`_STORE_PIN_REFUSED`) where ``fingerprint``, the pin the
    caller's checks passed, equals the baseline (:data:`_STORE_PIN_FIRST_CHECKED`); otherwise
    keep it and log an ERROR once per hold. Module item 11 states which checks call it."""
    key = (spec.label, spec.path)
    if key not in _STORE_PIN_REFUSED:
        return
    if _STORE_PIN_FIRST_CHECKED.get(key) != fingerprint:
        if key not in _STORE_PIN_RELEASE_REFUSED:
            _STORE_PIN_RELEASE_REFUSED.add(key)
            log.error(
                "%s: the SQL Server pin %r passed a check at enforce, but its bytes (%s %s) "
                "differ from the pin this engine process first checked, so new store "
                "connections stay refused. The pin changed: if the change is yours, restart each "
                "engine process that uses this store; if it is not, treat the store login as "
                "exposed and correct the file first",
                spec.setting,
                spec.path,
                ANCHOR_DIGEST,
                fingerprint,
            )
        return
    _STORE_PIN_RELEASE_REFUSED.discard(key)
    if _STORE_PIN_REFUSED.pop(key, None) is not None:
        log.warning(
            "%s: the SQL Server pin %r passed a check at enforce, so this engine process's store "
            "connects again",
            spec.setting,
            spec.path,
        )


def enforced_anchor(
    spec: AnchorSpec, *, enforcing: bool, remember_warning: bool = False
) -> AnchorVerdict:
    """Construction-site preflight (no store/audit): evaluate + enforce one anchor, returning its
    verdict, whose ``data`` is the bytes it checked. It loads nothing. A consumer that loads the
    anchor into a context calls :func:`verified_anchor_cadata` instead and loads what that returns:
    calling this and then loading the file by path reopens the check-then-load gap BACKLOG #1142,
    slice 2 closed. A caller that inspects the content itself reads ``data``, so it reads the file
    once, as the SQL Server pin's validity check does (vault BACKLOG #3714)."""
    verdict = evaluate_anchor(spec)
    _enforce_verdict(spec, verdict, enforcing=enforcing)
    if remember_warning and (state := _warned_state(verdict)) is not None:
        _WARNED_AT_OPEN[(spec.label, spec.path)] = state
    return verdict


def enforce_anchor(spec: AnchorSpec, *, enforcing: bool) -> str:
    """:func:`enforced_anchor`, returning only the fingerprint."""
    return enforced_anchor(spec, enforcing=enforcing).fingerprint


def verdict_refusal(
    spec: AnchorSpec, verdict: AnchorVerdict, *, enforcing: bool
) -> TrustAnchorError | None:
    """The refusal :func:`_enforce_verdict` gives ``verdict``, or ``None`` where it passes, with no
    warning logged and no file read. For a report that read the anchor itself and must not say the
    engine loads what it refuses (``verify``'s ``fed.idp_tls`` row, vault BACKLOG #6063)."""
    try:
        _enforce_verdict(spec, verdict, enforcing=enforcing, warn=_silent)
    except TrustAnchorError as exc:
        return exc
    return None


def anchor_refusal(
    spec: AnchorSpec, *, enforcing: bool, warn: Callable[[str], None] = _log_warning
) -> TrustAnchorError | None:
    """:func:`enforce_anchor`, returning its refusal rather than raising it, or ``None`` when the
    anchor passes. A file that cannot be read is a refusal that names its setting, as it is in the
    audited preflight. It writes no audit row: it serves a hop built before the store is open
    (BACKLOG #3470), and the audited preflight still runs once the store is. ``warn`` is
    :func:`_enforce_verdict`'s."""
    try:
        _enforce_verdict(spec, evaluate_anchor(spec), enforcing=enforcing, warn=warn)
    except TrustAnchorError as exc:
        return exc
    except (OSError, ValueError) as exc:
        refusal = _unreadable_anchor(spec, exc)
        refusal.__cause__ = exc
        return refusal
    return None


def verified_anchor_cadata(spec: AnchorSpec, *, enforcing: bool) -> str:
    """Evaluate and enforce one anchor as :func:`enforce_anchor` does, then return the bytes it
    checked as ``cadata=`` text (:func:`anchor_cadata`).

    **Load the return value, never ``spec.path``.** Loading by path reads the file a second time, and
    a file swapped between the two reads would be trusted without its pin, ACL or path check. That
    was the case for both consumers until BACKLOG #1142, slice 2.

    **This is where the cadata=/cafile= measurement lives; other sites point here.** Measured on
    Windows, CPython 3.14.6 / OpenSSL 3.5.7, with a real TCP socket to a localhost server, client side
    and server side: over a valid PEM, ``cadata=`` and ``cafile=`` each verify the right CA, each
    refuse a wrong one, and each hold exactly one anchor. ``tests/test_trust_anchor_byte_binding.py``
    repeats the handshakes over memory BIOs. The two can differ on other inputs: at least on a
    non-ASCII byte, which ``cadata=`` will not take, and on a byte-order mark. :func:`anchor_cadata`
    says how its text tracks ``cafile=`` there, where it refuses instead, and that it rests on
    OpenSSL's reader as measured, so it does not claim to match ``cafile=`` on every input.

    ``cadata=`` loads no CRL from the anchor file. A CRL file is loaded separately, by
    :func:`~messagefoundry.config.tls_policy.harden_crl_check`, which refuses a load that would add a
    certificate to the trust store (BACKLOG #1890). A CRL file carries no pin: whoever can write it
    can change what is revoked, but not what is trusted. The API listener's CRL takes the ACL and
    path check (:func:`api_client_crl_spec`, vault BACKLOG #5627); the other hops' CRLs do not.

    It records the fingerprint of the bytes it returns, for :func:`loaded_fingerprint`."""
    verdict = enforced_anchor(spec, enforcing=enforcing)
    text = anchor_cadata(verdict.data, spec)
    _LOADED[(spec.label, spec.path)] = verdict.fingerprint
    return text


#: The fingerprint of the bytes :func:`verified_anchor_cadata` last handed a consumer in this
#: process, keyed by the anchor's label and path (BACKLOG #2185). Every consumer of a settings
#: anchor loads through that function: the API's client-CA context, the AD authenticator and the
#: OIDC opener. So this holds the bytes each one trusts, and an anchor no consumer loaded has no
#: entry. The path is in the key so two configurations in one process, such as two tests, never
#: read each other's entry.
_LOADED: dict[tuple[str, str], str] = {}


def loaded_fingerprint(spec: AnchorSpec) -> str | None:
    """The fingerprint of the bytes a consumer in this process last loaded for ``spec``, or ``None``
    when no consumer loaded it. See :data:`_LOADED`."""
    return _LOADED.get((spec.label, spec.path))


# --- spec collection ----------------------------------------------------------------------------


def api_client_anchor_spec(api: ApiSettings) -> AnchorSpec | None:
    """The ``[api].tls_client_ca_file`` anchor spec, or ``None`` when unset (dormant)."""
    if not api.tls_client_ca_file:
        return None
    return AnchorSpec(
        "api_client",
        "[api].tls_client_ca_file",
        api.tls_client_ca_file,
        api.tls_client_ca_pin,
        "[api].tls_client_ca_pin",
    )


#: The audit label of the ``[api].tls_client_crl_file`` spec, which a fix's text reads to name the
#: file a CRL rather than a CA (:func:`_anchor_kind`).
API_CLIENT_CRL_LABEL = "api_client_crl"


def api_client_crl_spec(api: ApiSettings) -> AnchorSpec | None:
    """The ``[api].tls_client_crl_file`` spec, or ``None`` when unset (vault BACKLOG #5627).

    Checked for its ACL and path at the API context's construction, as the client CA is, because
    whoever can replace it can restore an older CRL from before a revocation. It carries no pin,
    since a CRL is refreshed, and it is read again by path when loaded, so ``loads_verified_bytes``
    is ``False``. It is not in :func:`collect_anchor_specs`: the audited preflight records each
    change of fingerprint, and a CRL changes at every refresh."""
    if not api.tls_client_crl_file:
        return None
    return AnchorSpec(
        API_CLIENT_CRL_LABEL,
        "[api].tls_client_crl_file",
        api.tls_client_crl_file,
        loads_verified_bytes=False,
    )


def ad_anchor_spec(auth: AuthSettings) -> AnchorSpec | None:
    """The ``[auth].ad_tls_ca_cert_file`` anchor spec, or ``None`` when unset. One spelling for the
    central preflight and for :class:`~messagefoundry.auth.ldap.LdapAuthenticator`, which loads the
    bytes it checks (BACKLOG #2034)."""
    if not auth.ad_tls_ca_cert_file:
        return None
    return AnchorSpec(
        "ad",
        "[auth].ad_tls_ca_cert_file",
        auth.ad_tls_ca_cert_file,
        auth.ad_tls_ca_cert_pin,
        "[auth].ad_tls_ca_cert_pin",
    )


def oidc_anchor_spec(ca_cert_file: str, pin: str | None) -> AnchorSpec:
    """The ``[auth].oidc_tls_ca_cert_file`` anchor spec. One spelling for every site that builds it."""
    return AnchorSpec(
        "oidc", "[auth].oidc_tls_ca_cert_file", ca_cert_file, pin, "[auth].oidc_tls_ca_cert_pin"
    )


def connection_ca_pin(settings: Mapping[str, Any], setting: str) -> str | None:
    """A connection's ``tls_ca_pin``, or ``None`` when the key is absent or ``None``.

    **A pin that is present but blank refuses, never reads as no pin** (BACKLOG #1142). An
    ``env()`` value set to nothing, or a blank literal, used to read as no pin: the config looked
    pinned while nothing was checked. ``setting`` names the key for the message. Raises
    ``ValueError``, which a connector build reports as a config error."""
    from messagefoundry.config.settings import refuse_a_blank_anchor_pin

    pin = settings.get("tls_ca_pin")
    if pin is not None and not isinstance(pin, str):
        raise ValueError(
            f"{setting} must be text, the SHA-256 of the CA file; got a value of type "
            f"{type(pin).__name__}"
        )
    return refuse_a_blank_anchor_pin(pin, setting)


def connection_anchor_spec(name: str, settings: Mapping[str, Any]) -> AnchorSpec | None:
    """The CA of one inbound connection whose server context requires a peer certificate, or ``None``.

    The predicate is the one BACKLOG #1142 names: **every per-connection inbound CA whose server
    context requires a peer certificate**. All three inbound listeners that build a server context
    (MLLP, the HTTP listener, the DICOM SCP) set ``CERT_REQUIRED`` exactly when ``tls`` and
    ``tls_ca_file`` are both set, so that pair is the test, whatever the connector type. A predicate
    keyed on ``intake_auth`` would reach the HTTP listener alone.

    ``settings`` must already have its ``env()`` references resolved. An unresolved
    ``tls_ca_file`` is skipped here, and the connector's own build still checks the resolved value.
    On a connection that requires a peer certificate, a ``tls_ca_pin`` that is blank or not text
    raises ``ValueError`` (:func:`connection_ca_pin`). Anywhere else the pin is left to the
    connector's build, so one bad connection fails its own lane, not the whole graph."""
    ca = settings.get("tls_ca_file")
    if isinstance(ca, os.PathLike):
        ca = os.fspath(ca)
    if not settings.get("tls") or not isinstance(ca, str) or not ca:
        return None
    pin = connection_ca_pin(settings, f"inbound connection '{name}' tls_ca_pin")
    return AnchorSpec(
        inbound_record_name(name),
        f"inbound connection '{name}' tls_ca_file",
        ca,
        pin,
        f"inbound connection '{name}' tls_ca_pin",
    )


#: How an outbound connection's CA is labelled in its ``auth.trust_anchor`` rows (vault BACKLOG
#: #2371). Prefixed, unlike how a record names an outbound elsewhere (bare, see
#: :func:`~messagefoundry.connection_names.inbound_record_name`), because the label keys the
#: fingerprint baseline :func:`_last_fingerprint` reads. A connection may be named ``ad`` or
#: ``oidc``, and a bare label would then share a baseline with that settings anchor.
_OUTBOUND_LABEL = "outbound:{}"


def _token_hop_reads_ca(settings: Mapping[str, Any]) -> bool:
    """Whether a SMART or OAuth2 token hop is on, which reads ``tls_ca_file`` whatever the data hop
    does (``docs/CONNECTIONS.md``, "Pinning a private CA per connection"). Imported here, not at the
    top: the ``transports`` package imports ``mllp`` and ``dicom``, which import this module at
    their top, so a top-level import here would meet a partly built module."""
    from messagefoundry.transports.http_auth import oauth2_auth_configured
    from messagefoundry.transports.smart import smart_auth_configured

    return smart_auth_configured(settings) or oauth2_auth_configured(settings)


#: The boolean flags :func:`unread_ca_reason` reads, each with its default.
_UNREAD_CA_FLAGS: tuple[tuple[str, bool], ...] = (
    ("tls", False),
    ("use_tls", True),
    ("tls_verify", True),
    ("verify_tls", True),
)


def _flag_or_unresolved(settings: Mapping[str, Any], key: str, *, default: bool) -> bool:
    """``bool_setting``, except that an unresolved ``env()`` reference reads as on: its value is
    not known yet, so no CA reads as unread on it, and the check after resolution decides. Any
    other non-bool is refused, as ``bool_setting`` refuses it (vault BACKLOG #3234). Imported here,
    not at the top, for the reason :func:`_token_hop_reads_ca` gives."""
    from messagefoundry.config.wiring import EnvRef

    if isinstance(settings.get(key), EnvRef):
        return True
    return bool_setting(settings, key, default=default)


def unread_ca_flags_refused(settings: Mapping[str, Any]) -> bool:
    """Whether any flag in ``_UNREAD_CA_FLAGS`` holds a value the strict read refuses, whether or
    not :func:`unread_ca_reason` would reach that flag on these settings, so a reader that collects
    problems can leave that connection to the pass naming the literal."""
    for key, default in _UNREAD_CA_FLAGS:
        try:
            _flag_or_unresolved(settings, key, default=default)
        except ValueError:
            return True
    return False


def unread_ca_reason(settings: Mapping[str, Any]) -> str | None:
    """Why a dialling connection would never read its ``tls_ca_file``, or ``None`` when it reads
    it or the settings cannot tell yet (vault BACKLOG #2371).

    The switches that build no verifying context: ``tls`` or ``use_tls`` off, a remote-file
    ``protocol`` of plain ``ftp``, ``tls_verify`` off, ``ech_egress`` through an ``http://``
    sidecar, and on the HTTP family ``verify_tls`` off or an ``http://`` url, unless a token hop reads the CA. The ECH sidecar takes both hops over cleartext
    loopback and verifies the server itself (ADR 0139). An ``env()`` value not yet resolved reads as unknown, so the load passes it and the
    check after resolution decides. Each caller refuses a pin beside an unread CA and checks no
    file there: a pin nothing checks reads as pinned while nothing is.

    A generic DATABASE connection's CA is its ``odbc_params`` ``sslca`` (module item 12), which
    its driver does not read under ``sslmode=disable``, or MySQL's ``SSLMODE=DISABLED``, in any
    case (vault BACKLOG #3090).

    It reads the four flags in ``_UNREAD_CA_FLAGS`` (``tls``, ``use_tls``, ``tls_verify`` and
    ``verify_tls``) strictly: when one it reads is neither a ``bool``, ``None``, an empty string
    nor an ``env()`` reference, it raises :class:`ValueError`, as ``bool_setting`` refuses it
    (vault BACKLOG #3234). It reads ``verify_tls`` only when no token hop reads the CA. It does not
    read every flag that way: at least ``smart_enabled`` and ``ech_egress`` are still read by
    truthiness, and ``oauth2_enabled`` through ``oauth2_auth_configured``, which reads a non-bool
    as off and does not raise."""
    if _odbc_tls_disabled(settings):
        return "odbc_params sslmode turns TLS off, so the driver reads no CA"
    # Each flag is read as its connector reads it: an explicit None is the default (vault BACKLOG
    # #3230), so a None that turns nothing off does not make a read CA look unread.
    for key, default in (("tls", False), ("use_tls", True)):
        if key in settings and not _flag_or_unresolved(settings, key, default=default):
            return f"{key} is off, so the hop builds no TLS context"
    # Ftp() refuses a CA beside a literal tls=False itself. An env() tls resolves only later, into
    # this protocol (vault BACKLOG #3234), so the resolved check is where that case is caught.
    protocol = settings.get("protocol")
    if isinstance(protocol, str) and remote_file_protocol(settings) == "ftp":
        return "plain FTP (tls=False) builds no TLS context"
    if not _flag_or_unresolved(settings, "tls_verify", default=True):
        return "tls_verify=False verifies no server certificate"
    if settings.get("ech_egress") and _is_http_url(settings.get("ech_sidecar")):
        return "ech_egress sends both hops to an http:// sidecar, which does the TLS itself"
    if _token_hop_reads_ca(settings):
        return None
    if not _flag_or_unresolved(settings, "verify_tls", default=True):
        return "verify_tls=False verifies no server certificate, and no token hop reads it"
    if _is_http_url(settings.get("url")):
        return "the url is http://, so the hop has no TLS, and no token hop reads it"
    return None


def _is_http_url(value: object) -> bool:
    """A literal ``http://`` url. An unresolved ``env()`` value is not one yet."""
    return isinstance(value, str) and value.strip().lower().startswith("http://")


def _generic_odbc_param(settings: Mapping[str, Any], keyword: str) -> object | None:
    """:func:`messagefoundry.transports.database.generic_odbc_param`, imported when a connection
    has ``odbc_params``, for the reason :func:`_token_hop_reads_ca` gives."""
    if not settings.get("odbc_params"):
        return None
    from messagefoundry.transports.database import generic_odbc_param

    return generic_odbc_param(settings, keyword)


def _odbc_tls_disabled(settings: Mapping[str, Any]) -> bool:
    """:func:`messagefoundry.transports.database.generic_odbc_tls_off`, imported as
    :func:`_generic_odbc_param` imports it, and only for a connection with ``odbc_params``."""
    if not settings.get("odbc_params"):
        return False
    from messagefoundry.transports.database import generic_odbc_tls_off

    return generic_odbc_tls_off(settings)


def inbound_lane_reads_ca(conn_type: object, settings: Mapping[str, Any]) -> bool:
    """Whether an inbound of ``conn_type`` dials out with a CA or driver file its lane check reads:
    an ``Ftp`` poller naming a ``tls_ca_file``, or a ``DatabasePoll`` naming an ``odbc_params``
    ``sslca`` (vault BACKLOG #3090, step 7), ``sslcapath``, ``sslcert`` or ``sslkey`` (vault BACKLOG
    #5197 item 18). ``settings`` may be unresolved; the check resolves them. The one list of such
    inbounds, for :func:`registry_anchor_specs` and the runner.

    A ``dialect`` that is not yet text, such as an ``env()`` value, may resolve to ``generic``, so
    its driver file keywords count here and the check decides once it resolves; otherwise such a
    poller would
    never be checked, while an outbound with the same dialect is."""
    if conn_type is ConnectorType.REMOTEFILE:
        return bool(settings.get("tls_ca_file"))
    return conn_type is ConnectorType.DATABASE and bool(_lane_driver_files(settings))


def _lane_driver_files(settings: Mapping[str, Any]) -> tuple[str, ...]:
    """The generic ODBC file keywords (``database._ODBC_PATH_KEYS``, in the build's sorted order) a
    DATABASE connection's ``odbc_params`` set to a non-empty value, which its lane check judges
    again (vault BACKLOG #5197 item 18). Only ``sslca`` is also an anchor the check reads. A value
    of spaces counts, and :func:`database_ca_anchor_spec` refuses it, as the build does. So does a
    value that is not text, such as ``0``, judged by the ``str()`` the build sends, not by its
    truthiness (item 15). A ``dialect`` that is not yet text may resolve to ``generic``, so it is
    read as one."""
    if not settings.get("odbc_params"):
        return ()
    if not isinstance(settings.get("dialect", "sqlserver"), str):
        settings = {**settings, "dialect": "generic"}  # only for an unresolved dialect
    from messagefoundry.transports.database import _ODBC_PATH_KEYS, _sent_text

    return tuple(
        keyword
        for keyword in sorted(_ODBC_PATH_KEYS)
        if _sent_text(_generic_odbc_param(settings, keyword))
    )


def _names_lane_sslca(settings: Mapping[str, Any]) -> bool:
    """Whether a DATABASE connection names a non-empty ``odbc_params`` ``sslca`` its lane check may
    read, as :func:`_lane_driver_files` counts one."""
    return "sslca" in _lane_driver_files(settings)


def lane_ca_setting(settings: Mapping[str, Any]) -> str:
    """The setting that names a lane's CA, for a refusal line that may not name the file:
    ``tls_ca_file``, or a generic DATABASE lane's ``odbc_params sslca`` (module item 12), read as
    :func:`inbound_lane_reads_ca` reads it."""
    if not settings.get("tls_ca_file") and _names_lane_sslca(settings):
        return "odbc_params sslca"
    return "tls_ca_file"


def lane_driver_file_settings(settings: Mapping[str, Any]) -> str | None:
    """What a generic DATABASE lane's refused setting is named, for a line that may not name the
    file: ``odbc_params`` and each driver file keyword it sets (``odbc_params sslca or sslkey``),
    since :func:`database_ca_anchor_spec` judges each of them. ``None`` for a lane that sets none,
    whose refused setting is its ``tls_ca_file`` or ``tls_ca_pin``. The check does not say which
    of them it refused; its own text, which goes to the server log, names it."""
    if settings.get("tls_ca_file"):
        return None
    files = _lane_driver_files(settings)
    return f"odbc_params {' or '.join(files)}" if files else None


def database_ca_anchor_spec(
    name: str,
    settings: Mapping[str, Any],
    *,
    kind: str = "outbound connection",
    label: str | None = None,
    strict: bool = False,
) -> AnchorSpec | None:
    """The CA file a generic DATABASE connection hands its driver as ``odbc_params`` ``sslca``, or
    ``None`` (module item 12, vault BACKLOG #3090 step 7).

    ``strict`` is the connect-time check's (:func:`refuse_lane_anchor_at_connect`): a spelling
    whose stat fails for any reason other than a missing name raises that ``OSError``, rather than
    reading as no file, so a fault never skips the check (:func:`_names_a_file`).

    ``None`` when the connection names no ``sslca``, when its driver never reads it
    (:func:`unread_ca_reason`) and the value is not refused below, and when no spelling the build
    checks names an existing path other than a directory: a missing file or a directory is left to
    the driver, as the build leaves it. The first spelling that names one is checked. A pipe or device is a spec, and
    :func:`evaluate_anchor` refuses it unread. ``kind`` and ``label`` are
    :func:`outbound_anchor_spec`'s. Module item 12 says what the check covers.

    Raises ``ValueError`` when ``names_another_host`` refuses the value (BACKLOG #2705), in every
    ``sslmode``. The value is judged here again, not taken from the build's judgement, and the
    spellings checked come from this one judgement. The lane check turns the ``ValueError`` into a
    refused setting, as it does a bad pin. ``docs/CONNECTIONS.md``, Generic ODBC, states that
    check's limits.

    A value the build refuses as a boolean or as text (``_odbc_literal``), a padded one included,
    raises ``ValueError`` too, in every ``sslmode``, before either spelling is walked or statted:
    no spelling of it is a file a driver is handed, and checking the trimmed one would clear a
    value the build never sends (vault BACKLOG #5197 item 8). An empty value names no file and
    answers ``None``, left to the build's refusal, which names the keyword.

    The other driver file keywords, ``sslcapath``, ``sslcert`` and ``sslkey``, are judged here
    again the same way first, and on Windows the entries of an ``sslcapath`` folder by the build's
    own entry check (``transports.database._capath_entries_leave_host``), so on Windows the lane
    check refuses what the build's check would refuse of a path that leads off the
    host after the build (item 18). None of them is read as an anchor: no ACL, path or audit check
    covers them (module item 12)."""
    files = _lane_driver_files(settings)
    if not files:
        return None
    from messagefoundry.transports.database import (
        _MAX_DRIVER_CA_FILE_BYTES,
        driver_file_rule,
        driver_file_spellings,
        file_keyword_verdicts,
        judging_file_keyword,
        odbc_param_text,
    )

    # Read from the settings as given: a dialect that is not text answers no value here, as before
    # item 18, and the build then refuses the dialect itself.
    values = {
        keyword: value
        for keyword in files
        if (value := _generic_odbc_param(settings, keyword)) is not None
    }
    # The build's own literal check, in its words, on every value before any is walked or statted,
    # as the build checks every literal before its remote-path check.
    for keyword, value in values.items():
        odbc_param_text(keyword, value, connection=name)
    ca: tuple[object, Mapping[str, bool | None]] | None = None
    for keyword, value in values.items():
        with judging_file_keyword(f"{kind} '{name}' odbc_params {keyword}"):
            verdicts = file_keyword_verdicts(value)
            rule = driver_file_rule(keyword, value, verdicts)
        if rule is not None:
            raise ValueError(f"{kind} '{name}' odbc_params {keyword} {rule}")
        if keyword == "sslca":
            ca = (value, verdicts)
    if ca is None or unread_ca_reason(settings) is not None:
        # No sslca, or an empty one, which names no file and the build refuses naming the
        # keyword, where a refusal here would be reported against tls_ca_file.
        return None
    spellings = driver_file_spellings(*ca)
    path = next((p for p in spellings if _names_a_file(p, strict=strict)), None)
    if path is None:
        return None
    return AnchorSpec(
        label or _OUTBOUND_LABEL.format(name),
        f"{kind} '{name}' odbc_params sslca",
        path,
        loads_verified_bytes=False,  # the driver reads the file by path, at each connect
        refuses_encryption_header=True,
        # The build's own read cap, so the lane check and each connect refuse a file the build
        # would refuse for its size, and never read more of one (vault BACKLOG #3090, step 7).
        max_bytes=_MAX_DRIVER_CA_FILE_BYTES,
    )


def _names_a_file(path: str, *, strict: bool) -> bool:
    """Whether ``path`` names something other than a directory, as :func:`database_ca_anchor_spec`
    picks a spelling. Without ``strict``, any stat failure reads as no file, as
    ``os.path.exists`` reads it. With ``strict``, only a missing name does
    (``FileNotFoundError``, ``NotADirectoryError``); any other ``OSError``, such as a denied stat
    of a parent folder or a share fault, is raised."""
    if not strict:
        return os.path.exists(path) and not os.path.isdir(path)
    try:
        st = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return not stat.S_ISDIR(st.st_mode)


def outbound_anchor_spec(
    name: str,
    settings: Mapping[str, Any],
    *,
    kind: str = "outbound connection",
    label: str | None = None,
) -> AnchorSpec | None:
    """The CA a dialling connection verifies its server with, or ``None`` (vault BACKLOG #2371).

    A connection that dials out reads ``tls_ca_file`` to verify the server: every outbound that
    takes the key, a ``FhirLookup`` (``kind="fhir lookup"`` and its own label), and an inbound
    ``Ftp`` poller (``kind="inbound connection"``). ``None`` when no CA is set, or when the hop
    never reads it (:func:`unread_ca_reason`). A ``tls_ca_pin`` beside a CA the hop never reads
    raises ``ValueError``.

    ``settings`` must already have its ``env()`` references resolved, as for
    :func:`connection_anchor_spec`. A ``tls_ca_pin`` that is blank or not text raises
    ``ValueError`` too (:func:`connection_ca_pin`)."""
    ca = settings.get("tls_ca_file")
    if isinstance(ca, os.PathLike):
        ca = os.fspath(ca)
    if not isinstance(ca, str) or not ca:
        return None
    pin = connection_ca_pin(settings, f"{kind} '{name}' tls_ca_pin")
    unread = unread_ca_reason(settings)
    if unread is not None:
        if pin is not None:
            raise ValueError(unread_pin_message(f"{kind} '{name}'", unread))
        return None
    return AnchorSpec(
        label or _OUTBOUND_LABEL.format(name),
        f"{kind} '{name}' tls_ca_file",
        ca,
        pin,
        f"{kind} '{name}' tls_ca_pin",
        loads_verified_bytes=False,  # the hop's context reads cafile= after the preflight
    )


def unread_pin_message(who: str, unread: str) -> str:
    """The refusal of a pin beside a CA the hop never reads, worded once for every site."""
    return (
        f"{who} tls_ca_pin is set, but the hop never reads its tls_ca_file: {unread}. Nothing "
        "would check the pin. Remove it"
    )


def refuse_an_unread_ca_pin(settings: Mapping[str, Any], *, inbound: bool, connector: str) -> None:
    """Refuse a ``tls_ca_pin`` that nothing reads. It pins the connection's ``tls_ca_file``, so it
    means something only where that file is checked: on an inbound connection with ``tls`` and
    ``tls_ca_file`` (:func:`connection_anchor_spec`), and on an outbound one whose hop reads its
    ``tls_ca_file`` (:func:`outbound_anchor_spec`, vault BACKLOG #2371). Anywhere else the
    config would read as pinned while nothing checks it, which is worse than no pin. Raises
    ``ValueError``, which a connector build reports as a config error. A blank pin refuses here too,
    on every connection, whatever else it sets."""
    if connection_ca_pin(settings, f"{connector}: tls_ca_pin") is None:
        return
    if inbound and connection_anchor_spec("", settings) is not None:
        return
    if not inbound and settings.get("tls_ca_file"):
        unread = unread_ca_reason(settings)
        if unread is None:
            return
        raise ValueError(unread_pin_message(f"{connector}:", unread))
    direction = "an inbound" if inbound else "an outbound"
    raise ValueError(
        f"{connector}: tls_ca_pin is set on {direction} connection without tls=True and a "
        "tls_ca_file, so nothing would check it. It pins the connection's tls_ca_file. Remove it, "
        "or turn on tls with a tls_ca_file"
    )


def inbound_ca_cadata(name: str, settings: Mapping[str, Any], *, enforcing: bool) -> str:
    """The verified ``cadata=`` text for an inbound listener's ``tls_ca_file`` (BACKLOG #1142, slice 3).

    The listener's context builder calls this in place of ``load_verify_locations(cafile=...)``, so the
    CA it trusts is the one the pin, ACL, path and PEM checks read. ``enforcing`` is the construction
    posture's dial. Raises :class:`TrustAnchorError` if ``settings`` names no such CA, since a caller
    that reaches here has already decided to require a peer certificate.

    A CA file that cannot be read raises :class:`TrustAnchorError` too, not the ``OSError``. Its
    text names the path, and a caller that keeps anchor paths away from API callers, such as the
    connection-test route, recognises the anchor refusal by its type."""
    spec = connection_anchor_spec(name, settings)
    if spec is None:
        raise TrustAnchorError(
            f"inbound connection '{name}' names no tls_ca_file to verify peers with"
        )
    try:
        return verified_anchor_cadata(spec, enforcing=enforcing)
    except OSError as exc:
        raise _unreadable_anchor(spec, exc) from exc


def _unreadable_anchor(spec: AnchorSpec, exc: OSError | ValueError) -> TrustAnchorError:
    """The refusal for an anchor file that cannot be read. It names the setting, and so the
    connection, which the bare ``OSError`` does not. The caller raises it ``from exc``.

    A ``ValueError`` is a path the OS cannot take, such as one with a NUL in it or one that is not
    UTF-8. :func:`codec_safe_str` renders it, so a codec error's own text names the byte and not
    the input (vault BACKLOG #3295)."""
    why = exc.strerror if isinstance(exc, OSError) and exc.strerror else codec_safe_str(exc)
    return TrustAnchorError(f"{spec.setting}: could not read the trust anchor {spec.path!r}: {why}")


def connection_anchor_specs(
    inbound: Iterable[tuple[str, Mapping[str, Any]]],
) -> list[AnchorSpec]:
    """:func:`connection_anchor_spec` over ``(name, resolved settings)`` pairs, in the order given."""
    return [s for name, st in inbound if (s := connection_anchor_spec(name, st)) is not None]


#: The connection settings :func:`connection_anchor_spec`, :func:`outbound_anchor_spec` and
#: :func:`database_ca_anchor_spec` read, and the only ones resolved for them. All but the last
#: two, ``tls_ca_file`` and ``tls_ca_pin``, are what :func:`unread_ca_reason` reads: ``dialect``
#: and ``odbc_params`` for the ``sslmode`` case. ``odbc_params`` holds no ``env()`` value to
#: resolve.
_CONNECTION_ANCHOR_KEYS = (
    "dialect",
    "odbc_params",
    "tls",
    "use_tls",
    "tls_verify",
    "verify_tls",
    "url",
    "protocol",
    "ech_egress",
    "ech_sidecar",
    "smart_enabled",
    "smart_token_url",
    "oauth2_enabled",
    "oauth2_token_url",
    "tls_ca_file",
    "tls_ca_pin",
)


def lane_anchor_spec(
    direction: str, name: str, settings: Mapping[str, Any], *, strict: bool = False
) -> AnchorSpec | None:
    """The dialling CA of one outbound lane, of one inbound ``Ftp`` poller, or of one
    ``FhirLookup``, or ``None``.

    ``direction`` is ``"outbound"``, ``"inbound"`` or ``"fhir_lookup"``; ``settings`` are
    resolved. One place names them all, so the lane check and the reload preflight write rows
    under the same label. An inbound poller dials out over FTPS and reads its CA by path, as an
    outbound does. It has no ``tls`` key, so :func:`connection_anchor_spec` never takes it. The
    caller passes only an ``Ftp`` poller or a ``DatabasePoll`` as ``"inbound"``. A
    ``FhirLookup`` is not a lane, but the runner checks its CA as it builds the lookup, in the
    same isolation (module item 9), so it takes the lane check under its own label
    (vault BACKLOG #3582).

    A generic DATABASE lane's CA is its ``odbc_params`` ``sslca`` (:func:`database_ca_anchor_spec`,
    module item 12), under the same label. It takes no ``tls_ca_file``, so a lane has one CA.
    ``strict`` is :func:`database_ca_anchor_spec`'s."""
    if direction == "fhir_lookup":
        return outbound_anchor_spec(
            name, settings, kind="fhir lookup", label=fhir_lookup_record_name(name)
        )
    if direction == "inbound":
        kind, label = "inbound connection", inbound_record_name(name)
        spec = outbound_anchor_spec(name, settings, kind=kind, label=label)
        return spec or database_ca_anchor_spec(
            name, settings, kind=kind, label=label, strict=strict
        )
    return outbound_anchor_spec(name, settings) or database_ca_anchor_spec(
        name, settings, strict=strict
    )


def registry_anchor_specs(
    registry: Registry, env_values: Mapping[str, Any], *, lanes: bool = True
) -> list[AnchorSpec]:
    """Every per-connection CA in ``registry`` the preflight checks, with ``env()`` references
    resolved against ``env_values``: the CA of each deployed inbound that requires a peer
    certificate (:func:`connection_anchor_spec`), then, since vault BACKLOG #2371, the CA each
    connection that dials out verifies its server with (:func:`outbound_anchor_spec`): each
    deployed outbound, each deployed inbound ``Ftp`` poller, and each ``FhirLookup``. A generic
    DATABASE outbound or ``DatabasePoll`` takes its ``odbc_params`` ``sslca`` there (module item
    12). A ``DatabaseLookup`` has no generic dialect, so it has no such CA.

    ``lanes=False`` leaves out the outbound, ``Ftp`` poller, ``DatabasePoll`` and ``FhirLookup``
    CAs, which the runner checks one by one instead, as it builds each (module item 9). A
    connection whose anchor settings do not resolve is skipped: its own build refuses it, and that
    error names the missing value."""
    from messagefoundry.config.wiring import WiringError, resolve_env_settings

    def resolved(settings: Mapping[str, Any]) -> Mapping[str, Any] | None:
        raw = {k: settings[k] for k in _CONNECTION_ANCHOR_KEYS if k in settings}
        try:
            return resolve_env_settings(raw, env_values)
        except WiringError:
            return None

    pairs: list[tuple[str, Mapping[str, Any]]] = []
    for ic in registry.inbound.values():
        if ic.deployed and (st := resolved(ic.spec.settings)) is not None:
            pairs.append((ic.name, st))
    specs = connection_anchor_specs(pairs)
    if lanes:
        for oc in registry.outbound.values():
            st = resolved(oc.spec.settings) if oc.deployed else None
            if st is not None and (spec := lane_anchor_spec("outbound", oc.name, st)):
                specs.append(spec)
        for ic in registry.inbound.values():
            if ic.deployed and inbound_lane_reads_ca(ic.spec.type, ic.spec.settings):
                st = resolved(ic.spec.settings)
                if st is not None and (spec := lane_anchor_spec("inbound", ic.name, st)):
                    specs.append(spec)
        for fl in registry.fhir_lookups.values():
            st = resolved(fl.settings)
            if st is not None and (spec := lane_anchor_spec("fhir_lookup", fl.name, st)):
                specs.append(spec)
    return specs


def internal_ca_anchor_spec(tls: TlsSettings) -> AnchorSpec | None:
    """The ``[tls].internal_ca_file`` anchor spec, or ``None`` when no hop reads it (vault BACKLOG
    #3188). Under ``trust_anchor_mode = "system"``, the default, every hop ignores the file
    (:func:`~messagefoundry.config.tls_policy.resolve_trust_anchor`), so it is not checked. Each
    hop loads it with ``cafile=``, so the spec carries ``loads_verified_bytes=False`` and no pin."""
    if not tls.internal_ca_file or tls.trust_anchor_mode == "system":
        return None
    return AnchorSpec(
        "tls_internal_ca",
        "[tls].internal_ca_file",
        tls.internal_ca_file,
        loads_verified_bytes=False,
    )


def alerts_email_anchor_spec(alerts: AlertsSettings, auth: AuthSettings) -> AnchorSpec | None:
    """The ``[alerts].email_tls_ca_file`` anchor spec, or ``None`` when no SMTP hop trusts it (vault
    BACKLOG #3188).

    Two senders read it: the alert email transport, built with ``email_smtp_host``, ``email_from``
    and an ``email_to``; and the security notifier, built with ``[auth].notify_security_events``,
    ``email_smtp_host`` and ``email_from``. Either hop trusts the file only with ``email_use_tls``
    and ``email_tls_verify`` on: ``email_tls_verify=false`` loads it into a context that verifies
    nothing. The hop loads it with ``cafile=``, so the spec carries ``loads_verified_bytes=False``
    and no pin."""
    if not (alerts.email_tls_ca_file and _smtp_hop_verifies(alerts, auth)):
        return None
    return AnchorSpec(
        "alerts_email_ca",
        "[alerts].email_tls_ca_file",
        alerts.email_tls_ca_file,
        loads_verified_bytes=False,
    )


def _smtp_hop_verifies(alerts: AlertsSettings, auth: AuthSettings) -> bool:
    """Whether a sender is built on the ``[alerts]`` SMTP hop and verifies its relay: the sender
    conditions of :func:`alerts_email_anchor_spec`."""
    return bool(
        alerts.email_use_tls
        and alerts.email_tls_verify
        and alerts.email_smtp_host
        and alerts.email_from
        and (alerts.email_to or auth.notify_security_events)
    )


def smtp_hop_anchor_spec(
    alerts: AlertsSettings, auth: AuthSettings, tls: TlsSettings
) -> AnchorSpec | None:
    """The settings CA an ``[alerts]`` SMTP hop verifies its relay with, for a check before the
    hop is built (BACKLOG #3470), or ``None`` when it reads none. That is
    ``[alerts].email_tls_ca_file`` when it is set. With none set, a relay off this host falls back
    to the internal CA (:func:`internal_ca_anchor_spec`), as
    :func:`~messagefoundry.config.tls_policy.resolve_trust_anchor` chooses."""
    if alerts.email_tls_ca_file:
        return alerts_email_anchor_spec(alerts, auth)
    from messagefoundry.config.tls_policy import is_loopback_hop_host

    host = alerts.email_smtp_host
    if host and not is_loopback_hop_host(host) and _smtp_hop_verifies(alerts, auth):
        return internal_ca_anchor_spec(tls)
    return None


def log_forward_anchor_spec(log_settings: LoggingSettings) -> AnchorSpec | None:
    """The ``[logging].forward_tls_ca_file`` anchor spec, or ``None`` when the forwarder does not
    trust it (vault BACKLOG #3188). ``serve`` builds the forwarder with ``forward_enabled`` and a
    ``forward_host``, and it reads the file only with ``forward_protocol = "tls"``. With
    ``forward_tls_verify=false`` it loads the file into a context that verifies nothing, so that
    case is not checked either. The settings load refuses the CA on both of those last two arms
    (BACKLOG #5316); this skip covers a model built without validation. The forwarder loads it
    with ``cafile=``, so the spec carries ``loads_verified_bytes=False`` and no pin."""
    from messagefoundry.config.settings import SyslogProtocol

    if not log_settings.forward_tls_ca_file:
        return None
    if not (log_settings.forward_enabled and log_settings.forward_host):
        return None
    if (
        log_settings.forward_protocol is not SyslogProtocol.TLS
        or not log_settings.forward_tls_verify
    ):
        return None
    return AnchorSpec(
        "logging_forward_ca",
        "[logging].forward_tls_ca_file",
        log_settings.forward_tls_ca_file,
        loads_verified_bytes=False,
    )


def store_pin_anchor_spec(store: StoreSettings) -> AnchorSpec | None:
    """The SQL Server ``[store].ssl_root_cert`` pin's anchor spec, or ``None`` when the store sends
    no pin (vault BACKLOG #2223, #3714): another backend, an unset file, or a weakened posture,
    as :meth:`~messagefoundry.config.settings.StoreSettings.sqlserver_pin_path` decides.

    Module item 11 says why it is an anchor and what the check does not cover."""
    path = store.sqlserver_pin_path()
    if path is None:
        return None
    return AnchorSpec(
        "store_sqlserver_pin",
        "[store].ssl_root_cert",
        path,
        loads_verified_bytes=False,
        server_pin=True,  # the store open's checks, the encryption header among them
    )


#: The largest PostgreSQL ``[store].ssl_root_cert`` CA bundle the settings check reads (vault
#: BACKLOG #4203). Its own cap, not the SQL Server pin's: a pin is one certificate, but a CA
#: bundle can be a whole public trust store, so this is generous on purpose. A longer file is refused by this check; the store itself loads the file by path, with
#: no cap.
POSTGRES_CA_MAX_BYTES = 16 << 20


def store_postgres_ca_anchor_spec(store: StoreSettings) -> AnchorSpec | None:
    """The PostgreSQL ``[store].ssl_root_cert`` CA bundle's anchor spec, or ``None`` when the store
    is another backend or names no file (vault BACKLOG #4203). The store loads it by path at each
    new connection, so the spec carries ``loads_verified_bytes=False`` and no pin.

    Its read is capped at :data:`POSTGRES_CA_MAX_BYTES`, which bounds only this check's own read.
    Module item 11 says what the check does not cover."""
    from messagefoundry.config.settings import StoreBackend

    if store.backend is not StoreBackend.POSTGRES or not store.ssl_root_cert:
        return None
    return AnchorSpec(
        "store_postgres_ca",
        "[store].ssl_root_cert",
        store.ssl_root_cert,
        loads_verified_bytes=False,
        max_bytes=POSTGRES_CA_MAX_BYTES,
    )


def collect_anchor_specs(
    auth: AuthSettings,
    api: ApiSettings,
    *,
    tls: TlsSettings,
    alerts: AlertsSettings,
    log_settings: LoggingSettings,
    store: StoreSettings,
) -> list[AnchorSpec]:
    """Every configured operator-supplied trust anchor in the settings, in a stable order: the OIDC,
    AD and API client CAs, then since vault BACKLOG #3188 the settings CAs an engine hop dials with
    (module item 10), then since vault BACKLOG #3714 the SQL Server store pin
    (:func:`store_pin_anchor_spec`), and since vault BACKLOG #4203 the PostgreSQL store CA
    (:func:`store_postgres_ca_anchor_spec`). An anchor with no path set is omitted, and so is a
    dialling CA its hop does not read and a ``[store].ssl_root_cert`` on SQL Server the store sends
    as no pin, so an install with none yields an empty list: the dormant, byte-identical path.

    The four section keywords have no default on purpose. A caller that left one out would leave
    its anchor unchecked with nothing to say so.

    The per-connection inbound CAs are not here: ``serve`` calls this before any graph is loaded.
    :func:`registry_anchor_specs` collects them each time a graph is loaded, at start and at
    reload (BACKLOG #1142, slice 3)."""
    oidc = auth.oidc_tls_ca_cert_file
    candidates = (
        oidc_anchor_spec(oidc, auth.oidc_tls_ca_cert_pin) if oidc else None,
        ad_anchor_spec(auth),
        api_client_anchor_spec(api),
        internal_ca_anchor_spec(tls),
        alerts_email_anchor_spec(alerts, auth),
        log_forward_anchor_spec(log_settings),
        store_pin_anchor_spec(store),
        store_postgres_ca_anchor_spec(store),
    )
    return [spec for spec in candidates if spec is not None]


# --- central preflight (store-backed: audit the load, detect changes, then enforce) -------------


#: How far back :func:`_last_fingerprint` pages. One page used to be the whole look-back, and every
#: preflight of an anchor whose path cannot be judged writes a row, so one noisy anchor could push a
#: quiet anchor's baseline out of the window. Its next swap would then read as a first observation.
_FINGERPRINT_PAGE = 200
_FINGERPRINT_PAGES = 50


#: What a store call raises that is a defect in the caller or the backend, not a refusal by the
#: store. They pass through unwrapped, so a bug never reads as a store outage with retry advice.
#: :data:`AUDIT_WRITE_DEFECTS` says why its three are here; a wrong argument or a missing
#: attribute is a defect too.
_STORE_CALL_DEFECTS: tuple[type[Exception], ...] = (
    *AUDIT_WRITE_DEFECTS,
    TypeError,
    AttributeError,
)


class _Baseline(NamedTuple):
    """What :func:`_last_fingerprint` found: the newest readable row, and whether a newer row for
    the label was skipped as unreadable."""

    found: Fingerprint | None
    skipped: bool


async def _last_fingerprint(store: Store, label: str) -> _Baseline:
    """The most-recently audited fingerprint for ``label``, with the digest it is in, or ``None`` if
    this anchor has never been observed. Reads the ``auth.trust_anchor`` audit rows
    (most-recent-first), a page at a time, and reads the first matching label's row. Each page
    starts below the ``id`` the one before ended on, the store's keyset cursor, so no row's ``ts``
    is read (vault BACKLOG #3746): a page all at one instant, or one ending in a malformed ``ts``,
    cannot cost the baseline. At least :data:`_FINGERPRINT_PAGES` and a newest row for the label
    with no text fingerprint still end the look-back early, each read as a first observation.

    A row with no ``algorithm`` was written before BACKLOG #3425 and is :data:`UNMARKED_DIGEST`. A
    row naming a digest this release does not compile in is skipped, with one WARNING per call,
    and the look-back goes on to an older row: the stored marker never selects a digest to compute,
    and the anchor is still compared with the newest row it can read."""
    skipped: set[str] = set()
    try:
        return _Baseline(await _last_readable_fingerprint(store, label, skipped), bool(skipped))
    finally:
        if skipped:
            log.warning(
                "trust anchor %r: skipped audited observations in digests this release does not "
                "support (%s); they are not compared",
                label,
                ", ".join(sorted(skipped)),
            )


async def _last_readable_fingerprint(
    store: Store, label: str, skipped: set[str]
) -> Fingerprint | None:
    before_id: int | None = None
    for _page in range(_FINGERPRINT_PAGES):
        try:
            rows = await store.list_audit(
                action=AUDIT_ACTION, limit=_FINGERPRINT_PAGE, before_id=before_id
            )
        except _STORE_CALL_DEFECTS:
            raise
        except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
            raise _store_unavailable(label, "read", exc) from exc
        for row in rows:
            detail_raw = row["detail"]
            if not detail_raw:
                continue
            try:
                detail = json.loads(detail_raw)
            except (ValueError, TypeError):
                continue
            if not isinstance(detail, dict) or detail.get("label") != label:
                continue
            algorithm = detail.get("algorithm", UNMARKED_DIGEST)
            if not isinstance(algorithm, str) or algorithm not in ANCHOR_DIGESTS:
                skipped.add(ascii(algorithm)[:64])  # a stored value: kept short and printable
                continue
            fp = detail.get("fingerprint")
            return Fingerprint(algorithm, fp) if isinstance(fp, str) else None
        if len(rows) < _FINGERPRINT_PAGE:
            return None
        before_id = rows[-1]["id"]
    return None


async def _record(store: Store, spec: AnchorSpec, event: str, **extra: object) -> None:
    # `algorithm` names the digest of `fingerprint`, and of `in_use` and of a same-digest
    # `previous`. A `changed` row across a digest switch names its `previous` in
    # `previous_algorithm` (BACKLOG #3425).
    fields = {"label": spec.label, "setting": spec.setting, "event": event, **extra}
    detail = json.dumps(fields | {"algorithm": ANCHOR_DIGEST})
    try:
        await store.record_audit(AUDIT_ACTION, actor=None, detail=detail)
    except _STORE_CALL_DEFECTS:
        raise
    except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
        raise _store_unavailable(spec.label, "write", exc) from exc


def _store_unavailable(label: str, what: str, exc: Exception) -> AnchorStoreUnavailable:
    """The fault for a store call the check of ``label`` needed. Its text names the backend's
    exception type only, and the backend's own text is logged here through :func:`safe_exc`, for
    the operator the 503 sends to the log. The caller raises it ``from exc``, which keeps the
    store's own exception as its cause."""
    log.warning("trust anchor %r: the store refused its audit %s: %s", label, what, safe_exc(exc))
    return AnchorStoreUnavailable(
        f"the store refused the trust-anchor audit {what} for {label!r} ({type(exc).__name__}), "
        "so the check could not be recorded"
    )


async def _audit_verdict(
    store: Store,
    spec: AnchorSpec,
    verdict: AnchorVerdict,
    *,
    enforcing: bool,
    pin_escapes: bool,
    shape_error: TrustAnchorError | None,
    pin_warning: PinReason | None = None,
) -> None:
    """The audit rows :func:`_preflight_one` writes for ``verdict``, before it enforces.
    ``pin_warning`` is a SQL Server pin's warning to write as a ``pin_content_warning`` row, or
    ``None`` for no such row (module item 11).

    Each store call is tried on its own, so a failed read or row does not stop the violation
    rows after it. The first :class:`AnchorStoreUnavailable` is raised once all were tried."""
    faults: list[AnchorStoreUnavailable] = []

    async def record(event: str, **extra: object) -> None:
        try:
            await _record(store, spec, event, **extra)
        except AnchorStoreUnavailable as exc:
            faults.append(exc)

    try:
        baseline = await _last_fingerprint(store, spec.label)
    except AnchorStoreUnavailable as exc:
        faults.append(exc)  # no baseline to compare with, so no observed/changed row
    else:
        previous = baseline.found
        if previous is None:
            await record("observed", fingerprint=verdict.fingerprint)
        else:
            # Compared in the digest the earlier row is in (BACKLOG #3425), so a release that
            # changed ANCHOR_DIGEST still sees a swap across the switch, and no false `changed`.
            same = previous.algorithm == ANCHOR_DIGEST
            now = (
                verdict.fingerprint if same else anchor_digest_hex(previous.algorithm, verdict.data)
            )
            if now != previous.digest:
                was = {} if same else {"previous_algorithm": previous.algorithm}
                await record(
                    "changed", fingerprint=verdict.fingerprint, previous=previous.digest, **was
                )
            elif not same or baseline.skipped:
                # Unchanged, but the newest row is in another digest. A row in ANCHOR_DIGEST
                # moves the baseline, so the old digest can be retired, and the skip WARNING stops.
                await record("observed", fingerprint=verdict.fingerprint)
    if verdict.pin_ok is False:
        await record("pin_mismatch", fingerprint=verdict.fingerprint)
    if verdict.acl_ok is False:
        await record("acl_insecure", fingerprint=verdict.fingerprint, enforcing=enforcing)
    elif verdict.acl_ok is None:
        # BACKLOG #1142. This branch used to write no row at all, so an operator following the
        # runbook's "alert on auth.trust_anchor" instruction saw nothing on the one branch where the
        # engine cannot vouch for the anchor, a detective control blind on its own subject. Since
        # slice 3 it also refuses at enforce unless a matching pin lets it through, and `pinned`
        # says which of the two this row saw. A dialling CA's pin never lets it through (module
        # item 9), so its row reads False even beside a matching pin (vault BACKLOG #2371).
        await record(
            "acl_indeterminate",
            fingerprint=verdict.fingerprint,
            enforcing=enforcing,
            pinned=pin_escapes,
        )
    if verdict.path_ok is not True:
        # Each row names every object that failed, with the principal and the right, or the cause.
        insecure = verdict.path_ok is False
        extra: dict[str, object] = {} if insecure else {"pinned": pin_escapes}
        await record(
            "path_insecure" if insecure else "path_indeterminate",
            fingerprint=verdict.fingerprint,
            enforcing=enforcing,
            components=[
                {"path": f.path, "kind": f.kind, "reason": f.reason}
                for f in _shown_findings(verdict, insecure=insecure)
            ],
            **extra,
        )
    # A content row's reason is the fixed word naming the check (vault BACKLOG #4569, #3714),
    # never the refusal's or warning's text, which names the path and may carry the TLS library's
    # words; the start or reload raises or logs that text.
    if shape_error is not None:
        reason = shape_error.scope or "content"
        await record("pem_refused", fingerprint=verdict.fingerprint, reason=reason)
    if pin_warning is not None:
        scope = pin_warning.scope
        await record("pin_content_warning", fingerprint=verdict.fingerprint, reason=scope)
    if faults:
        raise faults[0]


async def _preflight_one(
    store: Store,
    spec: AnchorSpec,
    *,
    enforcing: bool,
    verdict: AnchorVerdict | OSError | None = None,
) -> str:
    """Preflight one anchor: audit the observation (baseline / changed) FIRST so a change is durably
    recorded (for the SQL Server store pin and the PostgreSQL store CA, only as far as module
    item 11 says) even when the anchor then fails its pin/ACL, record any
    violation, then enforce (which may raise). Returns the fingerprint of the bytes it read and
    passed.

    **It applies every check a consumer applies**, the PEM shape of :func:`anchor_cadata` included
    (BACKLOG #1142, slice 3). The reload route runs this and builds no context to verify a peer
    with, so before this a reload accepted an anchor with no PEM block, or a ``TRUSTED
    CERTIFICATE`` block, that the next start refuses. The AD anchor takes it too since BACKLOG
    #2034, when its bind moved to the checked bytes. Since BACKLOG #2025 :func:`anchor_cadata` also
    makes the consumer's own ``cadata=`` load, so a file that load refuses, such as one holding
    only a CRL, refuses here too.

    That load is OpenSSL parsing the file, so it runs off the event loop, and it is skipped when the
    pin does not match: those bytes are refused anyway, and a consumer never parses bytes whose pin
    failed, because :func:`verified_anchor_cadata` enforces first.

    An anchor whose consumer reads ``cafile=`` (``loads_verified_bytes`` False, the outbound CAs,
    vault BACKLOG #2371) skips the shape check. ``cafile=`` loads a ``TRUSTED CERTIFICATE`` block,
    for one, so refusing it here would refuse what the build accepts. It takes the private-key
    check (BACKLOG #3745), since no build needs a key in its CA file, a driver's CA takes the
    encryption-header check too, and the SQL Server pin the store open's checks, which warn
    (:func:`_refuse_by_path_content`, module item 11). Each reads the
    bytes this preflight read; the hop reads the file again, so the gap the docs name for a swapped
    file holds for a key too.

    **Only the file read and the PEM load become an anchor refusal** (BACKLOG #3091). An
    ``OSError`` or a ``ValueError`` from them, such as a missing file or a NUL in the path, is raised as a
    :class:`TrustAnchorError` that names the setting (:func:`_unreadable_anchor`). A
    ``MemoryError`` is not a verdict on the file: it is logged and raised as it is, with no row,
    so a caller that remembers refusals does not remember it. A store call that
    fails raises :class:`AnchorStoreUnavailable` instead, so a store fault no longer reads as a
    refused anchor. An anchor the verdict refuses is still refused as one when a store call fails,
    since the verdict is reached first.

    Every refusal it raises carries a :attr:`TrustAnchorError.setting`: the pin's setting for a
    pin that did not parse (:func:`evaluate_anchor`), ``spec.setting`` for any other (vault
    BACKLOG #3498).

    ``verdict`` is a read of ``spec`` the caller already made with :func:`evaluate_anchor`: what
    it returned, or the ``OSError`` it raised. It is judged in place of a second read, so what the
    caller remembers and what this judged come from one read of the bytes, the ACL and the path
    (vault BACKLOG #3188)."""
    try:
        return await _preflight_checks(store, spec, enforcing=enforcing, verdict=verdict)
    except TrustAnchorError as refusal:
        if refusal.setting is None:
            refusal.setting = spec.setting
        raise


#: ERROR_CONNECTION_ABORTED, which :func:`messagefoundry.path_reach.is_unreachable` does not
#: read as a network loss, counted as one here (module item 11).
_TRANSIENT_WINERRORS: frozenset[int] = frozenset({1236})

#: What a refused anchor hop's WARNING names. A default executor that refuses the hop runs it on
#: a thread of its own rather than failing a reload's lane check or its rollback
#: (:func:`~messagefoundry.threadhop.to_thread_or_loop`, BACKLOG #5755, items 3 and 5). Only when
#: that thread's start raises a ``RuntimeError`` does it run on the loop; the read has no bound
#: of its own (see ``_ICACLS_TIMEOUT_S``), so there a CA on a stalled share stalls the loop as
#: long as it takes.
_ANCHOR_HOP: Final = "trust anchor read"


def _transient_read_fault(exc: OSError | ValueError) -> bool:
    """Whether reading an anchor failed in a way that sets no store pin hold (module item 11),
    since the next check may not repeat it. At least these: a ``FileNotFoundError``, as between
    the two steps of some renewals; any ``PermissionError``; and a network or I/O fault, which is
    a ``ConnectionError`` other than ``BrokenPipeError``, a ``TimeoutError``, ``EIO``, a share or
    network :func:`~messagefoundry.path_reach.is_unreachable` reads as lost, or a Windows error
    code in :data:`_TRANSIENT_WINERRORS`. On Windows at least ``os.stat`` and ``os.fstat`` carry
    a Windows error code; at least some failures of the open and of the read itself carry none,
    so where a pin location becomes networked after the store open, a share lost at those steps
    can still set the hold.

    **A pin whose path verdict at the store open is indeterminate or insecure does not reach this
    read at** ``enforce``. The SQL Server store open refuses both verdicts
    (:func:`~messagefoundry.store.sqlserver.check_pinned_certificate`), so ``serve`` fails at the
    open whatever the network does. On POSIX a share can read as either, depending on the owners
    and mode bits along its path (:func:`~messagefoundry.auth.anchor_path.anchor_path_verdict`),
    and so can at least a local disk of a type outside
    :data:`~messagefoundry.auth.anchor_path.POSIX_TRUSTED_FS`, such as ZFS, vfat or exfat, an
    overlay mount, whatever its layers (vault BACKLOG #8390 item 31), except where the overlay root
    rule :func:`~messagefoundry.auth.anchor_path.posix_path_verdict` states holds, and any host
    without ``/proc/self/mountinfo``. On Windows a path that reaches a share or a mapped
    network drive reads as indeterminate, unless the walk already found an object others can
    write, which reads as insecure; so does at least a local volume that is not NTFS or ReFS.
    So at ``enforce`` this exemption
    takes effect only for a pin whose path passed at the store open, such as on a trusted local
    file system or on block-level network storage formatted with one; at ``warn`` no refusal sets
    the hold at all.

    **Known residuals.** Every ``PermissionError`` counts, a Windows sharing or lock violation
    among them, since on Windows that is what a scanner holding the file arrives as and the read
    cannot tell it from a denied read. The rule is the same on every platform, though POSIX has
    no sharing violation. So a party who can deny the engine reads of the pin file, or on
    Windows hold it open without sharing, can keep a refusal at ``enforce`` from setting the
    hold, and new store connects go on while the file stays unreadable. The same holds for a
    party who can make the read fail with one of the network or I/O faults above, at least one
    who controls the network path to block-level storage whose path passes, or to a pin location
    that becomes networked after the open, and for a read that fails with ``EIO``, as on a
    failing disk or, on POSIX, a device swapped in between the stat and the open. On POSIX a
    device already at the path when the stat runs is refused as not a regular file and sets
    the hold. On Windows, as measured, a busy named pipe fails ``os.stat`` with Windows error 231,
    which sets the hold, and a named pipe the account cannot open passes the stat and raises
    ``PermissionError`` at the open, which sets none. Windows also reports at
    least some malformed paths as ``FileNotFoundError``, which then sets no hold either. Each
    such check still refuses the reload. The path verdict does not gate this read at a later
    check: :func:`evaluate_anchor` reads the file before it judges the path, so a pin whose path
    becomes insecure or indeterminate after the open reaches this read, a read fault there is
    judged here, and the path is not judged at that check.

    What still sets the hold: at least a pipe or device refused as not a regular file, a
    ``BrokenPipeError``, which is how a pipe at the path can fail on Windows, a ``ValueError``
    for a path Python will not pass to the OS, and any other ``OSError``."""
    if isinstance(exc, BrokenPipeError):
        return False
    if isinstance(exc, (FileNotFoundError, PermissionError, ConnectionError, TimeoutError)):
        return True
    if not isinstance(exc, OSError):
        return False
    if exc.errno == errno.EIO or is_unreachable(exc):
        return True
    winerror = getattr(exc, "winerror", None)
    return isinstance(winerror, int) and winerror in _TRANSIENT_WINERRORS


async def _preflight_checks(
    store: Store, spec: AnchorSpec, *, enforcing: bool, verdict: AnchorVerdict | OSError | None
) -> str:
    """The body of :func:`_preflight_one`, whose docstring says what it checks."""
    shape_error: TrustAnchorError | None = None
    pin_warning: PinReason | None = None  # why the store open would refuse a pin (item 11)
    try:
        if verdict is None:
            verdict = await to_thread_or_loop(_ANCHOR_HOP, evaluate_anchor, spec)
        elif isinstance(verdict, OSError):
            raise verdict  # the caller's read failed: refused below, as this read's would be
        if verdict.pin_ok is not False:
            # A cafile= consumer takes only the private-key check (BACKLOG #3745), and a driver's
            # CA the encryption-header check (module item 12): the rest of the shape check would
            # refuse a TRUSTED CERTIFICATE block its build accepts.
            try:
                pin_warning = await to_thread_or_loop(
                    _ANCHOR_HOP, _judge_content, verdict.data, spec
                )
            except TrustAnchorError as exc:
                shape_error = exc
    except (OSError, ValueError) as exc:
        unreadable = _unreadable_anchor(spec, exc)
        if spec.server_pin and enforcing and not _transient_read_fault(exc):
            hold_store_pin_refused(spec, str(unreadable))  # step 11, module item 11
        raise unreadable from exc
    except MemoryError:
        # A resource fault, not a verdict on the file: no row and no refusal, so the next check
        # tries again (vault BACKLOG #4203).
        log.error(
            "trust anchor %r: the engine ran out of memory checking %r; this is a resource "
            "fault, not a verdict on the file",
            spec.label,
            spec.path,
        )
        raise
    if spec.server_pin:
        _warn_off_hop_pin_change(spec, verdict.fingerprint)  # before any store call (step 9)
    # The item 6 escape, the one `_enforce_verdict` grants: a matching pin over the bytes loaded.
    pin_escapes = verdict.pin_ok is True and spec.loads_verified_bytes
    if pin_warning is not None:
        log.warning("trust anchor %r: %s", spec.label, pin_warning)
    # A store anchor's content row is written once per fingerprint and outcome (module item 11).
    outcome = pin_warning if shape_error is None else str(shape_error)
    memo_key = (spec.label, spec.path)
    memo = None if outcome is None else (verdict.fingerprint, outcome)
    repeat = False
    if spec.label in _STORE_ANCHOR_LABELS:
        if memo is None:
            _STORE_CONTENT_RECORDED.pop(memo_key, None)
        else:
            repeat = _STORE_CONTENT_RECORDED.get(memo_key) == memo
    store_fault: AnchorStoreUnavailable | None = None
    try:
        await _audit_verdict(
            store,
            spec,
            verdict,
            enforcing=enforcing,
            pin_escapes=pin_escapes,
            shape_error=None if repeat else shape_error,
            pin_warning=None if repeat else pin_warning,
        )
    except AnchorStoreUnavailable as exc:
        # The verdict was reached before any store call. An anchor it refuses is refused as one
        # even when its audit row failed, so a substituted anchor never reads as a store outage.
        # Only an anchor that passes raises the store fault.
        store_fault = exc
    else:
        if memo is not None and not repeat and spec.label in _STORE_ANCHOR_LABELS:
            _STORE_CONTENT_RECORDED[memo_key] = memo  # only once its row is written
    # A store open that just logged this warning (_WARNED_AT_OPEN) is not repeated; the row is.
    warned = _WARNED_AT_OPEN.pop((spec.label, spec.path), None)
    quiet = warned is not None and warned == _warned_state(verdict)
    try:
        _enforce_verdict(
            spec, verdict, enforcing=enforcing, warn=_silent if quiet else _log_warning
        )
        if shape_error is not None:
            raise shape_error
    except TrustAnchorError as refusal:
        refusal.unaudited = store_fault is not None
        # Step 11, module item 11. An ACL or path that could not be read holds too: the owner of
        # a swapped file can make it unreadable on purpose.
        if spec.server_pin and enforcing:
            hold_store_pin_refused(spec, str(refusal))
        raise
    if spec.server_pin:
        note_store_pin_checked(spec, verdict.fingerprint)  # the file passed (step 9)
        if enforcing and pin_warning is None:
            release_store_pin_refusal(spec, verdict.fingerprint)  # step 11
    if store_fault is not None:
        raise store_fault
    return verdict.fingerprint


def _judge_content(data: bytes, spec: AnchorSpec) -> PinReason | None:
    """The content checks an anchor takes once its pin did not fail: :func:`anchor_cadata`'s
    shape check for a consumer that loads the checked bytes, or :func:`_refuse_by_path_content`
    for one that reads the file again by path. Raises :class:`TrustAnchorError` for content it
    refuses; returns a server pin's warning, or ``None``. One body for the audited preflight
    (:func:`_preflight_checks`) and the connect-time lane check
    (:func:`refuse_lane_anchor_at_connect`), so the two judge content alike."""
    if spec.loads_verified_bytes:
        anchor_cadata(data, spec)
        return None
    return _refuse_by_path_content(data, spec)


def refuse_lane_anchor_at_connect(
    direction: str,
    name: str,
    settings: Mapping[str, Any],
    *,
    enforcing: bool,
    built_with: str | None = None,
) -> None:
    """The lane check's judgement of one lane's CA, for a connection the lane's pool opens after
    the build (vault BACKLOG #3090, step 7; module item 12). The pool's executor runs it on the
    thread that then runs ``pyodbc.connect``, just before that call, so it blocks no event loop.

    It is the check :func:`make_lane_anchor_check` runs, less what needs the store: the same spec
    (:func:`lane_anchor_spec`, which applies the build's remote-path rules again and picks the
    spelling the driver is handed), the same read (:func:`evaluate_anchor`), the same content
    checks (:func:`_judge_content`) and the same posture fork (:func:`_enforce_verdict`), in the
    order :func:`_preflight_checks` runs them. ``enforcing`` is the ``[security].enforcement`` dial
    the lane check was built with. It writes no audit row and keeps no memory, so a file swapped
    since the build is judged afresh, not refused for having changed, and leaves no ``changed`` row.

    Raises :class:`AnchorSettingRefused` where the lane check does: for a value the spec refuses,
    and for a path the OS will not take or a pin that does not parse. It raises
    :class:`AnchorReadFault` for a file it cannot read, so a fault never skips the check, and
    :class:`TrustAnchorError` for a refused file. A ``MemoryError`` is raised as it is.

    The spec is picked with ``strict`` (:func:`database_ca_anchor_spec`): a spelling whose stat
    fails for any reason other than a missing name raises :class:`AnchorReadFault`. ``built_with``
    is the ``setting`` of the spec the build found, or ``None`` when it found none: a lane whose
    build found its CA file, and whose spec now finds none, is refused, since the file the build
    judged is gone. A spec of ``None`` otherwise passes, at least for a missing file the build
    did not find either, a directory, or a CA the driver never reads, as the build leaves those
    to the driver."""
    try:
        spec = lane_anchor_spec(direction, name, settings, strict=True)
    except ValueError as exc:
        raise AnchorSettingRefused(str(exc)) from exc
    except OSError as exc:
        setting = built_with or f"{direction} connection '{name}' odbc_params sslca"
        why = exc.strerror or type(exc).__name__
        raise AnchorReadFault(
            f"{setting}: the CA file's path could not be read to pick the file: {why}",
            setting=setting,
        ) from exc
    if spec is None:
        if built_with is not None:
            raise AnchorReadFault(
                f"{built_with}: no spelling names the CA file the build checked; it was moved "
                "or removed since",
                setting=built_with,
            )
        return
    try:
        verdict = evaluate_anchor(spec)
    except (ValueError, TrustAnchorError) as exc:
        # As the lane check classes them: a setting refused before the file was judged.
        raise AnchorSettingRefused(str(exc)) from exc
    except OSError as exc:
        raise AnchorReadFault.of(spec, exc) from exc
    try:
        # The posture fork first, then the content, so the refusal raised is the preflight's.
        # A pin that failed raises in the fork, so the content of failed bytes is never parsed.
        _enforce_verdict(spec, verdict, enforcing=enforcing)
        # A lane spec is never a server pin, so this returns no warning to log.
        _judge_content(verdict.data, spec)
    except TrustAnchorError as refusal:
        if refusal.setting is None:
            refusal.setting = spec.setting
        raise


async def run_anchor_preflight(
    specs: Sequence[AnchorSpec], store: Store, *, enforcing: bool
) -> dict[str, str]:
    """The central load/reload preflight over every configured anchor. Called at serve startup (before
    any listener binds) and on a config reload (re-reading the on-disk PEMs, so a swapped anchor is
    caught; module item 11 says what that cannot catch for the SQL Server store pin and the
    PostgreSQL store CA, whose rows ride the hop they secure). **Dormant when ``specs`` is empty** — it makes no store call and writes
    no audit row; :func:`collect_anchor_specs` says when serve's list is empty.

    On a fatal violation (at least a pin mismatch, a file with no loadable PEM block, a
    private-key label, content :func:`_refuse_by_path_content` refuses, or under ``enforce`` an
    anchor another principal can replace or whose ACL or path could not be read, unless module item
    6's pin escape applies) it raises :class:`TrustAnchorError` after auditing it, so the caller refuses to start / refuses
    the reload. Otherwise it returns each anchor's fingerprint, keyed by its label."""
    seen: dict[str, str] = {}
    store_fault: AnchorStoreUnavailable | None = None
    for spec in specs:
        try:
            seen[spec.label] = await _preflight_one(store, spec, enforcing=enforcing)
        except AnchorStoreUnavailable as exc:
            # Go on: a later anchor the checks refuse must be refused as one (BACKLOG #3091).
            store_fault = store_fault or exc
    if store_fault is not None:
        raise store_fault
    return seen


async def _report_restart_required(
    specs: Sequence[AnchorSpec], store: Store, *, seen: Mapping[str, str]
) -> tuple[str, ...]:
    """Log and audit each settings anchor whose bytes on disk differ from the bytes its consumer
    loaded (:func:`loaded_fingerprint`), and return those anchors' setting names, in spec order
    and once each, for the reload's response (BACKLOG #3015). An anchor no consumer loaded is
    skipped: a restart would apply nothing there. The settings anchors of module items 10 and
    11 are always skipped, since their hops load by path and record no fingerprint.

    A name is returned whether or not its audit row was written: the row is advisory, and the
    restart is needed either way.

    The compare is never against the audit chain. The last audited fingerprint moves to the new
    bytes at the first reload that sees them, while the consumers still trust the old bytes. A
    compare with it would go quiet from the second reload on (BACKLOG #2185)."""
    changed: dict[str, None] = {}  # ordered and once each
    for spec in specs:
        in_use = loaded_fingerprint(spec)
        now = seen[spec.label]
        if in_use is None or in_use == now:
            continue
        changed[spec.setting] = None
        log.warning(
            "%s: the trust anchor %r changed on disk since the engine loaded it (%s %s, was "
            "%s). This reload checked the new file but does not apply it. The engine keeps "
            "trusting the CA it loaded until it restarts. Restart the engine to apply the new CA",
            spec.setting,
            spec.path,
            ANCHOR_DIGEST,
            now,
            in_use,
        )
        try:
            await _record(store, spec, "restart_required", fingerprint=now, in_use=in_use)
        except AnchorStoreUnavailable:
            # Advisory: the anchors passed, so a lost row does not refuse the reload. The WARNING
            # above and _store_unavailable's both reached the log (BACKLOG #3091).
            continue
    return tuple(changed)


def make_settings_anchor_preflight(
    specs: Sequence[AnchorSpec], store: Store, *, enforcing: bool
) -> Callable[[], Awaitable[tuple[str, ...]]] | None:
    """The engine's ``settings_preflight`` for ``serve``: :func:`run_anchor_preflight` over the
    settings anchors (:func:`collect_anchor_specs`), run by the engine on EVERY real reload. That is
    the direct ``/config/reload`` route, a held reload a second approver releases, a cluster
    convergence reload and a DR profile reload (BACKLOG #2034). Before this only the direct route ran
    it, from ``api/``, where the other three never pass.

    ``None`` when no settings anchor is configured, so the engine skips it: no store call, no audit
    row. A refusal is re-raised as ``WiringError`` caused by a :class:`TrustAnchorError`, so the reload
    route answers 422 and audits ``reason="trust_anchor"``, as it did when it ran this itself. An
    unreadable anchor (``OSError``, or ``ValueError`` from a NUL in its path) counts as a refused
    anchor, as it did there, and its text names the setting (BACKLOG #3105, item 6). A store that
    refuses the audit read or write is not a refused anchor (BACKLOG #3091): it is re-raised as
    ``WiringError`` caused by :class:`AnchorStoreUnavailable` (:func:`anchor_store_refusal`), which
    the route audits as ``reason="store_unavailable"``.

    **A reload that passes does not apply a changed anchor** (BACKLOG #2185). No reload rebuilds the
    consumers that loaded these files, so each keeps the bytes it read at start. When this
    preflight passes, it warns and audits ``restart_required`` for each anchor whose bytes on disk
    differ from its consumer's (:func:`loaded_fingerprint`), and returns those anchors' setting
    names, which the reload's response reports as ``restart_required`` (BACKLOG #3015). That
    repeats on every reload until a restart. The specs are frozen here, pins included, so a
    reload re-reads the paths and pins the engine started with. The report skips the settings
    anchors of module items 10 and 11."""
    if not specs:
        return None
    from messagefoundry.config.wiring import WiringError

    frozen = tuple(specs)

    async def preflight() -> tuple[str, ...]:
        try:
            # An unreadable anchor arrives as a TrustAnchorError naming its setting (_preflight_one).
            seen = await run_anchor_preflight(frozen, store, enforcing=enforcing)
            return await _report_restart_required(frozen, store, seen=seen)
        except TrustAnchorError as exc:
            raise WiringError(f"a settings trust anchor was refused: {exc}") from exc
        except AnchorStoreUnavailable as exc:
            raise anchor_store_refusal(exc) from exc

    return preflight


def anchor_store_refusal(exc: AnchorStoreUnavailable) -> WiringError:
    """A trust-anchor check the store stopped, as the ``WiringError`` a reload refuses with
    (BACKLOG #3091). Its cause is ``exc``, so the reload routes audit
    ``reason="store_unavailable"`` rather than ``trust_anchor``. Raise it ``from exc``. The
    settings preflight and a connection test's check call it; the reload's connection checks
    reach it through :func:`connection_anchor_failure`."""
    from messagefoundry.config.wiring import WiringError

    error = WiringError(f"a trust anchor could not be checked: {exc}")
    error.__cause__ = exc
    return error


def connection_anchor_failure(exc: Exception, *, setting: str | None = None) -> WiringError:
    """A connection CA check that failed, as the ``WiringError`` a reload raises (BACKLOG #2183).

    A refusal's cause is always a :class:`TrustAnchorError`, so the reload routes audit
    ``reason="trust_anchor"`` and answer 422. Any other exception, such as a ``ValueError`` for a
    blank ``tls_ca_pin``, is wrapped in one first, keeping its text. The one exception is
    :class:`AnchorStoreUnavailable`, which is not a refusal: it is answered by
    :func:`anchor_store_refusal`, so the routes audit ``reason="store_unavailable"`` (BACKLOG
    #3091). Raise it ``from`` its own ``__cause__``, which keeps that chain. Shared by the registry
    preflight and the runner's reload check of the lane CAs (vault BACKLOG #2371).

    ``setting`` fills in :attr:`TrustAnchorError.setting` where the refusal carries none, as a
    wrapped ``ValueError`` never does. The runner passes the lane's connection (vault BACKLOG
    #3498)."""
    from messagefoundry.config.wiring import WiringError

    if isinstance(exc, AnchorStoreUnavailable):
        return anchor_store_refusal(exc)
    if isinstance(exc, TrustAnchorError):
        refused = exc
        refused.setting = refused.setting or setting
    else:
        refused = TrustAnchorError(str(exc), setting=setting)
        refused.__cause__ = exc
    error = WiringError(f"a connection trust anchor was refused: {refused}")
    error.__cause__ = refused
    return error


def make_registry_anchor_preflight(store: Store, *, enforcing: bool) -> RegistryAnchorPreflight:
    """The engine's ``registry_preflight`` for ``serve``: the audited check over a graph's
    per-connection CAs (:func:`registry_anchor_specs`), at the first load and at every real reload.
    A refusal is re-raised as ``WiringError`` (:func:`connection_anchor_failure`), which the reload
    route answers with 422 and the first load with a refused start. Dormant when no connection names
    a CA it checks.

    It checks the inbound listener CAs. It leaves out the lane CAs, of the outbounds, the ``Ftp``
    pollers and the ``DatabasePoll`` inbounds, and the ``FhirLookup`` CAs: the runner checks
    those one by one as it builds each, at start, and before a reload (module item 9).
    ``lanes=True`` adds them, for a caller that wants the whole graph checked at once, such as a
    test of the checks themselves."""

    async def preflight(
        registry: Registry, env_values: Mapping[str, Any], *, lanes: bool = False
    ) -> None:
        try:
            # Inside the try: a blank tls_ca_pin raises ValueError while the specs are collected.
            # An unreadable CA arrives as a TrustAnchorError naming its setting (_preflight_one).
            store_fault: AnchorStoreUnavailable | None = None
            for spec in registry_anchor_specs(registry, env_values, lanes=lanes):
                try:
                    await _preflight_one(store, spec, enforcing=enforcing)
                except AnchorStoreUnavailable as fault:
                    store_fault = store_fault or fault  # go on, as run_anchor_preflight does
            if store_fault is not None:
                raise store_fault
        except (TrustAnchorError, AnchorStoreUnavailable, ValueError) as exc:
            error = connection_anchor_failure(exc)
            raise error from error.__cause__

    return preflight


class RegistryAnchorPreflight(Protocol):
    """What :func:`make_registry_anchor_preflight` returns. The engine calls it with two arguments."""

    def __call__(
        self, registry: Registry, env_values: Mapping[str, Any], *, lanes: bool = False
    ) -> Awaitable[None]: ...


#: What :func:`make_lane_anchor_check` returns: ``(direction, name, resolved settings)``.
LaneAnchorCheck = Callable[[str, str, Mapping[str, Any]], Awaitable[None]]


def make_lane_anchor_check(store: Store, *, enforcing: bool) -> LaneAnchorCheck:
    """The engine's per-lane check of a dialling CA (vault BACKLOG #2371, ADR 0031 amendment of
    2026-10-06). The runner awaits it inside each outbound lane build, at start and at an operator
    start, and before it binds an inbound ``Ftp`` poller or ``DatabasePoll``. A refusal raises there, so the existing
    isolation fails that lane only. Before a reload quiesces, the runner awaits it for each lane
    that reload builds or keeps running, and a refusal refuses the reload. Each label is
    :func:`lane_anchor_spec`'s.

    It raises :class:`TrustAnchorError` for a refused or unreadable file, and
    :class:`AnchorSettingRefused`, a ``ValueError``, for a ``tls_ca_pin`` that is blank, unread or
    does not parse, a CA path the OS will not take, or a generic DATABASE driver file value
    (:func:`database_ca_anchor_spec`) the build's remote-path check refuses (BACKLOG #2705, vault
    BACKLOG #5197 item 18), in every ``sslmode``. Each names the connection. A lane with no
    CA it reads is a no-op: no store call, no audit row. A store that refuses the audit read or
    write raises :class:`AnchorStoreUnavailable`, which is not a refusal and is not remembered
    below, so the next check reads the file again (BACKLOG #3091).

    **A repeat of the last refusal writes no rows.** A scheduled poller retries its bind at every
    window tick, and each audited refusal would add rows. Enough of them would push a quiet
    anchor's baseline out of :func:`_last_fingerprint`'s look-back, and its next swap would read as
    a first observation. So a refusal whose spec and verdict match the last one for that lane is
    raised again from memory. Any change in them is checked and audited in full.

    **A repeat of the last clean pass is not judged again** (vault BACKLOG #3188). A clean pass
    is one :func:`_is_clean` accepts: its ACL reads as owner-only and no other account can
    replace the file through its path, so it wrote no violation row. Only such a pass is
    remembered, and only once its rows were all written. A repeat skips the content check
    (:func:`_refuse_by_path_content`, the private-key and encryption-header refusal a lane CA
    takes in place of the PEM shape check) and the audit pass. It skips them only when the spec
    and the whole verdict match, and the audited baseline still names these bytes. The verdict
    compared holds the fingerprint of the bytes, the result of the ACL read rather than the ACL
    itself (``acl_ok``: True for owner-only, False for writable by a non-owner, None for
    unjudged, and always True in a remembered pass), the pin result and each path finding. It
    still reads that baseline, so a store that refuses the read raises as above, and a baseline
    another writer moved is judged and audited again. A changed file, ACL result or setting is
    judged and audited again.

    **A pass that wrote a violation row is never remembered.** Under ``warn`` a CA whose ACL or
    path is exposed or unjudged passes and writes its violation row (:func:`_is_clean` names
    them). Every check judges it again and writes that row again, as each check did before this
    pass memo, so this detective control records no less than it did. That keeps the cost the
    refusal memo above avoids: a poller retrying such a lane at every window tick adds those rows
    at every tick, as it did before this pass memo.

    **Each check reads the CA once.** What is remembered and what was judged come from that one
    read (:func:`_preflight_one`'s ``verdict``), so a file swapped during a check cannot pair one
    file's state with another's verdict.

    A reload that commits tells the check which lanes its graph declares, through
    :meth:`_LaneAnchorCheck.retain_lanes`, so a removed or renamed lane's memory goes."""

    def read(spec: AnchorSpec) -> AnchorVerdict | OSError:
        # Defined here, not as a method, so the crypto inventory sees this function reach the
        # pin compare in evaluate_anchor, and its callers with it.
        try:
            return evaluate_anchor(spec)
        except OSError as exc:
            return exc

    return _LaneAnchorCheck(store, enforcing=enforcing, read=read)


async def _baseline_names(store: Store, spec: AnchorSpec, verdict: AnchorVerdict) -> bool:
    """Whether the newest audited fingerprint for ``spec`` is ``verdict``'s, in
    :data:`ANCHOR_DIGEST`, with no newer row skipped: the case where :func:`_audit_verdict` writes
    no ``observed`` or ``changed`` row. Raises :class:`AnchorStoreUnavailable` as that read does."""
    baseline = await _last_fingerprint(store, spec.label)
    return (
        baseline.found == Fingerprint(ANCHOR_DIGEST, verdict.fingerprint) and not baseline.skipped
    )


@runtime_checkable
class RetainsLanes(Protocol):
    """A lane check that remembers a lane's last refusal or clean pass, and so must be told which
    lanes still exist (vault BACKLOG #3188). The runner calls it once a reload commits."""

    def retain_lanes(self, lanes: Collection[tuple[str, str]]) -> None: ...


class _LaneAnchorCheck:
    """The check :func:`make_lane_anchor_check` returns, whose docstring says what it does."""

    def __init__(
        self,
        store: Store,
        *,
        enforcing: bool,
        read: Callable[[AnchorSpec], AnchorVerdict | OSError],
    ) -> None:
        self._store = store
        self._enforcing = enforcing
        self._read = read
        # (direction, name) -> (the spec and what its one read found, the refusal's text, or None
        # for a clean pass whose rows were all written). A pass that wrote a violation row has no
        # entry.
        self._last: dict[tuple[str, str], tuple[tuple[object, ...], str | None]] = {}

    def retain_lanes(self, lanes: Collection[tuple[str, str]]) -> None:
        """Forget every lane not in ``lanes``, each ``(direction, name)``."""
        for lane in [k for k in self._last if k not in lanes]:
            del self._last[lane]

    async def __call__(self, direction: str, name: str, settings: Mapping[str, Any]) -> None:
        lane = (direction, name)
        # A DATABASE lane's spec stats its sslca path (database_ca_anchor_spec), so it is built
        # off the loop; any other lane's spec reads only the settings.
        try:
            if settings.get("odbc_params"):
                spec = await to_thread_or_loop(
                    _ANCHOR_HOP, lane_anchor_spec, direction, name, settings
                )
            else:
                spec = lane_anchor_spec(direction, name, settings)
        except ValueError as exc:
            # The spec refused the setting before any anchor was evaluated, and the class says so.
            raise AnchorSettingRefused(str(exc)) from exc
        if spec is None:
            self._last.pop(lane, None)
            return
        try:
            read = await to_thread_or_loop(_ANCHOR_HOP, self._read, spec)
        except (ValueError, TrustAnchorError) as exc:
            # A path the OS will not take, such as one holding a NUL, or an env() pin that
            # resolved but does not parse, the one TrustAnchorError evaluate_anchor raises. Each
            # is a setting refused before any audit row was written (vault BACKLOG #3498).
            raise AnchorSettingRefused(str(exc)) from exc
        # The memory keeps no CA bytes: a verdict's equality leaves them out anyway.
        now: tuple[object, ...] = (
            (spec, "unreadable", read.errno)
            if isinstance(read, OSError)
            else (spec, replace(read, data=b""))
        )
        prior = self._last.get(lane)
        if prior is not None and prior[0] == now:
            if prior[1] is not None:
                raise TrustAnchorError(prior[1], setting=spec.setting)
            # A remembered pass, which is clean (_is_clean). The hit skips the content check and
            # the audit pass, which writes no row while the baseline names these bytes. The
            # baseline is read as a judged pass reads it, and a store fault there raises, as it
            # would from _preflight_one. _enforce_verdict raises and warns on no clean verdict, so
            # here it only keeps the hit applying what a judged pass applies. An unreadable file
            # is never a pass, so read is a verdict here.
            if isinstance(read, AnchorVerdict):
                try:
                    unchanged = await _baseline_names(self._store, spec, read)
                except AnchorStoreUnavailable:
                    _enforce_verdict(spec, read, enforcing=self._enforcing)
                    raise
                if unchanged:
                    _enforce_verdict(spec, read, enforcing=self._enforcing)
                    return
        # Dropped only now, so a check that returns from memory never overwrites what a check
        # that ran meanwhile stored.
        self._last.pop(lane, None)
        try:
            await _preflight_one(self._store, spec, enforcing=self._enforcing, verdict=read)
        except TrustAnchorError as exc:
            if not exc.unaudited:  # else re-check, so a recovered store gets the rows
                self._last[lane] = (now, str(exc))
            raise
        # Reached only when every row was written: a store fault raised AnchorStoreUnavailable.
        # Only a clean pass is remembered. A pass that wrote a violation row, which a lane CA
        # passes with only under warn, is judged again at the next check and writes its row
        # again, as each check did before this pass memo (make_lane_anchor_check's docstring).
        # An unreadable file raised above, so read is a verdict here.
        if isinstance(read, AnchorVerdict) and _is_clean(read):
            self._last[lane] = (now, None)
