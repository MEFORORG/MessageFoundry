# MessageFoundry — Server-DB Deployment (PostgreSQL & SQL Server)

**Status: skeleton (2026-06-15) — structure + guidance are final; backend-specific bootstrap snippets
are filled in as the Gate #3 staging runs confirm them.** How to run the engine on a **production
server database** (PostgreSQL or SQL Server) instead of the single-node SQLite default. For the network
exposure / TLS posture of every channel, see [`DEPLOYMENT.md`](DEPLOYMENT.md); for the full settings
reference, [`CONFIGURATION.md`](CONFIGURATION.md); for clustering, [`CLUSTERING.md`](CLUSTERING.md). For a picture of this topology, see [`DEPLOYMENT.md`](DEPLOYMENT.md#message-store-on-a-remote-server-database).

---

## Scope & the greenfield-only rule

v0.1 supports **new** server-DB deployments only. There is **no in-place data migration** from SQLite
to a server DB: an operator **drains the SQLite store** (lets the pipeline empty — `in_pipeline → 0` on
`/stats`) and cuts over to a fresh server-DB store. Plan the cutover as a quiet-window switch, not a
copy. (A migration tool is out of scope for v0.1.)

Both server backends are **production-supported** (no "experimental" label):

- **PostgreSQL** — full staged pipeline, advisory-lock concurrency, row leases; backs active-passive HA.
- **SQL Server** — full staged pipeline + query/response capture; **active-passive too** — the
  leader-gate + self-fence keep a single active processor.

---

## 1. Connection settings

Configure `[store]` in the service settings (full reference: [`CONFIGURATION.md`](CONFIGURATION.md)
`[store]`). The essentials:

- `[store].backend` — `postgres` or `sqlserver` (vs the default `sqlite`).
- The connection target (host/port/database/auth) — supply secrets via `MEFOR_*` env, never the file.
- `[store].encrypt` (default **true**) + `[store].trust_server_certificate` (default **false**) —
  encrypt the DB connection. A weakened setting is refused at every posture, and
  `MEFOR_ALLOW_INSECURE_TLS` does not lift it (owner ruling 2026-11-14, vault BACKLOG #3533 item 2).
- `[store].ssl_root_cert` — pin the DB server certificate by **file** so it verifies **without**
  installing anything box-globally into the OS trust store, on the secure posture only (`encrypt = true`,
  `trust_server_certificate = false`). **Postgres:** a **CA-bundle** PEM (chain + hostname still checked) —
  the make-before-break-friendly path. **SQL Server:** the ODBC Driver **18.1+** `ServerCertificate`
  keyword, which pins the **leaf** cert (an exact-cert match — see the leaf-pin rotation caveat in §5.3).
  The engine sends it with `Encrypt=strict`; what else it needs is in the `ssl_root_cert` row of [`CONFIGURATION.md`](CONFIGURATION.md). For CA-chain
  rotation the machine-store import (§5.2) stays the lighter-touch SQL Server option. Rejected for
  SQLite; a missing file fails loud at load.
- `[store].pool_size` — see *Pool sizing* below.

> _Filled by staging:_ a minimal `[store]` block for each backend (Postgres DSN; SQL Server ODBC).

### 1.1 Integrated (gMSA) authentication — SQL Server worked example (#99)

The turnkey Windows/AD posture: the engine service runs under a **group Managed Service Account (gMSA)**
and authenticates to SQL Server with **that Windows identity** (no SQL password anywhere) — set
`[store].auth = "integrated"`, which connects with `Trusted_Connection=yes`. This is also what
`[store].require_managed_identity = true` demands (it refuses a static `auth = "sql"` login on
production PHI). End to end:

**1. Provision the gMSA + let the engine host retrieve its password** (domain admin, once):

```powershell
New-ADServiceAccount -Name mefor-svc -DNSHostName mefor01.corp.example.com `
  -PrincipalsAllowedToRetrieveManagedPassword "MEFOR-Hosts"   # a group the engine host is in
# On the engine host (elevated), install + verify the account:
Install-ADServiceAccount -Identity mefor-svc
Test-ADServiceAccount   -Identity mefor-svc      # must return True (the installer runs this too)
```

**2. Install the service under the gMSA** — `install-service.ps1` runs the gMSA preflight and grants
"Log on as a service" automatically; the service's run-as account (`ObjectName`) is the gMSA with a
trailing `$` and **no password**:

```powershell
.\scripts\service\install-service.ps1 -Environment prod -Config D:\hl7\config `
  -ServiceConfig D:\hl7\messagefoundry.toml `
  -ServiceAccount "CORP\mefor-svc$"          # gMSA — passwordless; preflight + SeServiceLogonRight auto
```

**3. Grant the gMSA a runtime login: row access only** (DBA, on the SQL Server). The engine runs no
schema DDL under `[store].schema_management = "external"`, the server-DB default, so the gMSA needs
row read and write on the MessageFoundry database and nothing else:

```sql
CREATE LOGIN [CORP\mefor-svc$] FROM WINDOWS;               -- the gMSA's Windows identity ($ suffix)
USE [MessageFoundry];
CREATE USER [CORP\mefor-svc$] FOR LOGIN [CORP\mefor-svc$];
-- Runtime least privilege: row CRUD only. NOT db_ddladmin, and never sysadmin/db_owner.
ALTER ROLE db_datareader  ADD MEMBER [CORP\mefor-svc$];
ALTER ROLE db_datawriter  ADD MEMBER [CORP\mefor-svc$];
```

`db_datawriter` grants `UPDATE` and `DELETE` on every table, `audit_log` included. Step 4 ends by
taking those two back on the audit tables.

**4. Provision the schema as a separate, DDL-capable principal** (DBA). Run this before the first
start, and again before the first start of any upgrade whose schema moved. Run it with the engines
stopped. A schema that is already current is a no-op.

The provisioning principal is a DBA login, never the gMSA. It needs `db_ddladmin` **plus**
`db_datareader` and `db_datawriter` on the MessageFoundry database: the batch writes the
`schema_meta` marker and runs data migrations, which `db_ddladmin` alone cannot do. Its default schema
must be the gMSA's (`dbo` unless you changed it), because the batch creates every table unqualified.
If it also holds `ALTER` on the database, the command turns on `READ_COMMITTED_SNAPSHOT` and
`ALLOW_SNAPSHOT_ISOLATION` too. That `ALTER` uses `WITH ROLLBACK IMMEDIATE`, which ends other
sessions' open transactions, hence the stopped engines. If it cannot, the command prints the exact
statements for a DBA to run by hand (§2), and **exits 3** when `READ_COMMITTED_SNAPSHOT` is one of
them, because the pooled claim mode will not start without it. CI provisions as `sa`, so this narrower
set is the prescription for the same batch, not a measured minimum.

```powershell
# As the DBA's own Windows account: auth = "integrated" connects as whoever runs the command.
messagefoundry store provision-schema --service-config <instance dir>\messagefoundry.toml
# With a SQL login instead: put its password in MEFOR_STORE_PASSWORD first, then add
#   --username <provisioning login>
```

Then make the audit table append-only for the gMSA (owner ruling R16, amended 2026-10-01). The
engine only ever inserts audit rows, so the gMSA needs `INSERT` and `SELECT` there and nothing
more. Run this once, after the first `provision-schema` has created the tables. Replace `dbo` if
the tables live in another schema.

```sql
USE [MessageFoundry];
DENY UPDATE, DELETE ON dbo.audit_log TO [CORP\mefor-svc$];
```

Without the `DENY`, on a first deployment the engine's own login could rewrite or delete audit rows.
So the startup probe (§1.3) names each right the `DENY` would remove, and the start refuses under the
shipped `enforce` dial. Everything the engine writes to the audit chain is an inserted row: the
genesis row at the first start, every audit entry, and the range row a key rotation adds. So
`serve` and `rotate-key` both run as the gMSA under this `DENY`.

**CORRECTED 2026-10-01:** this step also denied `UPDATE` and `DELETE` on `dbo.audit_chain_meta`,
and named a `rekey-audit` command. That table and that command are removed: the chain's own first
row now names its key ([ADR 0193](adr/0193-audit-chain-key-ranges-survive-a-store-key-rotation.md),
amended). A database provisioned before that change must be rebuilt, because no earlier
`audit_log` layout is converted.

Until `provision-schema` has run, `serve` **refuses to start**. The error names the database and the command.
It runs no schema DDL of its own, so a refused start leaves the database exactly as it found it.
The refusal names the gMSA's default schema, and `provision-schema` prints the schema it built in.
The gMSA resolves unqualified names in its default schema and then in `dbo`, so a built-in schema
that is neither one means the provisioning principal had another default schema. A gMSA outside
`db_datareader` cannot see the marker at all, and the refusal says so.

**5. The engine `[store]` block** — integrated auth, encrypted, verifying the DB cert against the
Windows machine trust store (§5); **no secret in the file or env**:

```toml
[store]
backend = "sqlserver"
server = "sql01.corp.example.com"
database = "MessageFoundry"
auth = "integrated"                # Trusted_Connection=yes — the gMSA's identity authenticates
encrypt = true                     # default; TLS to the DB
trust_server_certificate = false   # default; verify the DB cert (import its CA into the machine stores, §5.2)
require_managed_identity = true    # refuse a static SQL login on production PHI (ASVS 13.2.1)
# schema_management = "external"   # the server-DB default; step 4 owns the DDL (BACKLOG #305)
```

**6. Check the gMSA's grant before the first start** (after steps 3 to 5, and again after any grant
change). `messagefoundry check-privileges` runs the startup probe (§1.3) once and changes nothing. It
opens one connection, reads the login's roles and permissions, and reports the store and the other
backend hops.

Under `auth = "integrated"` it connects as the Windows account that runs it. So run it **as the
gMSA**, for example from a one-off scheduled task whose principal is `CORP\mefor-svc$`. Run as your
own account, it measures your grant rather than the engine's.

```powershell
# In a one-off scheduled task running as CORP\mefor-svc$, with output redirected to a file:
messagefoundry check-privileges --service-config <instance dir>\messagefoundry.toml
```

- It **exits 0** when the probe sees no grant beyond `db_datareader` + `db_datawriter`, with the
  audit table's `UPDATE` and `DELETE` denied. It does not check that those two roles are present, or
  that no `db_deny*` role takes them away. Confirm those by hand; a missing grant may surface only
  when the engine first touches the table it covers.
- It **exits 3** when the probe sees a grant beyond that set. Under the `external` default the gMSA
  must never hold `db_ddladmin`, `db_owner` or `sysadmin`, and each one it holds is named. So is
  `UPDATE`, `DELETE`, `ALTER`, `CONTROL` or `TAKE OWNERSHIP` on `audit_log`,
  and an `UPDATE` granted on one column, which outranks the table-level `DENY`. So is
  `VIEW DEFINITION` reaching its default schema or `dbo` by any route, at least a grant on the
  schema, the database or the server, schema ownership, or a role or group membership. A named
  role or `CONTROL` grant hides the lines for rights it carries, which the gMSA must never hold
  either: at least `db_owner`, `sysadmin`, database `CONTROL` or `CONTROL SERVER` hides the
  schema-DDL, `audit_log` and `VIEW DEFINITION` lines, `db_securityadmin` the `VIEW DEFINITION`
  line, and `db_ddladmin` the schema-DDL lines and `ALTER` on `audit_log`. The output can also
  list grants it could not read. Remove each grant it names and run the check again; once nothing
  over-granted is left, a grant it still could not read makes it exit 4.
- It **exits 4** when the probe could not read the login, for example on a failed connection, or
  when a permission read came back NULL, or as a value that is not 0 or 1, and nothing it did read
  is over-granted. That is not a clean result. A read over-grant beside such a read exits 3.
- It exits 1 when the service settings do not load.

It also probes each Vault token the engine uses and the AD bind account, when they are
configured. A Vault token that holds more than the engine needs, or an AD bind account in an
administrative group, makes it exit 3. A Vault or AD probe that cannot run makes it exit 4. An AD
finding is reported only and never stops a start. `serve` probes each Vault token too, at every
start: under `enforcement = enforce` a token holding a grant in the refusing class
([SECURITY.md](SECURITY.md#each-backend-hops-least-privilege-the-engine-probes-the-store-vault-and-ldap)
lists it) refuses the start, and at least the warning-class grants and a probe stopped by a network
failure, a timeout or a 403 only warn
([ADR 0216](adr/0216-the-gravest-vault-token-grants-refuse-start-under-enforce-with-an-audited-opt-out.md)).
The `serve:` line says which applies.

**Do not copy the Vault token or the AD bind password into the scheduled task.** That task usually
lacks them, so in it the Vault and AD hops read as not observed and the command exits 4 even for a
clean login. Run it with `--json` and read the `store` hop's `state` for this step. Run the full
check where the service's environment already exists. The `SECURITY.md` section linked below
says which fallbacks the check refuses. It also gives the AD lockout cost of each run. SMTP and the identity provider are
printed with the identity the engine presents and the least grant each needs, marked **not probed**.
Confirm those by hand; they never change the exit code. The full per-hop table is in
[`SECURITY.md`](SECURITY.md) §*Each backend hop's least privilege; the engine probes the store,
Vault and LDAP*.

> **Why the `$`:** a gMSA authenticates as a *computer-class* principal, so its SQL login name carries the
> trailing `$` (`CORP\mefor-svc$`) — the same name the service's `ObjectName` uses.
>
> **Why two principals, and never `db_owner` / `sysadmin` for either.** The schema batch issues
> at least `CREATE TABLE` / `CREATE INDEX` / `ALTER TABLE ... ADD` / `DROP INDEX` / `DROP TABLE`,
> which is `db_ddladmin`. Steady state needs row access: `SELECT` (`db_datareader`) and `INSERT` /
> `UPDATE` / `DELETE` / `MERGE` (`db_datawriter`). It also creates `#temp` tables, which any login may.
> Splitting them means the login that serves traffic every day cannot change the store's schema. The
> cluster coordinator's tables ride the same batch, so a clustered node needs no DDL either.
>
> | Principal | Grant | When it is used |
> |---|---|---|
> | Runtime (the gMSA) | `db_datareader` + `db_datawriter`, with `UPDATE` and `DELETE` denied on `audit_log` | every start, all day |
> | Provisioning (a DBA login) | `db_ddladmin` + `db_datareader` + `db_datawriter`, plus `ALTER` on the database for the two options | step 4 only |
>
> **Under `[store].key_provider = "host"`, the login `provision-admin` connects as also needs
> `VIEW DEFINITION` on the store's schema.** Before it mints a store key, `provision-admin` reads the
> catalog to show that the database holds no store yet, and SQL Server lists a table in `sys.tables`
> and `sys.objects` only to a login that may see its metadata. On a database with no store yet it
> asks this of the login's default schema and of `dbo`, the schemas a store's tables resolve
> through, so grant it on both where they differ. `SELECT`, which `db_datareader` grants on the database,
> is not enough: under it alone a table-level `DENY` of `SELECT` hides that table. Without the grant
> the mint is refused and the refusal names it. Grant it on the schema that holds `schema_meta` to
> the login that runs `provision-admin`, for example
> `GRANT VIEW DEFINITION ON SCHEMA::[dbo] TO [CORP\some-operator];` when that schema is `dbo`.
> Under `auth = "integrated"` that login is the Windows account that runs the command, which is
> not the gMSA unless the command runs as it. Where that login is the runtime login (`auth = "sql"`),
> revoke the grant once the mint is done; §1.3 says when the startup probe reports it as excess.
>
> **`[store].schema_management = "auto"` puts the DDL back on the runtime login.** The engine then
> builds and upgrades its own schema at open, and the gMSA also needs `db_ddladmin` as a standing
> grant. That is the one supported reason to grant it to the runtime login. The startup probe (§1.3)
> reports `db_ddladmin` as excess under `external` and expects it under `auto`, and
> `security_loosenings()` names `auto` on a server database as a deviation.
>
> **Why §2's RCSI pre-enable is a prerequisite, never a tuning knob.** Neither the runtime login nor
> a `db_ddladmin`-only provisioning login can `ALTER DATABASE`. The store **refuses to open** while
> RCSI is off, in every claim mode (BACKLOG #1628: under locking READ COMMITTED concurrent finalizers
> deadlock). A denied `ALLOW_SNAPSHOT_ISOLATION` is only a warning. So either give the provisioning principal `ALTER` on the database, or have a DBA
> run the RCSI and `ALLOW_SNAPSHOT_ISOLATION` statements once. That is the price of the reduced role,
> and it is never a reason to grant a higher one.
>
> **`EXECUTE` is not in the runtime set by default.** The only **user** stored procedures the engine
> calls are the two lane-family claim procs, and only when `[store].fifo_claim_proc = true` — SQL
> Server only, default `false` ([`CONFIGURATION.md`](CONFIGURATION.md) `[store]`). (`sp_getapplock`,
> used on every finalize and at schema init, is a **system** procedure `public` can already execute —
> no grant.) Their *creation* rides the schema batch, so step 4 deploys them, in the provisioning
> login's default schema, where the batch creates the tables; it needs `CREATE PROCEDURE` and
> `ALTER` on that schema. It is permission-guarded and self-no-ops when the provisioning principal
> cannot take it, or when the `queue` table does not resolve to that same schema for it. **The
> procs live in the store's schema:** the schema of the `queue` table, wherever the batch first
> created it. A login whose default schema is not that one deploys no procs at all. The startup
> gate looks for them in the schema of the `queue` table the runtime login resolves, and the claim
> calls them there. If you enable the
> flag, grant the runtime login `EXECUTE` and `VIEW DEFINITION` on both procs the engine calls
> (`mefor_claim_fifo_heads_cid_v2` and `_dst_v2`, in the store's schema). Each new proc version
> needs its own grant; a grant made on `_v1` does not cover `_v2`. Without
> `VIEW DEFINITION` the startup gate cannot read the bodies it verifies and degrades to the shipped
> batch.

### 1.2 PostgreSQL — the least-privilege role

The SQL Server set in §1.1 does **not** transfer: Postgres has no fixed **database** roles, the schema
uses `BIGSERIAL` sequences rather than `IDENTITY`, and there is no stored-procedure path
(`fifo_claim_proc` is SQL Server only). The Postgres equivalent is a role with **no attributes**, plus
object grants. The two supported postures follow `[store].schema_management`:

**Posture B — `external`, the server-DB default: a provisioning role owns the schema, and the engine
role holds only row CRUD** (the analogue of §1.1's two principals):

```sql
-- The provisioning role. It owns the schema and every object provision-schema creates in it.
CREATE ROLE mefor_owner LOGIN PASSWORD :'owner_pw';  -- NOSUPERUSER NOCREATEDB NOCREATEROLE are the defaults
GRANT CONNECT ON DATABASE messagefoundry TO mefor_owner;
CREATE SCHEMA mefor AUTHORIZATION mefor_owner;
-- The runtime role: USAGE on the schema and row grants, never CREATE.
CREATE ROLE mefor LOGIN PASSWORD :'pw';
GRANT CONNECT ON DATABASE messagefoundry TO mefor;
GRANT USAGE ON SCHEMA mefor TO mefor;                                  -- USAGE, not CREATE
-- Objects the provisioning role creates later carry the runtime grants automatically.
ALTER DEFAULT PRIVILEGES FOR ROLE mefor_owner IN SCHEMA mefor
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO mefor;
ALTER DEFAULT PRIVILEGES FOR ROLE mefor_owner IN SCHEMA mefor
  GRANT USAGE, SELECT ON SEQUENCES TO mefor;                           -- the BIGSERIAL sequences
-- then set [store].db_schema = "mefor" so the pool's search_path lands there
```

Then provision the schema as `mefor_owner`, before the first start and again before the first start
of any upgrade whose schema moved. Put that role's password in `MEFOR_STORE_PASSWORD` first:

```powershell
messagefoundry store provision-schema --service-config <instance dir>\messagefoundry.toml --username mefor_owner
```

Then make the audit table append-only for the engine role (owner ruling R16, amended 2026-10-01). The default
privileges above granted it `UPDATE` and `DELETE` on every table, `audit_log` included, and the
engine only ever inserts audit rows. Run this once, as `mefor_owner`, after the first
`provision-schema` has created the tables:

```sql
REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER ON mefor.audit_log FROM mefor;
```

Without the `REVOKE`, on a first deployment the engine's own role could rewrite, delete or truncate
audit rows. `TRIGGER` is not in the default privileges, but a role holding it could attach a
trigger that rewrites each row as it goes in. So the startup probe (§1.3) names each of those four
rights, from any role the engine role may assume, and the start refuses under the shipped `enforce`
dial. A later `provision-schema` does not re-create that table,
so the `REVOKE` stays. Everything the engine writes to the audit chain is an inserted row, the
genesis row and a key rotation's range row included, so `serve` and `rotate-key` both run as
`mefor` under this `REVOKE`. **CORRECTED 2026-10-01:** this statement also named
`mefor.audit_chain_meta`, and the paragraph named a `rekey-audit` command. Both are removed (see
the note in §1.1).

> **`provision-schema` is what makes posture B work.** It writes the `schema_meta` marker, and the
> engine role only ever reads it. Hand-creating the tables is not enough: without a current marker
> the engine refuses to start, by design, and names this command. If the tables already existed
> before the default privileges above, also run `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES
> IN SCHEMA mefor TO mefor;` and `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA mefor TO mefor;`,
> then the `REVOKE` above.
>
> **Posture A cannot make the audit tables append-only.** Under `auto` the engine role owns them,
> and an owner can grant itself any right back. So the probe does not count those rights there, and
> the audit chain's hash links and off-box copy are what detect a rewrite.

**Posture A — `auto`: the engine role owns its own schema** and bootstraps and upgrades it at open
(§2). Set `[store].schema_management = "auto"`. It is simpler, and it leaves the runtime role with
standing DDL rights, so the startup probe expects them and `security_loosenings()` names the choice:

```sql
CREATE ROLE mefor LOGIN PASSWORD :'pw';          -- NOSUPERUSER NOCREATEDB NOCREATEROLE are the defaults
GRANT CONNECT ON DATABASE messagefoundry TO mefor;
CREATE SCHEMA mefor AUTHORIZATION mefor;         -- run by a DBA; the role owns only this schema
-- then set [store].db_schema = "mefor" so the pool's search_path lands there
```

> **Why nothing wider, derived from the store rather than asserted.** The Postgres store issues
> `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` inside its own schema, then only
> `SELECT` / `INSERT` / `UPDATE` / `DELETE`. Its concurrency primitives are `pg_advisory_xact_lock`
> and `SET LOCAL statement_timeout`, both available to any role. It installs no extension, creates no
> function, and never uses `LISTEN`/`NOTIFY` or `COPY`.
>
> **Never `SUPERUSER`** for either role, and never `CREATEROLE` / `CREATEDB` / `REPLICATION` / `BYPASSRLS`. Do **not**
> make the engine role the **owner of the database** — ownership carries `CREATE` on the database and
> the right to drop it, neither of which the engine uses. Do not grant `pg_read_all_data`,
> `pg_write_all_data`, `pg_read_server_files`, `pg_write_server_files`, `pg_execute_server_program`,
> `pg_signal_backend`, `pg_checkpoint`, `pg_maintain` or `pg_create_subscription`, nor a managed-cloud
> umbrella role (`rds_superuser`, `cloudsqlsuperuser`, `azure_pg_admin`).
>
> **No managed identity.** Postgres has no managed-identity auth mode, so `[store].auth` is a static
> role+password (supply it as `MEFOR_STORE_PASSWORD`, never in the settings file; under a Windows
> service, as the secrets-directory file of that name, never in the service's NSSM list;
> [`SERVICE.md`](SERVICE.md#start--stop--status) says why, and when `serve` and `supervise`
> refuse to start with it there) and
> `[store].require_managed_identity` is unsatisfiable on this backend — see
> [`CONFIGURATION.md`](CONFIGURATION.md). `[store].require_least_privilege` is the orthogonal control
> and **does** apply here (§1.3).

### 1.3 The startup privilege preflight, and when it refuses

The grants in §1.1 and §1.2 used to be prescriptions the engine could not check. They are now
**observed at every start**, before any listener binds:

| Backend | What the probe reads | On SQLite |
|---|---|---|
| SQL Server | fixed **server**-role and **database**-role membership by name (`IS_SRVROLEMEMBER` / `IS_ROLEMEMBER` — authoritative and independent of catalog visibility), plus `CONTROL SERVER` / database `CONTROL`, plus any user-defined database role the catalog exposes. Under `schema_management = "external"` (the default) `db_ddladmin` counts as excess, and so do `VIEW DEFINITION` on the login's default schema or on `dbo`, and `UPDATE` (on the table or any one column), `DELETE`, `ALTER`, `CONTROL` or `TAKE OWNERSHIP` on `audit_log`; under `auto` `db_ddladmin` is prescribed, and neither the audit-table rights nor `VIEW DEFINITION` is counted | n/a |
| PostgreSQL | every role the principal may assume and the **attributes** each carries (`SUPERUSER`, `CREATEROLE`, `CREATEDB`, `REPLICATION`, `BYPASSRLS`), plus database ownership and `CREATE` on the database. Under `external` it also counts `CREATE` on the store's schema, ownership of objects in it, and `UPDATE` (on the table or any one column), `DELETE`, `TRUNCATE` or `TRIGGER` on `audit_log` held by any role it may assume, as excess; under `auto` the first two are prescribed and the audit-table rights are not counted | n/a |
| SQLite | — | reported **not applicable**: a local file has no server principal; access is the filesystem ACL on the `.db` and its `-wal`/`-shm` sidecars |

- **Every start reports what it saw.** Every start logs what was observed, writes a
  `store_privilege_preflight` audit row, and — when the principal holds more than the documented set —
  names each extra grant in `security_loosenings()` and in `GET /security/posture`. It also fires a
  `store_privilege_warning` alert, on an over-grant and on an unobservable probe alike. An alert rule
  can route it like any other event type ([`CONFIGURATION.md`](CONFIGURATION.md) `[alerts]`).
- **Run the same probe before a start** with `messagefoundry check-privileges` (§1.1 step 6). It
  connects once, reads the principal and changes nothing, so a DBA can check a grant change without
  restarting the engine.
- **An over-granted login refuses to start under the shipped `enforce` dial**
  ([ADR 0199](../docs/adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md), owner ruling 2026-09-27). Reduce the grant to the one above. To accept
  it instead, set `[security].allow_over_granted_store_principal = true`: the start goes ahead, a
  WARNING line starting `AUDIT:` names the switch, the `store_privilege_preflight` audit row carries
  `over_grant_accepted: true`, and `security_loosenings()` names it. The warning and the alert still
  fire. Under `[security].enforcement = warn` an over-grant only warns, as every ADR 0148 serve gate
  does. The key is that dial, not the deployment tier.
- **It does not fail open.** If the probe cannot run — permission denied, a driver error, a backend
  with no probe — the status is `unobservable`, which is reported as its own loud condition and is
  **never** rendered as a clean result. By owner choice it only **warns** by default.
- **`[store].require_least_privilege = true` is the stricter setting.** It also refuses on an
  unobservable probe, because a declared refusal that passed a principal it could not read would be a
  control in name only. It outranks the opt-out: with both set, an over-grant still refuses.

> **Two things it reports that a site may not expect, both by construction.** On SQL Server, a
> **user-defined database role** is named as excess even when it wraps exactly the prescribed
> ones: the probe reads *membership*, not a role's contents, and it cannot expand a site role without
> catalog permission it deliberately does not depend on. Grant the fixed roles directly, or
> accept the entry. On PostgreSQL, a role **attribute** is reported when it sits on any role the
> principal may assume, not only on the principal itself — attributes are never inherited, but a
> member may `SET ROLE` to the holder and exercise them, so the wrapper is named alongside the
> attribute (`CREATEROLE via role site_ops`). Neither is a false positive; both are grants beyond what
> §1.1/§1.2 prescribe.

---

## 2. Schema bootstrap & evolution

Who runs the schema DDL is `[store].schema_management` (BACKLOG #305). The two modes differ only in
**which principal** runs the same DDL batch:

| Mode | Who runs the DDL | What `serve` does at open |
|---|---|---|
| `external` — the **server-DB default** | a DBA, as a DDL-capable principal, with `messagefoundry store provision-schema` | reads the `schema_meta` marker and **refuses to start** if it does not match this build. It runs no schema DDL. |
| `auto` | the engine's own runtime login | builds or upgrades the schema itself, so that login needs standing DDL rights |

SQLite is always `auto`: a local file has no server principal to split.

1. **Create the database.** The engine never runs `CREATE DATABASE`.
2. **Grant the two principals** (§1.1 for SQL Server, §1.2 for PostgreSQL).
3. **Run `messagefoundry store provision-schema`** as the provisioning principal, with the engines
   stopped. It prints `store schema applied` on a fresh database and `store schema already current`
   on a re-run, with the schema it built in. It exits 3 if `READ_COMMITTED_SNAPSHOT` is still off.
4. **Start the engine** as the runtime login.
5. **On every upgrade, repeat step 3 before the first start of the new build.** If the schema did not
   move, step 3 is a no-op. If it did and step 3 was skipped, `serve` refuses to start and names the
   command.

- **Schema-evolution policy:** schema changes are **idempotent additive DDL** (new columns/indexes
  added if missing; nothing destructive). Because v0.1 is greenfield-only, there is no cross-version
  data backfill to plan.
- **Steady state issues no DDL at all, in either mode.** Both server backends stamp a content hash of
  the shipped DDL batch into a one-row `schema_meta` table; when it matches at open, the batch and its
  serializing lock are skipped entirely ([ADR 0064](adr/0064-schema-init-fastpath.md)). So the batch
  runs only against a virgin database and on the **first start of a build whose schema moved**. Under
  `auto` a login without DDL rights **fails that open**; under `external` the open never tries.
- **SQL Server specifics:** `provision-schema` turns on RCSI (`READ_COMMITTED_SNAPSHOT`) and
  `ALLOW_SNAPSHOT_ISOLATION` when its principal holds `ALTER` on the database, and warns with the
  exact statement when it does not; it exits 3 if RCSI is still off. Under `external`, `serve` never
  issues either `ALTER DATABASE`: it reads the state. Under `auto` it tries the `ALTER` at open. In
  **either** mode the open **fails** while RCSI is off, naming the statement for a DBA (BACKLOG
  #1628); an `ALLOW_SNAPSHOT_ISOLATION` that is off only warns. So pre-enable RCSI if your policy
  keeps `ALTER` on the database from both logins; with the §1.1 runtime login this is **not
  conditional**, because that login cannot `ALTER DATABASE`. The runtime login's grants are in
  §1.1, the audit-table `DENY` of step 4 included, and never `db_owner` or `sysadmin`.

> **The PostgreSQL role grants are now answered in §1.2** — the two supported postures, why nothing
> wider, and why posture B needs `provision-schema`. The SQL Server set (§1.1) never transferred and does not
> now: Postgres has no equivalent of SQL Server's fixed **database** roles
> (`db_datareader`/`db_datawriter`/`db_ddladmin`), the schema uses `BIGSERIAL` sequences rather than
> `IDENTITY`, and there is no stored-procedure path (`fifo_claim_proc` is SQL Server only), which is
> why §1.2 answers it as a role-attribute / schema-ownership question instead.

---

## 3. Pool sizing

The default `[store].pool_size` is **40** (server-DB only; a no-op on the SQLite default, which uses a fixed
read pool + single writer). Raised from 5 in [ADR 0062](adr/0062-default-store-pool-size.md): the
connection-scale study found the pool is an **inverted-U** — it helps up to ~40 per engine, and
**over-provisioning is catastrophic** (past ~40 the extra connections thrash one shared instance — WRITELOG +
finalizer applocks — and ACK latency explodes 30–90×). 40 is the measured **optimum**, not a floor: **do not
set it higher to chase connection count** (that path is refuted — scale is *sharding*, not a bigger pool).
Tunable via `[store].pool_size` / `MEFOR_STORE_POOL_SIZE`; re-measure for a materially different deployment
shape (transform cost, message size, disk, SQL-box sizing).

- **Single node:** `[store].pool_size ≥ 3` recommended. Each stage handoff is a committed round-trip and
  the per-stage workers (router, transform, per-outbound delivery) run concurrently against the pool — a
  pool of 1 serializes them against intake.
- **Clustered (active-passive):** `pool_size ≥ 2` is **required** (a cross-section validator refuses a
  smaller pool when `[cluster].enabled`), `≥ 3` recommended — a clustered node also drives the
  membership / lease-renewal maintenance loop against the pool.
- **Connection-budget ceiling (important on a shared server DB):** `pool_size` is **per engine**. Every
  Postgres/SQL Server engine that shares the store — multi-process shards (all connect to the *same*
  database) and the active-passive standby's warm pool — counts against one server limit. So budget
  **peak connections ≈ engines × `pool_size`** (+ the standby's `warm_pool_target`) and keep it well under
  the DB server's `max_connections` (**Postgres default ~100**; SQL Server is bounded by sessions/memory).
  At the default `pool_size = 40`, ~2 co-located engines already reach ~100 — **a config that connected at
  5 can fail to connect at 40.** Co-locating several server-DB engines (a sharded fan-out)? **Raise
  `max_connections`, or front the DB with a connection pooler (PgBouncer)** (SQL Server is not an option for engine shards: more than one is refused at start over it, [CONFIGURATION.md](CONFIGURATION.md#transform-state--cross-message-correlation-adr-0005));
  or size `pool_size` **down**. **Do NOT give each shard its own database/server** — that is a split store,
  which is disallowed ([ADR 0063](adr/0063-no-split-store-unified-store-for-sharding.md)); one unified store
  scales *vertically* (faster box/disk) + *cheaper-per-message*, never by fragmenting. Also budget the startup
  warm burst (~20 pre-opened/engine at the default; set `warm_pool_target` or `warm_pool = false` on a
  connection-/license-constrained site).
- **Commit-depth at high interface counts (`fifo_claim_batch`):** the pool is not the only per-engine wall —
  above ~48 inbound interfaces an engine becomes bound by *commits per message* on the shared store (WRITELOG
  + the per-message finalizer applock), which a bigger pool **cannot** fix. For a **high-interface-count,
  commit-bound** server-DB engine, set **`[store].fifo_claim_batch = 8`** (range 8–16, [ADR 0058](adr/0058-batch-claim-fifo-prefix.md)):
  the INGRESS/ROUTED FIFO claim then takes the contiguous due head-prefix in one commit instead of one-per-row,
  amortizing the claim commit toward `1/N` on backlogged lanes. It **preserves strict per-lane FIFO (#285) +
  at-least-once**, is **byte-identical at `1` (the default)** and on caught-up (low-backlog) lanes, and never
  batches the outbound/delivery claim. Size it against worst-case message size (N decrypted bodies are resident
  per lane between the claim and its N handoffs). This — not the pool — is the *raise-interfaces-per-engine*
  lever.

---

## 4. High availability (active-passive)

Engine HA in v0.1 is **active-passive**: exactly one node (the leader) binds listeners and processes the
graph; a standby stays warm and takes over on failure. Full design + operations: [`CLUSTERING.md`](CLUSTERING.md).

- **Engine tier (MessageFoundry):** set `[cluster].enabled` on a server-DB store. Leadership is a
  **self-fencing lease** in the shared DB (DB-clock TTL + a no-DB fence watchdog); only the leader
  processes, so there is no split-brain double-processing. `GET /cluster/status` + `/cluster/nodes`
  expose role/lease/roster.
- **DB tier:** database HA — PostgreSQL replication / SQL Server **Always On** — is **delegated to your
  DB administrators**, not built by MessageFoundry. The engine cluster rides the shared store connection,
  so its availability follows the DB tier's.
- **Front it with a floating VIP / load balancer** pointed at the active node's listeners (the standby
  refuses new inbound work until it is promoted). Inbound TLS posture per [`DEPLOYMENT.md`](DEPLOYMENT.md).

> _Filled by the Gate #3 failover run:_ the measured recovery/promotion time + the
> kill-primary-mid-load characteristics (see [`benchmarks/TUNING-BASELINE.md`](benchmarks/TUNING-BASELINE.md)).

---

## 5. DB-TLS trust: import the DB CA + rotate certificates

The engine connects to the server database over TLS (`[store].encrypt = true`, the default) and
**validates the server certificate** — `[store].trust_server_certificate` stays **false**. For that
validation to succeed, the database's certificate must chain to a CA the host already trusts. With a
**private / internal CA** that means establishing trust explicitly. Disabling validation
(`TrustServerCertificate=true`) is **not** the answer — it re-opens a man-in-the-middle path to PHI.

> **Standards.** Validate the full chain to a trusted CA and check certificate expiry/rotation — NIST
> SP 800-52r2 (TLS for government/enterprise use); HIPAA **§164.312(e)(1)** (transmission security);
> CWE-295 (improper certificate validation). Never remediate a chain-build failure with
> `TrustServerCertificate=true` / `[store].trust_server_certificate = true`.

### 5.1 Where trust is anchored, per backend

| Backend | How the DB CA is trusted | Disable validation? |
|---|---|---|
| **PostgreSQL** | **Either** pin the CA by file with `[store].ssl_root_cert = <ca.pem>` (no machine-wide install — see §1), **or** import it into the Windows machine stores (§5.2). The file pin is the lighter-touch path. | Never. |
| **SQL Server (ODBC Driver 18)** | **Machine stores** (the root in `LocalMachine\Root`, any issuing CA in `LocalMachine\CA`, §5.2) are the CA-chain path — recommended for make-before-break rotation. **Or** pin the server's cert by file with `[store].ssl_root_cert = <cert>` (ODBC Driver **18.1+** `ServerCertificate`, sent with `Encrypt=strict`), a **leaf** pin that must be rotated in lockstep with the server cert (§5.3 caveat). **Never pin the self-signed certificate SQL Server generates when it has no trusted or valid one**: the `ssl_root_cert` row of [`CONFIGURATION.md`](CONFIGURATION.md) says why, and how to spot it. | Never. |

### 5.2 Import a private / internal CA into the machine stores (`LocalMachine\Root`, `LocalMachine\CA`)

The CA must go into the **machine** stores (`Cert:\LocalMachine\...`), **not** the per-user stores
(`Cert:\CurrentUser\Root`): the engine runs as a **service principal** — LocalSystem, a gMSA, or a
dedicated service account — which only reads the machine stores. A per-user import is invisible to the
service.

From an **elevated (Administrator)** PowerShell, use the helper:

```powershell
.\scripts\service\import-db-ca.ps1 -CaPath C:\certs\internal-root-ca.crt
```

This script needs PowerShell 7.1 or later (pwsh); it refuses to run under Windows PowerShell 5.1.

The helper shows every certificate in the file, and refuses the whole file, importing nothing,
unless every certificate in it passes its checks. What it checks, what it refuses and what it only
warns of are stated once, in the DESCRIPTION of the help block at the top of the script; read it
in the file.

**Where each CA goes.** This paragraph is the statement of it; other documents point here. A
self-signed root goes into `LocalMachine\Root`. Any other CA in the file, such as an issuing CA in
a `.p7b` chain, or a self-issued certificate another key signed, goes into the intermediate store
`LocalMachine\CA`. `LocalMachine\CA` is **not** a trust anchor for SChannel or ODBC Driver 18
chain building, so the SQL Server hop still checks the chain up to the root. It **is** usable as a
trust anchor by the engine's Python TLS on Windows: CPython's `ssl.create_default_context()`,
which the PostgreSQL system-trust path calls, loads the `CA` and `ROOT` system stores, and Python
3.13 and later set partial-chain verification, so a chain that reaches a certificate in
`LocalMachine\CA` validates there without its root, which is why the helper checks each CA's
chain (its help says how). With `-Confirm` you may still
decline the root and accept another CA, so give it the root of the CA you mean to trust, alone or
in that CA's own `.p7b` chain, and accept every certificate it offers.

The built-ins below do not run the helper's CA, chain and validity checks, and they put what they
are given into the store you name, so use them only for a file holding one self-signed root CA
you have checked yourself. Each line adds a trusted root to the machine store, so it refuses to
run on any host but the one you mean: put that host's name, as `[Environment]::MachineName`
prints it, in place of `<HOST>`. Run one of the two.

```powershell
# PowerShell:
if ([Environment]::MachineName -ne '<HOST>') { Write-Host "STOP     this must run on <HOST>, but this is $([Environment]::MachineName); nothing ran" } else { Import-Certificate -FilePath C:\certs\internal-root-ca.crt -CertStoreLocation Cert:\LocalMachine\Root }
# certutil equivalent:
if ([Environment]::MachineName -ne '<HOST>') { Write-Host "STOP     this must run on <HOST>, but this is $([Environment]::MachineName); nothing ran" } else { certutil -addstore -f Root C:\certs\internal-root-ca.crt }
```

Both write `LocalMachine\Root` and are idempotent (keyed on thumbprint). After import, the DB server
certificate that chains to this CA validates with `[store].trust_server_certificate = false` —
`TrustServerCertificate=true` is **never** needed.

### 5.3 CA / server-cert rotation — make-before-break (no connection outage)

Rotate **before** expiry, and overlap the old and new trust anchors so there is **no window where a
connection fails validation** (NIST SP 800-52r2: rotate certificates before expiry). The order is
*add-new-then-remove-old* on every node that connects to the DB:

**Rotating the CA (root/intermediate):**

1. **Add** the new CA alongside the old one — both trusted at once (the overlap window):
   - **SQL Server:** import the new CA with its root (§5.2) on every connecting host; §5.2 says which
     store each goes into. The old CA stays imported. Both chains now validate.
   - **PostgreSQL (file pin):** point `[store].ssl_root_cert` at a **multi-root PEM bundle** containing
     **both** the old and new CA certs (concatenate them in one PEM file), then reload. `libpq`
     accepts a server cert that chains to **either** root.
2. **Roll the DB server certificate** to one issued by the new CA (a DB-administrator action). Because
   both CAs are trusted, connections keep validating across the swap.
3. **Remove the old CA** once every host trusts the new one and the server cert has rolled:
   - **SQL Server:** delete **every** certificate the old CA's file put in the machine stores that
     the new CA's file does not also hold: its root from `LocalMachine\Root` and each of its
     issuing CAs from `LocalMachine\CA`. Removing the root alone is not enough. An old issuing CA
     left in `LocalMachine\CA` stays a trust anchor for the engine's Python TLS (§5.2, "Where each
     CA goes"), so a server certificate it issued would still validate there. **Keep** any
     certificate the new file also holds, such as the shared root when only the issuing CA
     rotated: removing it breaks the new chain, which is the outage this order exists to avoid.
     Keep too any certificate something else on the host still relies on, such as a root another
     DB's CA file shares or one a Group Policy deploys: the helper does not record what it added,
     so an old file's root may have been in the store before it.
     The helper prints each certificate's thumbprint; run it with `-WhatIf` on the old file and on
     the new one, and take the old file's thumbprints that the new file's listing does not show.
     For a file the helper reads, it prints the list before it refuses the file for a CA, chain or
     validity check, so it lists them even once the old root has expired; a file it cannot read
     at all lists nothing, so find its certificates by Subject in
     `Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\CA` instead.
     Then remove them all at once. Removing a CA a host still relies on breaks that host's
     connections, so the command refuses to run on any host but the one you checked: put that
     host's name, as `[Environment]::MachineName`
     prints it, in place of `<HOST>`.

     ```powershell
     if ([Environment]::MachineName -ne '<HOST>') { Write-Host "STOP     this must run on <HOST>, but this is $([Environment]::MachineName); nothing ran" } else {
         $old = @('<old thumbprint>', '<old thumbprint>')  # every old one the new file does not hold
         Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\CA |
             Where-Object Thumbprint -in $old | Remove-Item
     }
     ```
   - **PostgreSQL:** drop the old CA from the PEM bundle and reload. Where the PostgreSQL hop uses
     the machine stores instead of a file pin, remove the old CA from them as the SQL Server step
     above says.

**Rotating only the server leaf cert** (same CA): no trust-store change is needed — the new leaf still
chains to the already-trusted CA. Just roll it before expiry. **Caveat — leaf pinning:** if you pinned
the *leaf* instead of the CA (PostgreSQL `ssl_root_cert` pointed at the server cert itself; or SQL
Server ODBC 18.1+ `ServerCertificate=<file>` leaf-pin), a leaf rotation **breaks validation** until you
update the pin in lockstep. On SQL Server that is a window in which every new store connection
is refused. On PostgreSQL, pin the **CA**, not the leaf, to keep rotations
make-before-break. The SQL Server pin is an exact match, so a CA file there matches nothing; on SQL
Server, use the machine-store CA import (§5.2) for make-before-break rotation.

> Windows-box gate: §5.2's machine-store import + §5.3's SQL Server steps run on the deployment host
> (LocalMachine store), not on hosted CI. Validate them on the target Windows box / the dogfood box.

### 5.4 Host cipher policy for the ODBC hops (operator precondition)

**The engine cannot set TLS cipher suites on its ODBC hops. The host's TLS policy decides them, and
setting that policy is the operator's job.** This step is the operator runbook precondition that owner
ruling R3 of 2026-09-28 attached to those hops (ASVS 11.3.5, BACKLOG #2379).

It applies to every hop that goes through the Microsoft ODBC Driver 18 for SQL Server. The ruling
names the first three below. The engine has at least these:

| Hop | Where it is configured |
|---|---|
| The SQL Server message store | `[store].backend = "sqlserver"` |
| The DATABASE connector (`Database(...)`, `DatabasePoll(...)`, `sqlserver` dialect) | [`CONNECTIONS.md`](CONNECTIONS.md) |
| `db_lookup` (`DatabaseLookup(...)`) | [`CONNECTIONS.md`](CONNECTIONS.md) |
| The `DatabaseRef(...)` reference sync | [`CONNECTIONS.md`](CONNECTIONS.md) |

A host that only runs a CLI command against the SQL Server store, such as
`messagefoundry store provision-schema`, opens the same kind of hop. Treat it as an engine host.

**The policy to set wherever one of these hops would run:**

1. Allow only AEAD cipher suites at TLS 1.2. An AEAD suite has `GCM`, `CCM`, or `CHACHA20` with
   `POLY1305`, in its name. A CBC suite is not AEAD.
2. Turn TLS 1.0 and TLS 1.1 off. No suite at those versions is AEAD.

TLS 1.3 suites are all AEAD, so this step asks for no TLS 1.3 change. Keep TLS 1.3 on.

AEAD-only is the floor this step asks for. The engine's own approved list is narrower, and it is
stated once, under `tls_ciphers` in [`CONFIGURATION.md`](CONFIGURATION.md). The ruling does not decide
whether this host policy must match that list. The Linux example below stays inside it. The Windows
check tests only the floor.

**Why the engine does not do this itself.** The native driver terminates TLS, so no Python-side TLS
context exists for the engine to narrow or check
([ADR 0180](adr/0180-asserting-tls-suites-on-a-library-that-exposes-no-sslcontext.md), *ODBC Driver
18*). The engine's own checks on these hops cover whether the hop is encrypted and whether the server
certificate is validated. They do not cover cipher suites, so the engine would not notice a host that
still allows a CBC suite. The owner declined a startup check that reads the host policy, so nothing in
the engine would warn about a missed step at start. `messagefoundry verify` runs the checks below when
an operator runs it; see *Both platforms: the `host.ciphers` verify row*.

**How far the statements below are proven.** The load-bearing ones carry one of three labels:

- **Measured**: run for this step on 2026-10-08, with the result stated.
- **Vendor-documented**: taken from the vendor's documentation and not run for this step.
- **Unmeasured**: neither. Treat it as a reading, not as a fact.

#### Windows: SChannel policy

On Windows the driver's TLS goes through SChannel, the operating system's TLS stack. That is the
engine's reading, recorded in [ADR 0078](adr/0078-certificate-revocation-posture.md). It is
**unmeasured** for cipher suites: nobody has captured this driver's handshake on Windows before and
after a policy change.

**1. Set the suites (vendor-documented).** Microsoft documents three supported routes in
[Manage TLS](https://learn.microsoft.com/en-us/windows-server/security/tls/manage-tls): Group Policy,
MDM and the TLS PowerShell module. It says editing the cipher-suite registry order directly is not
supported.

- Group Policy: **Computer Configuration > Administrative Templates > Network > SSL Configuration
  Settings > SSL Cipher Suite Order**. Enable it and list only AEAD suites. SChannel keeps one list
  for every TLS version, so keep the TLS 1.3 names in it. **Measured** on the host below: the TLS 1.3
  names `TLS_AES_256_GCM_SHA384` and `TLS_AES_128_GCM_SHA256` sit in the same list as the TLS 1.2
  names.
- Or PowerShell, once for each suite name that check 1 below prints:

  ```powershell
  Disable-TlsCipherSuite -Name 'TLS_RSA_WITH_AES_256_CBC_SHA'
  ```

If Group Policy already sets **SSL Cipher Suite Order** on the host, change that policy. How a local
`Disable-TlsCipherSuite` interacts with an existing policy is **unmeasured**.

**2. Turn TLS 1.0 and 1.1 off for the client role (vendor-documented).** Microsoft's
[TLS registry settings](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings)
page gives the key: a DWORD named `Enabled` with value `0` under the version's `Client` subkey. These
hops are TLS clients, so `Client` is the subkey that matters here. The command changes the whole
host's TLS clients, so it refuses to run on any host but the one you mean; put that host's name,
as `[Environment]::MachineName` prints it, in place of `<HOST>`. From an elevated PowerShell:

```powershell
if ([Environment]::MachineName -ne '<HOST>') { Write-Host "STOP     this must run on <HOST>, but this is $([Environment]::MachineName); nothing ran" } else {
    foreach ($v in 'TLS 1.0', 'TLS 1.1') {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Client"
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -Path $key -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
    }
}
```

The `Test-Path` guard matters. Without it, `New-Item -Force` would replace a key that already exists
and drop the values a hardening baseline put there. The commands in steps 1 and 2 are
**vendor-documented** only. They were not run for this step.

**3. Reboot the host (vendor-documented).** Microsoft states: "Changes to the TLS cipher suite order
take effect on the next boot." Restarting the engine service is not enough for the suite change.

**4. Check it, after the reboot.** Both checks read state and change nothing.
`messagefoundry verify --section host` runs both, with the control, as its `host.ciphers` row; see
*Both platforms: the `host.ciphers` verify row*. The commands stay here so you can run them by hand.

```powershell
# Control for check 1: the number of enabled suites. It must be above 0.
(Get-TlsCipherSuite).Name.Count

# Check 1, suites: every enabled suite that is not AEAD. A healthy host prints nothing.
(Get-TlsCipherSuite).Name | Where-Object { $_ -notmatch 'GCM|CCM|CHACHA20_POLY1305' }

# Check 2, protocols: a healthy host prints 0 twice.
foreach ($v in 'TLS 1.0', 'TLS 1.1') {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Client"
    (Get-ItemProperty -Path $key -Name Enabled -ErrorAction SilentlyContinue).Enabled
}
```

**Measured**, on one stock Windows 11 host with no policy set: the control printed `28`, check 1
printed 18 names, and check 2 printed nothing. So both checks report an unconfigured host. Their
healthy answers are **unmeasured**, because this step changed no Windows setting.

Read the control first. Check 1 prints nothing when the suite list is empty or fails to load, so its
silence means healthy only when the control is above 0.

Keep check 1 in the form shown. **Measured** on the same host, in PowerShell 7.6 and Windows PowerShell
5.1: `Get-TlsCipherSuite` piped straight into `Where-Object Name -NotMatch` did not filter by name. It
passed the whole list through. With `ForEach-Object Name` added on the end, it printed nothing on that
unconfigured host, which reads as healthy.

**What the Windows checks do not prove.**

- They read the host's stored SChannel settings. They do not read what the driver negotiated. A
  healthy answer is evidence about the driver only as far as the SChannel reading above holds.
- Before the reboot, check 1 may already print nothing while SChannel still uses the old suites. That
  is **unmeasured**, so run the checks after the reboot.
- Check 1 tests the AEAD floor only. Suites it passes can still lie outside the engine's approved
  list. That list is written in OpenSSL names, which SChannel does not accept, and this step gives no
  SChannel equivalent of it.

#### Linux: the host OpenSSL configuration binds the driver (measured)

Linux is [not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target);
this applies only to a Linux engine host outside that support, such as the container image. The
v1 platform is the Windows half above, whose cipher-suite result is **unmeasured**.

**Measured: the OpenSSL configuration decides which suites and versions the driver offers.** An
earlier reading held that the driver might use a suite list of its own. On the rig below, it did not.

The rig: Microsoft ODBC Driver 18 for SQL Server (`libmsodbcsql-18.6.so.2.1`), on Ubuntu 22.04 with OpenSSL 3.0.2,
driven through `sqlcmd`. A listener recorded the TLS ClientHello the driver sent, which is the message
where a client lists every suite and version it will accept. The listener answered the SQL Server
pre-login step, so the default `Encrypt=yes` path was recorded as well as `Encrypt=strict`. Both paths
gave the same result in every row.

| Setting, in `[system_default_sect]` of `/etc/ssl/openssl.cnf` | Suites the driver offered | Versions the driver offered |
|---|---|---|
| Stock file (`CipherString = DEFAULT:@SECLEVEL=2`) | 30, of which 16 are not AEAD | TLS 1.3, TLS 1.2 |
| The policy below | 6, all AEAD | TLS 1.3, TLS 1.2 |
| Stock suites with `MinProtocol = TLSv1.3` | 3, all TLS 1.3 | TLS 1.3 |
| Stock file, with `OPENSSL_CONF` naming a second file that holds a narrower policy | the second file's | TLS 1.3, TLS 1.2 |

The control: `openssl s_client` on the same host sent the same suites and versions as the driver in
every row. The setting was therefore live for OpenSSL itself, and the driver followed it.

**Set it (measured on Ubuntu 22.04).** In `/etc/ssl/openssl.cnf`, under `[system_default_sect]`,
replace the existing `CipherString` line with these three lines:

```ini
CipherString = ECDHE+AESGCM+AES256:ECDHE+CHACHA20:@SECLEVEL=2
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
MinProtocol = TLSv1.2
```

Replace the line, do not add a second one: OpenSSL would take the last `CipherString` in the section.
Keep the `@SECLEVEL=2` part, which the stock line carried. The `Ciphersuites` line narrows TLS 1.3 to
its 256-bit suites. The AEAD floor does not need it. Then restart the engine service, so the
driver reads the file again.

**Check it (measured).** Run these as the account the engine runs as, with the same environment.
`messagefoundry verify --section host`, run the same way, runs all three as its `host.ciphers` row;
see *Both platforms: the `host.ciphers` verify row*. By hand:

```bash
openssl ciphers -s -v | grep -c .        # every suite on offer: must be above 0
openssl ciphers -s -v | grep -v -c AEAD  # suites that are not AEAD: must be 0
grep -E '^(CipherString|Ciphersuites|MinProtocol)' /etc/ssl/openssl.cnf
```

On the rig, the stock file printed `30` then `16`, and the policy above printed `6` then `0`. Under
that policy, `openssl ciphers -s -v` listed exactly the six suites the driver then offered.

The first two lines check suites only. They do not show the minimum version. The third line prints the
policy lines from the file, and a healthy host shows one `CipherString` line and `MinProtocol = TLSv1.2`
or higher. It reads the file, not the effective setting, so it would miss an `OPENSSL_CONF` override.

The first line is the control. A host with no `openssl` command printed `0` for it on the rig, and it
would print `0` for the second line too. So a `0` on the second line means nothing unless the first
line is above `0`.

**In a container, the file inside the image is the one that binds.** The project's `runtime-sqlserver`
image (`docker/Dockerfile`) carries its own `/etc/ssl/openssl.cnf`. Editing the node's file would not
reach it. Set the policy in the image, and run the check inside the running container. This is
**unmeasured**: the rig did not use that image or its Debian base.

**Keep `OPENSSL_CONF` out of the service environment**, unless the file it names carries this policy
too. That variable replaces the system file for the driver (measured, last table row).

**What the Linux measurement does not prove.** Each of these is **unmeasured**:

- Any other driver version, OpenSSL version or distribution. Re-run the check after a driver or
  operating-system upgrade.
- RHEL-family hosts, where `update-crypto-policies` writes the system OpenSSL policy. Neither the
  set step nor the check was run there.
- A completed connection to a real SQL Server. The rig recorded what the driver offered. A server can
  only choose a suite the client offered, so a suite missing from the offer cannot be negotiated.
- The engine process itself. The rig drove the driver through `sqlcmd`, not through the engine.
- `dialect="generic"` with another vendor's ODBC driver. Which TLS stack and which rules that driver
  follows was not run, so this step does not cover it.

#### Both platforms: the `host.ciphers` verify row

`messagefoundry verify` runs the checks of this step as one row of its host section, `host.ciphers`
([`testing/VERIFY.md`](testing/VERIFY.md)). The host section runs by default, and
`--section host` runs it alone. It changes no TLS or registry setting and no file of the engine's;
what the programs it starts may still write is listed once, in
[`testing/VERIFY.md`](testing/VERIFY.md), *What writes, and what does not*. It is not part of
`messagefoundry serve`, so it never refuses or delays an engine start. Run it as the account the
engine runs as, with the same environment, after the reboot on Windows. That still matters:
`verify` reads its settings and `OPENSSL_CONF` from it, and passes the OpenSSL variables on. But
the programs it starts do not get all of it, as the manual commands run in your own shell do;
[`DANGEROUS-FUNCTIONALITY.md`](DANGEROUS-FUNCTIONALITY.md) section 4, *What each child is
handed*, states what each one gets.

**It reads the policy only where an ODBC hop on a Microsoft SQL Server driver is configured.** It needs `pyodbc`
installed in the Python that runs `verify`, found on the import path without being imported. It
then asks whether the configuration takes such a hop: a `sqlserver` store backend in the service
settings, or a deployed DATABASE connection, a `DatabaseRef` reference set or a
`DatabaseLookup` in the `--config` graph on a Microsoft SQL Server driver: every entry on the SQL
Server preset, which builds only on one, and an entry on another dialect whose `odbc_driver` is
one. A preset entry whose driver the preset refuses is no hop, since the engine never builds it. A hop found names itself in the row's evidence. The graph
is loaded only when the store is not already a hop, and loading it runs the config modules, as the
self smoke does, so `--section host` runs them too. With no hop configured the row SKIPs and names
what it read, so a host that only has `pyodbc` installed does not fail on a policy nothing of it
uses.

The answer is unknown where at least one of these holds: the graph did not load or there is no
`--config` directory; the service settings did not load; the shell that runs `verify` does not set
`MEFOR_STORE_BACKEND`; or no entry found is on a Microsoft driver, and one off the preset names
its driver by an `env()` reference or uses another vendor's driver, which may bring its own TLS. That variable overrides the service config file, and the service's own
environment may set it where your shell does not, so a file that says `sqlite` does not show the
store the service opens, which could be SQL Server. The row then still reads the policy, but
reports a FAIL or ERROR reading as MANUAL with the reading in its detail. Run `verify` with
`--config` and `--service-config` naming the deployment's own, and with `MEFOR_STORE_BACKEND` set
as the service sets it, to get a FAIL that counts. Without `--config` the answer is unknown too,
because the default, `samples/config`, is the sample graph.

It runs the commands of this step. It differs from them in at least the ways named here:

- Windows: `Get-TlsCipherSuite` through Windows PowerShell at its `System32` path, with the name
  filter of check 1 applied in Python, and the two `Enabled` values of check 2 read from the
  registry. It imports the system TLS module by its path under the Windows PowerShell folder and
  runs the `Get-TlsCipherSuite` the imported module exports, never one looked up by name. Given a path,
  `Import-Module` loads from that path and does not search the module path, which is where a
  module in the account's Documents folder would be found. That is read from the command, not
  measured: no run planted a same-named module in a Documents folder. The PowerShell it starts
  also gets a `PSModulePath` fixed to the system modules folder, and a `PATH` fixed to the system
  folders. Given that `PSModulePath`, Windows PowerShell 5.1 leaves the Documents folder off its
  module path (measured 2026-10-26). The import by path covers the folder's manifest, not every
  module that manifest names in turn: on one Windows 11 host, read 2026-10-26, `TLS\tls.psd1`
  names its root module, `Microsoft.WindowsAuthenticationProtocols.Commands`, by name alone, with
  no file of that name beside it. How PowerShell resolves that name, and whether the fixed
  `PSModulePath` bounds it, was not read. No command it runs is
  looked up by a bare name, so a program or script of that name on the `PATH`, such as a
  `Join-Path.cmd`, cannot answer either; why, and what was measured, is in the comment on
  `_SUITES_COMMAND` in `messagefoundry/verify/cipher_policy.py`.
  It silences PowerShell's
  warning and verbose streams. Any other output line that is not shaped like a suite name makes the
  row ERROR, so such a line is neither counted as a suite nor dropped. **It also reads one thing the
  manual checks do not.** Where Group Policy sets **SSL Cipher Suite Order**, it reads that list from the registry value the
  policy writes, and applies the same filter to it. Which of the two lists SChannel uses when they
  differ is **unmeasured**, so a suite that is not AEAD in either list is a FAIL. **So a host
  configured only through Group Policy may read FAIL** while its policy list is AEAD-only, if the
  local list that `Get-TlsCipherSuite` prints still holds a suite that is not AEAD. Whether that
  local list follows the policy is **unmeasured**; until it is measured, read such a FAIL against
  the policy list the row prints.
- Linux: Linux is [not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target),
  so this branch is only for a Linux host outside that support, such as the container image. It
  runs `openssl ciphers -s -v` from the `PATH`. It reads the `CipherString`, `Ciphersuites` and
  `MinProtocol` lines of the file that `openssl` loads, which is not always the file the manual
  `grep` reads. Where `OPENSSL_CONF` is set in the environment, that is the file the variable
  names, and the row reads it alone. Otherwise it is `openssl.cnf` in the `OPENSSLDIR` folder that
  `openssl version -d` prints, which the row runs as a second `openssl` start. That folder is
  fixed when `openssl` is built, so it may not be `/etc/ssl`. Then the row also reads
  `/etc/ssl/openssl.cnf`, and the worse of the two readings stands. A program named `openssl`
  earlier on the `PATH` can print any folder, so this keeps it from hiding that file's floor FAIL.
  It does not stop such a program from supplying the suite verdict, which comes from its own
  output. Nor does the file check judge what a `CipherString` line allows; it only counts them.
  One file under both names is read once. Where nothing is at `/etc/ssl/openssl.cnf`, the row
  reads the binary's file. A FAIL there stands, but a PASS reads MANUAL, because nothing checks
  the file that `openssl` named. A link there that leads to nothing reads MANUAL, and any other
  error reading it is an ERROR. It differs from the manual `grep` in at least these ways too. It reads only the section OpenSSL applies as the system default: it follows
  `openssl_conf` in the top of the file, then that section's `ssl_conf`, then that section's
  `system_default`, which is `[system_default_sect]` on the stock Ubuntu file measured above. The
  `ssl_conf` line names a module, so as in OpenSSL it may carry a suffix after its last `.`, such
  as `ssl_conf.0`. A shorter name OpenSSL may match to that module as a prefix, such as `ssl`,
  reads MANUAL. A file where that chain leads nowhere sets no policy, and reads FAIL. It matches the three names without
  regard to case, as OpenSSL does. It accepts an indented line, removes quotes around a value,
  and drops a leading byte-order mark. As in OpenSSL, a backtick quotes a value too. It drops a
  `#` comment outside quotes. It ends a line at a newline. OpenSSL can also end one at a lone
  carriage return, where that falls at the end of a block it reads, so the row refuses a lone
  carriage return (below). As in OpenSSL, only a space, a tab or a carriage return counts as space.
  Any `openssl ciphers` output line not shaped like a
  suite line makes the row ERROR, as on Windows. It does not follow at least these: an `.include`
  or `.pragma` line, a `section::name` assignment, a variable from the `ENV` section, and a NUL, a
  lone carriage return or a backslash at the end of a line. Outside a comment line, it does not
  follow any backslash or non-ASCII character either. OpenSSL reads any name that starts with
  `.include` as that line, such as `.include_x`, so the row does too. A file with any of these
  anywhere reads MANUAL. So does a file with `$` in a `CipherString` or `MinProtocol` value or in
  the section chain. A file with a line the row cannot read as OpenSSL does reads MANUAL as well.
  Such lines include at least one with no `=`, and one using a `$name` that no earlier line
  defines. With the OpenSSL 3.5.7 that Git for
  Windows ships, one such line anywhere made OpenSSL apply none of the file (measured
  2026-10-26). An `OPENSSL_CONF` that is set but empty reads MANUAL too. Where no file is at the
  path read, OpenSSL applies no policy, so the row reads FAIL. A PASS still rests on
  this reading matching OpenSSL's for every construct the file uses. RHEL-family hosts, which set
  the policy through `update-crypto-policies` and an included file, are outside what this row was
  written and measured for. On a stock one, expect MANUAL, because its file pulls the policy in
  through `.include`. That is **unmeasured**.

| Status | When |
|---|---|
| PASS | The control is above 0 and every enabled suite is AEAD. On Windows, both `Enabled` values read `0`, and every suite in a Group Policy suite order is AEAD. On Linux, the system-default section holds one `CipherString` line and its last `MinProtocol` is `TLSv1.2` or `TLSv1.3`. |
| FAIL | Any of those does not hold. The row names the suites that are not AEAD. An `Enabled` value that is not set fails too, as on the stock host measured above. On Linux, no OpenSSL file at the path read fails too, because OpenSSL then applies no policy. |
| ERROR | A reading was attempted and gave no usable answer. At least these: a command ran and failed or timed out; the system TLS module is there but did not import; PowerShell or `openssl` printed a line, or the Group Policy order held an entry, that is not a suite; `openssl version -d` printed other than one `OPENSSLDIR` line; a suite list, enabled or Group Policy, read empty; a registry value could not be read or held the wrong type; the OpenSSL file could not be read. An empty list is a control of 0, so it never reads as healthy. |
| MANUAL | The row cannot take the reading here. At least these: no Windows PowerShell, no system TLS module folder or no `Get-TlsCipherSuite` cmdlet in it, no `openssl`, an empty `OPENSSL_CONF`, or an OpenSSL file that uses what the row does not follow or holds a line it cannot read (above). Run the commands above by hand. Also a FAIL or ERROR reading on a host whose configuration could not be read, so whether it takes an ODBC hop is not known (above). |
| SKIP | `pyodbc` is not installed in the Python that runs `verify`, so no ODBC hop can run from it. Or the configuration takes no ODBC hop. Or the host is neither Windows nor Linux. |

When readings disagree, the row takes the worst: FAIL, then ERROR, then MANUAL, then PASS. So a
broken reading never hides a finding. A FAIL or an ERROR makes `verify` exit 1, like any other FAIL
or ERROR row. Apart
from the differences above, it reads what the commands above read, so the limits listed under each
platform hold for it too.

**Measured** on 2026-10-17, on a stock Windows 11 host with no policy set, calling the row's reading
directly because that host has no `pyodbc`, with the TLS module imported by its path as above: 18 of 28 suites not AEAD and both `Enabled` values unset,
so FAIL. The manual Windows checks on the same host printed `28`, 18 names, and nothing. Its healthy
reading is **unmeasured** on a real host; the tests cover it with the probes stubbed. The Linux branch
is **unmeasured** on Linux.

#### Both platforms: what to expect afterwards

- The policy is host-wide. It would narrow every other program on the host that uses the same TLS
  stack, so apply it in a change window and test those programs too. On Linux that can include the
  engine's own TLS hops, where its Python uses the host OpenSSL. The `Ciphersuites` line would then
  take `TLS_AES_128_GCM_SHA256` away from those hops as well.
- Connect once after the change. If the database server shares no AEAD suite with the host, the
  connection would fail at the TLS handshake. Fix the server's suite list. Do not widen the host policy.
- This step is a precondition, not a control the engine enforces. Re-check it after operating-system
  upgrades, Group Policy changes and driver upgrades.

---

## 6. Pre-flight checklist

- [ ] `[store].backend` set to `postgres`/`sqlserver`; connection + auth via `MEFOR_*` env.
- [ ] `[store].encrypt = true` for any PHI deployment. CHANGED 2026-11-14 (vault BACKLOG #3533 item 2): the engine refuses `encrypt = false` at every posture, and `MEFOR_ALLOW_INSECURE_TLS` does not lift it, so this item no longer warns against the escape.
- [ ] DB CA trusted so `trust_server_certificate = false` validates — Postgres `ssl_root_cert` **or**
      machine-store import; SQL Server **machine store only** (§5). Never `TrustServerCertificate=true`.
- [ ] `[store].pool_size` sized (default **40**, server-DB only; ≥ 2 hard-required in cluster mode) **and**
      the connection budget checked: engines × `pool_size` (+ standby warm) well under the DB `max_connections` (§3).
- [ ] `messagefoundry store provision-schema` has run as the provisioning principal (§2), and the
      runtime login holds row access only (§1.1/§1.2). **Or** `[store].schema_management = "auto"` is
      set on purpose and the runtime login holds the DDL grant.
- [ ] SQL Server: RCSI enabled (by `provision-schema`, or pre-enabled by a DBA).
- [ ] SQL Server over ODBC: the host cipher policy is set and checked wherever an ODBC hop would run
      ([section 5.4](#54-host-cipher-policy-for-the-odbc-hops-operator-precondition)). The engine
      cannot enforce it.
- [ ] Source store drained (`in_pipeline → 0`) before cutover — greenfield, no in-place migration.
- [ ] (HA) `[cluster].enabled`; DB-tier replication/Always On configured by DBAs; VIP/LB in front.
- [ ] Off-loopback exposure reviewed against [`DEPLOYMENT.md`](DEPLOYMENT.md) (TLS on every channel).

---

*Companion: [`CONFIGURATION.md`](CONFIGURATION.md) (`[store]`/`[cluster]`), [`CLUSTERING.md`](CLUSTERING.md)
(HA topology + failover), [`DEPLOYMENT.md`](DEPLOYMENT.md) (channel × TLS), and the v0.1 plan
(`releases/v0.1-EXECUTION-PLAN.md`).*
