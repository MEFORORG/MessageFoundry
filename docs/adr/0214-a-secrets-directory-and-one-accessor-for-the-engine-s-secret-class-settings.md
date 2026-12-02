# 0214 — A secrets directory and one accessor for the engine's secret-class settings

- **Status:** Proposed
- **Date:** 2026-10-27
- **Related:** vault BACKLOG #2595 (step 3, slice A of four); [ADR 0019](0019-pluggable-keyprovider-hsm-kms-vault.md) section 5;
  [`messagefoundry/restricted_file.py`](../../messagefoundry/restricted_file.py) (the file helper and its
  check); [`messagefoundry/serviceenv.py`](../../messagefoundry/serviceenv.py) (the NSSM reading);
  [CLAUDE.md](../../CLAUDE.md) section 9

---

## Context

A Windows service run under NSSM keeps its environment list in the service's registry key, and
docs/SERVICE.md records that a default Windows install lets local users read that key. The engine
takes every secret-class setting from the environment: the store password, the AD bind password,
the OIDC client secret and signing key, the SMTP password, the API TLS key password, both Vault
tokens, the AI key, and every `MEFOR_VALUE_*` value that an `env()` reference reads. On a first
deployment as a service, each would sit in that registry key.

The store key already has a protected alternative, the DPAPI key file, so the NSSM reading refuses
a store key in the service's list. The other secrets have none, so the reading names them as a
loosening and does not refuse them: a refusal would leave a service no way to start. Vault BACKLOG
#2595 step 3 is the channel that would let them be refused: one protected, access-controlled
source of secrets for a Windows service.

The maintainer-internal design drafts (process split, decision 2; key custody, slice S2b) settle
its shape: a secrets directory, one file per setting, the readers behind one accessor, each file
restricted, and the store key left in its key file. One owner ruling binds the result: a secret in
the environment follows one rule, under which the store key and anything in a Windows service's
NSSM list are refused always, and other secrets are refused under `enforce` (owner ruling
2026-10-01). Building that refusal is not this ADR's slice.

The CLAUDE.md section 9 rule in play: *"On-premises by default: no PHI leaves the local environment
without explicit, reviewed configuration."* A secret that unlocks PHI is held to the same bar.

## Decision

**A secret-class setting may come from a file in a secrets directory, read through one module.** This is slice A of four. It adds a source and moves the readers; it refuses
nothing that starts today. Slices C and D were built later; the *Amendments* section at the end
says what they changed, and the *Out of scope* paragraph below records this slice's own scope.

1. **One list.** `messagefoundry/engine_secrets.py` holds `SECRET_SETTING_NAMES`, every
   secret-class setting by its environment name. `serviceenv` takes its two lists from it, so the
   NSSM reading and the accessor cannot disagree about what a secret is.
2. **One accessor, one reader.** `secret_settings(names)` (and `secret_setting(name)`) returns,
   for each name, the file's value when the directory has one, else the environment's value
   exactly as `os.environ.get` gave it. The directory wins, so a site moves one setting at a time.
   The Vault tokens and the rotation read go through it. Two readers merge a whole layer rather
   than read named settings, and they use the module's directory reader directly with the same
   rule: the settings load, which lays the directory's files over the environment layer, and the
   `env()` values, whose names are the operator's.
3. **The directory.** `MEFOR_SECRETS_DIRECTORY` names it by absolute path. Unset, nothing is read.
   Each file is named exactly as its variable. The reader refuses, at every enforcement setting:
   a relative path; a directory, or a file, that a known broad group can read or change, judged by
   `restricted_file.broad_access_problem`, the check key files get; a link on Windows; a file
   that is not a regular file; a file named for no setting, so a typo does not fall back to the
   environment unseen, and two `env()` files whose names differ only in case; an empty file, one
   that is not UTF-8, or one over 64 KiB. A file whose name starts with `.`, such as an editor's
   swap file, is ignored. A refusal names the file and never the value; a file named for no
   setting is cited by its position in name order and never spelled, since its name may be a value
   typed in the wrong place; where the part before an `=` is a setting's exact name, that name is
   given too. A name that is not ASCII letters, digits and underscores is refused before it is
   case-folded. The settings load reads
   every file the directory holds for a setting, so a file nothing else would read, such as a
   Vault token on a site with no Vault, is still refused at start.
4. **The directory's own access list is read.** A group that can add a file to the directory could
   supply a setting whatever the access list of the file it adds, so the directory is checked when
   it is opened, before any file in it. On Windows its check also refuses a broad group's right to
   delete a file inside it (FILE_DELETE_CHILD), which would let that group send a setting back to
   the environment or to a library's own default.
5. **The store key is not read from the directory.** Its protected channel is the DPAPI key file,
   and the key-custody design keeps it there. A file named for the store key or its retired keys
   is refused, and the accessor reads those two names from the environment alone.
6. **Plain files, protected by their access list.** Whether a Windows file is also DPAPI-wrapped,
   and at which scope, waits on a spike: user-scope DPAPI under the service account. The access
   list is the control either way.
7. **The readers moved.** The store Vault token (the key provider and the Transit cipher read it
   through one helper), the connector Vault token, the `env()` values, the settings layer that
   carries the database password and the other settings-borne secrets, and the rotation
   watcher's fingerprint read.

## Acceptance Criteria

- **AC-1** — WHEN a secrets directory holds a file for a setting, THE SYSTEM SHALL return that
  file's value in preference to the environment variable of the same name.
  → `tests/test_engine_secrets.py::test_the_accessor_reads_a_file_in_the_directory`
- **AC-2** — WHEN the directory has no file for a setting, or none is named, THE SYSTEM SHALL
  return the environment's value unchanged, blank included.
  → `tests/test_engine_secrets.py::test_without_a_file_the_environment_is_read_as_it_is`
- **AC-3** — IF a file in the directory is readable or changeable by a known broad group, THEN THE
  SYSTEM SHALL refuse it, naming the file and not the value; a restricted file beside it is read.
  → `tests/test_engine_secrets.py::test_a_broadly_readable_file_is_refused_and_a_restricted_one_is_read`
- **AC-4** — IF the directory itself is readable or changeable by a known broad group, THEN THE
  SYSTEM SHALL refuse it before reading any file.
  → `tests/test_engine_secrets.py::test_a_broadly_readable_directory_is_refused`
- **AC-5** — IF the directory holds a file named for the store key, THEN THE SYSTEM SHALL refuse
  the directory.
  → `tests/test_engine_secrets.py::test_the_store_key_is_never_read_from_the_directory`
- **AC-6** — THE SYSTEM SHALL read each moved setting through the accessor: the two Vault tokens,
  the `env()` values, the settings-borne secrets and the rotation fingerprint.
  → `tests/test_engine_secrets.py::test_the_settings_secrets_read_the_environment_then_prefer_the_file`
- **AC-7** — THE SYSTEM SHALL NOT read a secret-class setting straight from `os.environ` in a moved
  module.
  → `tests/test_engine_secrets.py::test_a_moved_module_reads_no_secret_straight_from_the_environment`

## Options considered

1. **A directory of files, one per setting, behind one accessor.** Works on Windows, Linux and in
   a container, which mounts secret files. Its check is the one key files already get. **CHOSEN.**
2. **One DPAPI-wrapped file holding every secret.** Windows only, and an administrator who must
   change one password has to rewrite all of them. Rejected.
3. **Purge the secrets from the process environment after the settings load.** It leaves them in
   the service's registry key, which is the exposure, and later readers of the environment break.
   Rejected.
4. **A `[secrets].directory` setting in `messagefoundry.toml`.** The Vault modules read their tokens
   outside the settings load, so they would need the setting threaded to them. Rejected for this
   slice; a variable every reader can see is simpler, and it names a path, not a secret.

## Consequences

**Positive** — a site can move a service's secrets out of the registry key now, one at a time, and
each moved secret has an access check it did not have. The refusal in slice B has a channel to
point operators to.

**Negative / risks** — the access check is a list of known broad groups, so a file that passes has
not been shown reachable by the intended accounts alone. In particular it does not apply the
config-source owner policy the settings file and the `env()` value file get: a directory or file
writable by one named non-administrator account, or owned on POSIX by another account the engine
can read as root, passes. Nor are the folders above the directory checked: one that a broad
group can write lets that group replace the directory with one of its own, restricted to itself,
which then passes. A file in the directory also outranks the environment for every process
that names the directory, so a one-off override through a variable in such a shell does not take
effect. The directory is opened and checked again by each reader, several times in one start. A
file changed between its check and its read is read as changed; the directory check limits who can make that change. A plain file is in
any backup that copies it, so the directory belongs outside what a data-directory backup takes,
until the wrapping spike decides otherwise.

**Out of scope** — slice B: refusing a secret found in the environment, and turning the NSSM
reading's named-not-refused into a refusal. Slice C: the installer creating the directory, and the
Linux and container locations (systemd credentials, a mounted secrets path). Slice D: the provider
names ADR 0019 declared and nobody built. Also not moved: the store key's own readers, the `env`
`SecretProvider`'s operator-named references, a command's one-off password such as
`MEFOR_PFX_PASSWORD`, and variables a library reads for itself (`VAULT_TOKEN`, `PGPASSWORD`).
**Step 3 of #2595 is not closed by this ADR.**

## To resolve on acceptance

- [x] Whether the directory's location becomes a fixed path under the data directory once the
      installer creates it (slice C), or stays operator-named. **Operator-named** (2026-11-05,
      slice C): see the amendment below.
- [ ] Whether a Windows file is also DPAPI-wrapped, after the user-scope DPAPI spike.

## Amendments

- **2026-12-01, every junction or link above the directory is refused, and each file is read
  through a handle that does not follow a link (vault BACKLOG #4708).**
  - `open_secrets_directory` reads each folder above the directory without following it, from
    below the drive, share or root down, before any other probe, and refuses the directory when
    any of them is a junction or link, **whoever can change it**. On Windows that includes a
    folder another volume is mounted on, which carries a junction's reparse tag, and a reparse
    point whose kind could not be read, as a cloud-synced folder can be; that refusal says to move
    the directory out of it. A directory on a Windows `subst` drive is refused too, since the
    folder that drive stands for is not on the path as written, and so is one on any drive letter
    whose device answer names a folder past its device, as a raw NT target defined without `subst`
    can, rather than a whole volume or a network redirector answering for that same drive letter
    with a logon id; a redirector answering in another form is refused too. A device path that is
    not a drive letter, share or volume path, such as `\\?\GLOBALROOT`, whose folders the walk
    cannot read, is refused with a remedy to name a drive or share path; a volume path is walked
    as a volume. So are a part below the drive with a stream suffix (`:`), which the walk could
    not join as written, and a path with a
    `..` part, which Windows reads by spelling. A refusal names a folder by its place on the
    path, never its spelling. The 2026-11-13 and 2026-11-17 amendments' link rule, which passes a junction or link
    only trusted accounts can change, still runs, but no longer decides for a folder above this
    directory. A link such as `C:\Users\All Users` (a directory symbolic link), a macOS `/var` or
    `/tmp`, or a Linux `/var/run` on the path is therefore refused: name the directory by its real
    path. The directory itself and each file were already refused when they are a link. A network
    share's own folders, on its server, are not read by this walk. The custody directory
    (`MEFOR_CUSTODY_DIRECTORY`) does not get this refusal; a junction or link above it is still
    judged by who can change it.
  - Each file is opened without following a link (POSIX `O_NOFOLLOW`; Windows
    `FILE_FLAG_OPEN_REPARSE_POINT`, sharing read and write but not delete; on POSIX `O_NONBLOCK`
    too, cleared once the file is open, so the read blocks as before) and judged through that
    handle before it is read: a regular file with no reparse point, the file the name names now,
    and its own access, read through the handle (Windows: its owner and access list, by the rule
    the access check applies to a file; POSIX: its owner and mode). A file swapped in after the
    first check is therefore judged before it is read, and refused when that judgment fails; one
    that passes it is read. Not closed, at least: the directory that holds each file is judged by
    name, the directory itself is listed by name, not through a handle, and the folders above it
    are judged when it is opened, not again at each read.
  - On Windows `broad_access_problem` reads a reparse point's tag. A tag that names another path
    (`IsReparseTagNameSurrogate`: a symbolic link, a junction, a WSL link and others) is refused as
    a link; any other reparse point, such as a deduplicated, cloud-backed or tiered file, is still
    refused, now named as a reparse point that is not a link rather than called a link. Python's
    `os.lstat` follows such a reparse point and may answer no tag, so the refusal prints a tag only
    where one was read. Nothing it refused before passes.

- **2026-11-22, the host key provider's files get a custody directory of their own (vault
  BACKLOG #3411).** Under `[store].key_provider = 'host'` the service's first start writes its own
  key file, `master.key`, beside the `handoff.key` an administrator's `provision-admin
  --service-account` left. Neither the installer nor the engine guarantees the service read only
  on this directory ([SERVICE.md, The custody directory under the host key
  provider](../SERVICE.md#the-custody-directory-under-the-host-key-provider) says which grants
  survive a rerun); decision 4's check passes a directory one named account may write. A service right to add a
  file here would let it supply a secret-class setting. So those two files move to a directory of their own when
  `MEFOR_CUSTODY_DIRECTORY` names one, an absolute path, which wins over `MEFOR_SECRETS_DIRECTORY`
  for them; unset, they stay where they were, in this directory or beside a SQLite store. Before
  a read or a mint, the engine applies decision 4's check to the directory that variable names,
  `broad_access_problem` with `directory`, at every enforcement setting; like decision 4's check,
  it reads known broad groups only, so it refuses no entry for one account, the service's add-file
  right included. While the variable is set and neither file is in that directory, a host file or
  handoff in this directory or beside a SQLite store refuses a read and a mint, so one made
  without the variable is not taken for no key; and the check that refuses another key provider
  beside a host file or handoff looks in at least the custody directory, this directory and the
  place beside a SQLite store, whatever is set. Its refusal deletes no file it finds and moves
  none, and points at the one procedure in docs/SERVICE.md that says when a key file may move.
  `install-service.ps1` makes the custody directory only when it reads that provider, and names
  it to the service as `MEFOR_CUSTODY_DIRECTORY`. docs/SERVICE.md, *The custody directory under
  the host key provider*, states its location, its access list and the rest, and is the record
  of them.
- **2026-11-17, the Windows holder is read where the path resolves to (vault BACKLOG #5657).**
  This replaces parts of the 2026-11-13 amendment below. `_windows_surroundings_problem` still
  walks `full.parent`, except for a drive root such as `S:\`, whose own path it walks, so a
  `subst` drive root is resolved. It reads the owner and access list of the folder where that
  walk ends, after every junction, link and `subst` drive, or for a drive root the folder that
  holds where it leads, except where the list below says otherwise.

  - On that walk only each volume's drive type is read. A volume whose drive type cannot be read
    ends the walk and is refused. The walk does not read a volume's file system, so it does not
    refuse a CSVFS or FAT volume, or one whose file system cannot be read, as it did not before
    this amendment.
  - Where the walk ends on a link back to a folder already on the path, `full.parent` is read by
    its path as written, as before this amendment; for a drive root no holder is read.
  - Otherwise, off a share and for a path that is not a drive root, `full.parent` is also read
    by its path as written, by the holder rule, as before this amendment. A junction or link
    holding the path is then read by its own list.
  - The holder rule is unchanged: an inherit-only entry is counted, and any conditional, object
    or callback allow entry is refused.
  - A `subst` drive on the path gives no folder the link rule; as before, only a junction or
    link on the path does.
  - **The share rule.** A UNC path, or a drive `GetDriveTypeW` answers as `DRIVE_REMOTE` (a
    mapped network drive), stops the walk. The path is then refused at least when one of these
    holds:
    - the walk met any junction, link or `subst` drive before it stopped;
    - the path is on a mapped drive, and walked again as a local volume, as before this
      amendment, that walk stops for a reason other than reaching a share, or meets a junction
      or link the link rule refuses. That second walk reads no drive type;
    - the share's server is spelled with at least some of this host's own names or addresses,
      this host's name cannot be read, or, for a mapped drive, `WNetGetConnectionW` cannot name
      its share;
    - the folder at `full.parent`, read through the share, is a reparse point, a junction or link
      among others.

    Otherwise that folder's owner and access list are read there by the holder rule.

  So the drive-root gap in the 2026-11-13 list is partly closed for a `subst` drive root. A mapped network drive root
  is read as a share root, so no holder is read for it. By the holder rule, a
  broad group's `DELETE` on the holder is still not counted; the link rule, where it judges the
  holder, counts it, except on a volume root. The code is the record of the rest. The check is
  still not a complete check of the directory's surroundings.
- **2026-11-13, on Windows the folder just above the directory is read (vault BACKLOG #5656,
  #5657).** On Windows, `_windows_surroundings_problem` in `messagefoundry/restricted_file.py`
  reads the owner and access list of `full.parent`, the folder just above the directory in its
  path as written (superseded by the 2026-11-17 amendment, which reads the folder where the path
  resolves to), and refuses the directory when a broad group or an application package
  may delete a file in that folder, change its access list or take it over, or when that
  folder's owner is such a group or cannot be read. The check also judges some junctions and links
  on the path; the code is the record of which. It is not a complete check of the directory's
  surroundings, and the risk above that says *"Nor are the folders above the directory
  checked"* is only partly closed. A file in the directory is not walked again; the directory's
  own check is its walk.

  Known not to be judged, at least:
  - by that holder read, a broad group's `DELETE` on the folder: `_HOLDER_REPLACE_MASK` does not
    include `DELETE`;
  - anything around a directory at a drive root, such as `S:\`: the function returns `None` when
    `full.parent == full` (for a `subst` drive root, superseded by the 2026-11-17 amendment).
- **2026-11-13, a link is refused on every platform (vault BACKLOG #5636).** Decision 3's "a link
  on Windows" now reads "a link": `broad_access_problem` reads the named path without following a
  link on POSIX too, so a secrets directory, or a file in it, that is itself a link is refused
  there as well. A Kubernetes Secret volume serves each file as a link, so it cannot be this
  directory. On POSIX the same check also judges the owner of a directory or file and the
  directory that holds it; `docs/CONFIGURATION.md` states the rule. *(Corrected 2026-11-22, vault
  BACKLOG #5657 step 14: this sentence said the check refuses a directory or file another account
  owns, and one held in a directory that another account owns or that a group or other may write
  without the sticky bit. Root may own either as well, so the rule now lives in
  `docs/CONFIGURATION.md` alone.)*
- **2026-11-11, half of slice B built: the NSSM reading refuses every secret-class name.** A
  name from `DIRECTORY_SETTING_NAMES` in the service's own environment lists now refuses `serve`
  and `supervise`, under every enforcement setting, as a store key there already did, and the
  refusal names this directory as the way in. The `service_environment_secret` loosening is
  removed; an app built without either command, such as one built with `create_app(engine)`,
  names what they refuse as `secret_in_service_environment` where it finds its service. The
  other half, refusing such a
  secret found in the environment elsewhere, is not built: one reaching the engine from the
  machine-wide environment, or from its own environment when the service's lists could not be
  read, is neither refused nor named, since only a store key's names are read there (vault
  BACKLOG #2595). **UPDATED 2026-11-24: that other half is now built for these names (vault
  BACKLOG #2595).** Where the engine reads its service's lists and such a secret is in its own
  environment but not in them, it is named as `secret_from_outside_service_lists`, and where
  the machine-wide environment's registry key sets it, `serve`, `supervise` and both API app
  factories refuse under `enforce`. Where the service is known and its lists could not be read,
  such a secret refuses under every setting, as a store key there already did. Not refused, at
  least: such a secret from elsewhere, such as a `python.exe` wrapper between NSSM and the engine, which is named; a store
  key from outside the lists, which is named; and a `MEFOR_VALUE_*` variable from outside the
  lists, which is neither refused nor named. An engine that does not find its service reads none
  of this. `messagefoundry/serviceenv.py`'s module docstring states the rule.
- **2026-11-05, slice D built.** `[store].key_provider` no longer accepts the four external names
  ADR 0019 declared and nobody built, `aws_kms`, `azure_kv`, `gcp_kms` and `pkcs11`; each is now
  refused as an unknown name. Question 12 of the maintainer-internal decisions index answered yes
  (Manager decision 2026-10-01, under the owner's driver rule). ADR 0019 carries the matching
  amendment.
- **2026-11-05, slice C built: the location stays operator-named.** The engine keeps reading only
  the path `MEFOR_SECRETS_DIRECTORY` names, with no default. `install-service.ps1` creates the
  directory `-SecretsDir` names, else the one the service already names, else `<DataDir>-secrets`,
  restricted to SYSTEM and Administrators (full control) and the service account (read), and adds
  the variable to the service's NSSM environment, merging it into the entries already there. The
  default sits beside the data directory rather than in it, because the *Negative / risks*
  paragraph above keeps the plain files out of a data-directory backup. The Linux and container locations are
  documented, not built: a read-only bind mount in `docker/compose.yaml`, commented out, and a
  systemd credentials directory, which is not measured. **Why not a fixed path:** the engine is
  not told the data directory (it is given `--db`), so a fixed path would need a new engine rule
  that every platform then has to meet, where a container mounts its secrets wherever its runtime
  puts them. An operator-named path needs no engine change, the variable holds a path and not a
  secret, and each platform's installer or manifest supplies the one value that fits it. **What it
  costs:** the variable is one more entry in the service's registry key, so a local user can read
  where the directory is, though not what it holds; and an engine started without the variable
  reads every secret from the environment, as before slice A.
