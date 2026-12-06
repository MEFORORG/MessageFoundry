# Dangerous functionality in MessageFoundry

This page names the parts of MessageFoundry that do something powerful on purpose, and says what
holds each one in place. It exists so a deploying operator can find them without reading the source.

"Dangerous" here is the ASVS sense: code that executes other code, calls native libraries, changes
who a thread is, starts a process, changes machine security settings, or parses input an attacker
can shape. None of it is a defect. All of it is worth knowing about before you deploy.

> **MessageFoundry is a not-deployed beta. There are zero running instances.** Everything below is
> written about what the shipped code *would* do on a first deployment, not about a live system.

## What this page covers

Six things:

1. **The engine wheel** -- the `messagefoundry` distribution itself.
2. **The deployment path the project documents** -- the container image in `docker/`, and the
   Windows service scripts in `scripts/service/` (section 8). Only the Windows service is supported
   for v1 ([why](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)); the image
   stays in scope here.
3. **The VS Code extension** in `ide/` (section 9, and its parsers in section 7).
4. **The web console**, `messagefoundry_webconsole`, which the engine serves at `/ui` (section 10).
5. **The toolkit**, `messagefoundry_toolkit`, shipped as the `messagefoundry-toolkit` distribution.
   It holds the authoring commands that ADR 0201 is moving out of the engine wheel, such as
   `adr-analyze`. The scans in sections 4, 5 and 7 read it with the engine.
6. **The test harness**, `harness`, shipped as the `messagefoundry-harness` distribution
   (section 11).

The 2026-08-22 owner ruling on scope named the first two, and its purpose was to bring the
deployment path in. It says nothing about the other four, so each is here for its own reason:

- The web console runs inside the engine's own process.
- The extension ships to the same operators.
- The toolkit carries the engine's own commands. Each command it registers is a row in the
  engine's command table, `CLI_TIERS` in `messagefoundry/cli_surface.py`, and ADR 0201 moves
  those commands out of the engine wheel a slice at a time. A site must not leave this page by
  moving between wheels.
- The test harness is here by an owner ruling of 2026-10-02, which put `harness/` in the assessed
  scope (vault BACKLOG #2883). Until then this page left it out by choice.

Shipping at the engine's version is not a reason on its own. The harness does ship at that
version, and the ruling is what brought it in.

It does not cover your Routers and Handlers. Those are yours, and section 1 explains why that
matters more than anything else here.

**Third-party components have their own page.** [`RISKY-COMPONENTS.md`](RISKY-COMPONENTS.md) says
which dependencies are designated risky, and why. This page covers the engine's own code and stands
on its own.

## The short version

| # | Class | Where | Default posture |
|---|---|---|---|
| 1 | Executing your Python | Routers and Handlers | In-process, no isolation |
| 2 | Loading config by file path | Config loader | Loads every non-`_` module it finds |
| 3 | Loading a module by name or path | Two provider seams, the publish guard's scanner, the child-process bootstrap | Seams: off unless you name an external provider. Bootstrap, engine: only with `[sandbox].mode` set to `"subprocess"` or `"isolated"` (corrected 2026-12-01: this named `"subprocess"` alone), or under `messagefoundry supervise`. Bootstrap, tray: each time autostart starts the tray from a checkout, and each time the tray can build its branded launcher |
| 4 | Starting processes | 13 modules | Varies, see below |
| 5 | Calling native libraries | 25 modules, mostly Windows-only paths | On where the platform needs it |
| 6 | Changing thread identity | Windows alternate credentials | Off unless configured |
| 7 | Parsing hostile input | Message payloads, partner replies, uploads, browser requests, archives, the VS Code extension | On -- this is the product |
| 8 | Changing machine security settings | Windows service scripts | Only when an administrator runs one |
| 9 | Processes, terminals and webview scripts | VS Code extension | Runs the CLI on open and on save, once you trust the workspace |
| 10 | Writing server-built HTML into the page | Web console | On |
| 11 | Processes, import by name, config modules, a function swap, parsing | Test harness | Only when someone runs a harness command |

---

## 1. The engine executes your Python

This is the big one, and it is the whole design.

Routers and Handlers are Python modules you write. The engine imports them and calls them on the
message path, **in its own process, with its own privileges**. A Router can do anything the engine
account can do -- open a socket, read a file, call out to the network.

That is not a vulnerability. It is the differentiator: routing logic is code, not a drag-and-drop
canvas. `.github/SECURITY.md` states the trust boundary, and `docs/SERVICE.md` gives the directory
permissions that enforce it.

**What holds it.** One thing, and it is an operating-system control rather than a product one: the
access control list on the config directory. Whoever can write a file there can run code as the
engine. Get those permissions right first.

**The isolation seam exists and ships off.** `[sandbox].mode` defaults to `"off"`
(`config/settings.py`), which runs Routers and Handlers in-process. Setting it to `"subprocess"`
moves them into a per-inbound child process.

Read the trade before you flip it. The sanctioned live lookups -- `db_lookup` and `fhir_lookup`,
the read-only enrichment carve-out in ADR 0010 and ADR 0043 -- do not cross the isolation boundary.
A Handler that needs live enrichment runs with the sandbox off today. Turning isolation on would
break that Handler rather than protect it.
*Corrected 2026-12-01 (vault BACKLOG #6595):* that holds for `"subprocess"` only. Since engine PR
2620, `[sandbox].mode = "isolated"` runs the same worker with the parent brokering both lookups,
within the limits [CONFIGURATION.md](CONFIGURATION.md#sandbox) states under `mode="isolated"`.

---

## 2. The config loader imports by file path

`config/wiring.py` reads the config directory once, compiles each module from those bytes, and
executes it. Two sites do this: the loader's helper importer, and the direct module load. Neither
reads a `__pycache__` file, and a sandbox worker runs the bytes the engine read, not the directory
(vault BACKLOG #2596).

**What it means.** Every `.py` file in your config directory that does not start with `_` gets
imported at startup, and its top-level code runs. A file you dropped there to look at later is not
inert.

**What holds it.** The same directory permissions as section 1. There is no allowlist of filenames.

**Some tools write Python into a config directory, and the loader then runs it.** At least these:

- `messagefoundry-toolkit import corepoint`, in the toolkit's `corepoint_import.py`, turns a
  Corepoint export into one module per channel in the `--out` folder. It reads the export with
  `defusedxml`, and checks that each generated module compiles before writing it. `compile` here
  only parses the source; nothing runs until the engine loads that folder.
- `messagefoundry-toolkit init` scaffolds a new config repository with a starter feed.
  Both are toolkit commands, from the separate `messagefoundry-toolkit` distribution (ADR 0201), so
  a host that installs the engine alone carries neither.
- `messagefoundry restore --config-to` writes a backup's config files into a folder, so a restore
  is only as trusted as the backup it reads. Section 7 says what holds that read.
- The VS Code extension's new-route command writes a new module into your config directory. It
  writes only in a trusted workspace, and refuses a `messagefoundry.configDir` that resolves
  outside the workspace folder, through a link included.

Each writes code that runs with the engine's rights on its next start. Review what they wrote
before you point the engine at it.

---

## 3. Two seams import a provider module you name

Each takes a provider name from your service configuration and imports the engine module that
carries that name:

| Seam | File | Setting | What it imports |
|---|---|---|---|
| Secret provider | `config/secretprovider.py` | `[secrets].provider` | `messagefoundry.config.secretprovider_<name>` |
| Key provider | `store/keyprovider.py` | `[store].key_provider` | `messagefoundry.store.keyprovider_<name>` |

**What holds them.** Neither takes a dotted path. The name must be one of a fixed list in the code,
so the import can only reach a module inside the engine's own package. The import runs only when you
name an external provider; the built-in ones import nothing. Today only the `vault` module ships for
each seam, and any other external name fails closed with an error. The name comes from your service
configuration, never from a message.

Some other sites import a module whose name is fixed in the code, and take no input at all. At least
these: `auth/ldap.py` probes two `pyspnego` modules to learn whether Kerberos is available,
`verify/checks.py` imports the ODBC driver and a fixed list of engine modules, and the package's
`__init__.py` resolves its lazy exports from a fixed table.

`anon/leak.py` loads one file by path: the publish guard's scanner. It looks in one place only,
`scripts/security/scan_forbidden.py` under the folder that holds the `messagefoundry_toolkit`
package, where `anon/` lives since ADR 0201 slice 6. It builds that path from its own location and searches no other folder. In a source checkout the
folder is the repository root, so the file is the repository's own scanner. From an installed wheel
the folder is the one that holds the installed package files, normally `site-packages`. The wheel
ships no such file, and neither does the toolkit wheel, so the leak check refuses to run there. So the leak check needs a source
checkout, which an editable install (`pip install -e .`) also gives, or a scanner file that
someone placed beside the installed package. A file at that path in a folder above the install is
never read. Whoever can write the folder that holds the package can already change
what the process imports, so that folder is the limit. The loader serves the de-identification
leak check only, and is not on the message path.

`_child_bootstrap.py` loads the engine package by path, then runs a module by name.
`python_child_argv` in `childenv.py` builds a command line that starts a Python child through it.
At least four kinds of process start this way. Three are the engine's: the sandbox worker, each
engine shard, and the child that loads the config before any shard starts. The fourth is the tray:
its first process when autostart starts it from a checkout, and its relaunch under its branded
launcher. Two starts do not use the script: an installed tray's login start, and a tray started by
hand. See *Autostart starts the tray with the interpreter options; a tray started by hand does not*, at the end of this section.
Those two are both the tray's. Other Python starts leave the script out too. At least these: the
service's own start, which `install-service.ps1` registers as `-m messagefoundry serve` under
`-I`, and the two `-m` starts in the package's `security/audit_all_platforms.py`, of `pip` and
`pip-audit` (the module `pip_audit`). The audit starts do get the interpreter options, through
`python_module_argv`; section 4 says what else they are handed. The bootstrap script does three
things:

1. It puts the folder above the package on the import path, after the standard library. The folder
   goes ahead of the site-packages folders that follow, which hold installed packages. If the script
   cannot tell where the standard library ends, it puts the folder last. It skips this step when
   that folder is on the path already. An absolute `PYTHONPATH` entry naming that folder counts.
   That entry sits ahead of the standard library, so the folder stays there. The step serves the
   packages that ship beside the engine in a checkout.
2. It loads the `messagefoundry` package by file location, from the folder the script sits in.
3. It runs the module named on its command line, much as `python -m` would.

**What holds it.** Both folders come from where the script sits, never from a setting. Each caller
passes a module name fixed in the code, and nothing from a message reaches the command line. The
arguments after the module name are another matter. An engine shard's command line carries at least
the config path and the shard name. An author sets that name in `connections.toml` or in
`inbound(shard=...)`. Each child starts from an argument list with no shell (section 4). The engine
and the tray start the script and never import it.

One edge is worth knowing. In a checkout that is not installed, the folder above the package is the
checkout's root. Step 1 usually puts it ahead of the site-packages folders. A file or folder there
named like a module outside the standard library would then load first in each child. Step 1 looks
for site-packages only after the standard library ends. So a `PYTHONPATH` entry naming a
site-packages folder cannot move the root ahead of the standard library. An absolute `PYTHONPATH`
entry naming the root itself does. Then a file there could stand in for a standard-library module
too. The path search finds pure-Python modules such as `json`, and extension modules such as
`select`. A file in the root would load ahead of either. Built-in modules, such as `itertools`, are
not affected. The interpreter finds them before it searches the path. Frozen modules, such as
`runpy`, are not affected only while frozen modules are on. A debug build, or
`PYTHON_FROZEN_MODULES=off`, turns them off, and the child inherits that variable. These examples
were measured on Python 3.14.6 on Windows. So do not name the checkout root in `PYTHONPATH`. In the
usual installed engine, editable installs included, that folder is already on the path, so the
script skips step 1.

**Autostart starts the tray with the interpreter options; a tray started by hand does not.**
`tray/autostart.py` writes the login command in one of two forms (vault BACKLOG #2822, #2837). Both
carry `childenv.CHILD_INTERPRETER_FLAGS`, which include `-P` and turn remote debugging off. Both
start with `-E`, so the interpreter ignores the user's `PYTHON*` variables (vault BACKLOG #2852).
A Run value gives `pythonw.exe` no stderr. Without `-E`, `PYTHONFAULTHANDLER=1` or
`PYTHONDEVMODE=1` then made it exit 1 before any code ran. Measured 2026-10-04 on Windows, Python
3.14.6, in both forms, from a start with no standard handles. That is the start a Run value gives;
a real login was not measured. `-E` also drops `PYTHONHOME`, `PYTHONDONTWRITEBYTECODE` and
`PYTHONPYCACHEPREFIX` at login. An interpreter that needs `PYTHONHOME` would not start. `-E` drops
`PYTHONNOUSERSITE` too, so where the user set that, the login command adds `-s`. That keeps the
user site-packages off, as the variable did. Both choices are made when Start at Login is turned
on, from the tray's own environment. After changing either variable, turn it off and on again.

- An installed engine gets `-m messagefoundry.tray`. Installed means the package sits directly in
  a site-packages folder. On a `-m` start, `-P` keeps the working directory off the import path.
  Measured 2026-10-02 on Windows, Python 3.14.6, from a folder holding a decoy `messagefoundry`
  package. With a copy of the package in a venv's site-packages, `-P -X disable-remote-debug -m`
  loaded the installed copy. The same start without `-P` loaded the decoy. This form does not pin
  the build the way the script does. `-E` keeps the user's `PYTHONPATH` off the import path.
  Another copy found ahead of this one on that path would still answer.
- A checkout gets the script by its absolute path, editable installs included. The script loads the
  build by its location. An editable install's `.pth` file can be pointed at another checkout before
  the next login, so a `-m` start there could load a different build, or none.

Microsoft documents a Run value as a command line of at most 260 characters. The code counts UTF-16
code units, as Windows stores the value. The installed form fits a venv folder of up to 185
characters. The script form names the checkout folder twice. With the venv inside the checkout, it
passes 260 once that folder reaches about 73 characters. Where the command adds `-s`, those two
figures are 182 and about 71. When the command is
longer than 260, enabling does not write it. It logs a warning naming the length and the limit to
`tray.log`, removes any value already there, and leaves Start at Login off. It never falls back to a
command without the options. What Windows does at login with a longer value was not measured.

A Run value written before #2822 keeps the old `-m` command, without `-P`, until autostart is turned
off and on again, which rewrites it.

A tray started any other way starts however it was launched. `pythonw -m messagefoundry.tray`, typed by hand, puts the
working directory first on its import path, unless `-P`, `-I` or `PYTHONSAFEPATH` keeps it off.
That process imports the `messagefoundry` package and part of the tray before it tries to relaunch.
So a file or folder planted in its working directory, named like any module it imports, would load
in its place. That holds whether or not the relaunch then works. The process also carries on as the
tray itself in at least three cases. Branding is unavailable, the relaunch cannot start, or the
branded child exits within a short grace window. `_CHILD_STARTUP_GRACE_S` in `tray/branding.py`
sets that window. **A tray started by hand gets neither the script nor the options, by decision,
and that limit is open.**

**A hand start may also exit before any code runs (vault BACKLOG #2914).** It gets no `-E`, so the
user's `PYTHON*` variables reach it. `tests/test_tray_hand_start.py` measured it on Windows, Python
3.14.7, on 2026-10-16, with a stand-in for the tray that records whether it had a stderr. A
GUI-script launcher of the kind pip writes, and `pythonw -m`, were each started with no standard
handles. The launcher was also started through `ShellExecuteExW`, the Windows shell's call for
opening a file. With neither variable set, each start ran the stand-in, with no stderr. With
`PYTHONFAULTHANDLER=1`, and again with `PYTHONDEVMODE=1`, each exited 1 without running it.
`pythonw -m` that inherited its parent's handles, as from a terminal that hands its own on, had a
stderr and ran under each variable.

The installed launcher was measured on 2026-11-05, on Windows 11 build 26300 with Python 3.14.7,
by hand. No test or script in the tree repeats it. The launcher was the `messagefoundry-tray.exe`
that pip wrote for `[project.gui-scripts]` into the `Scripts` folder of a venv inside a git
worktree, holding an editable install, so a "checkout" in the terms above. It is a GUI-subsystem
program. Each start was a Python `subprocess` call with `close_fds` set and no standard handles
passed, with every other `PYTHON*` variable removed, and with its own `LOCALAPPDATA`, `APPDATA`,
`TEMP` and `TMP`. `pythonw -m messagefoundry.tray`, run with the same venv's `pythonw.exe` the same
way, was measured beside it.

The measuring process held the tray's single-instance mutex, so that a start which got as far as
the tray's mutex check would stop there rather than add an icon. By the code, not by this run, the
chain is: pip's GUI launcher, then the venv's `pythonw.exe` redirector, then the base interpreter,
which runs the tray code; `pythonw -m` starts at the redirector. The instruments were each start's
exit code, a listing of processes from the venv taken after it exited, and the contents of its own
`tray.log`. Which code path ended each process is not recorded. After the launcher's neither-set
start exited, the listing still showed a `MessageFoundryTray.exe` from the venv, and its
`tray.log` was empty; read again after that process had gone, it held the start line.

| Start, no standard handles | `PYTHONFAULTHANDLER=1` | `PYTHONDEVMODE=1` | Neither set |
|---|---|---|---|
| `messagefoundry-tray.exe` | exit 1, no `tray.log` | exit 1, no `tray.log` | exit 0, start line in `tray.log` |
| `pythonw -m messagefoundry.tray` | exit 1, no `tray.log` | exit 1, no `tray.log` | exit 0, start line in `tray.log` |

Where a start line was written, so was the line saying another tray instance was running. A
`MessageFoundryTray.exe` copy and four runtime DLLs appeared in the venv's `Scripts` folder,
which every start shared, between a listing taken before the first start and one after the last.

So under either variable no start reached `tray.log`. A `tray.log` cannot show that no code ran at
all, since the tray opens it only after its imports and its branded relaunch. The readings that
show the exit coming before any code are the 2026-10-16 ones above, taken with the throwaway
ScriptMaker stand-in launcher, not with the installed launcher. As a contrast, in the 2026-11-05
run the installed launcher, started by a process that handed it a pipe as its stderr, exited 0 and
wrote its start line under each variable. That is not a terminal start, and in that run
`pythonw -m` was not started with a pipe. Not measured, at least: a real click
in Explorer or the Start menu, a `.lnk` shortcut, the installed launcher through `ShellExecuteExW`,
a start typed into an interactive console window, a tray left to run on to its icon, a
non-editable install, the installed launcher's import path, and other `PYTHON*` variables.
`docs/TRAY.md` gives the operator's remedy.

Shipping a hand start that carries `-E` was rejected. The project cannot add `-E` to the
`messagefoundry-tray` launcher: pip writes the interpreter line from the interpreter's path alone,
and a `[project.gui-scripts]` entry names only a function. A documented command
to type instead, such as `pythonw -E -P -m messagefoundry.tray`, would not match the login
command, which also turns remote debugging off, uses the bootstrap script in a checkout, and adds
`-s` where `PYTHONNOUSERSITE` is set. Start at Login already writes the right command for the
install it runs from.

The `messagefoundry-tray` command is a launcher the installer writes. It was not run to measure its
import path, which the not-measured list above names. In a reading taken on 2026-10-02 with
Python 3.14.6, not in the 2026-11-05 run, its console twin from one install, `messagefoundry.exe`,
had the same form: a small program with the entry-point script archived
inside it. Run from a working directory holding a decoy `messagefoundry` package,
`messagefoundry.exe --version` loaded the real package, while `python -m messagefoundry --version`
loaded the decoy. Measured 2026-10-02 on Windows, Python 3.14.6. Either way that start keeps remote
debugging on, because a launcher passes no interpreter option.

---

## 4. The engine starts processes

13 modules start a process. The reason differs at each, and so does the form of the start:

| Module | What it runs | When | Form |
|---|---|---|---|
| `pipeline/sandbox.py` | The sandbox worker | Only when `[sandbox].mode` is `"subprocess"` or `"isolated"` (corrected 2026-12-01: this named `"subprocess"` alone) | argument list |
| `pipeline/supervisor.py` | Engine-shard children, and one child that loads the config before any shard starts | Only under `messagefoundry supervise` | argument list |
| `pipeline/dr.py` | The operator's disaster-recovery hook | A DR takeover or fail-back, when `[dr].takeover_hook` or `[dr].release_hook` is set | shell string |
| `service.py` | `sc.exe`, and elevated `cmd.exe` and `powershell.exe` | Service status, start, stop, restart and install | argument list, ShellExecute |
| `service_status.py` | `sc.exe query` | Reading the service's state | argument list |
| `auth/trust_anchors.py` | `icacls.exe`, read-only | Checking a trust anchor file's permissions | argument list |
| `store/store.py` | `icacls.exe` | Setting owner-only permissions on store files, which hold no key | argument list |
| `checks.py` | `ruff` from the running interpreter's, its base installation's or the user scheme's scripts folder, and `mypy` as a module of that interpreter | `messagefoundry check`, unless `--no-lint` is passed: `ruff` when it is in one of those folders, and `mypy`, on its own, when the search `_tool_installed` runs finds it. Either can be a copy inside the working directory, for example from a virtual environment there; the `checks.py` paragraph below says what bounds each | argument list |
| `verify/cipher_policy.py` | `powershell.exe` running `Get-TlsCipherSuite` from the system TLS module on Windows; `openssl ciphers` and `openssl version -d`, found on `PATH`, on Linux | `messagefoundry verify`, in its host section, which runs by default, when that row reads the policy ([`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) section 5.4 says when) | argument list |
| `security/audit_all_platforms.py` | `pip` and `pip-audit`, as modules of the running interpreter | A dependency audit in CI or by hand, never in the service | argument list |
| `tray/actions.py` | VS Code, the default browser, the default viewer | Tray menu actions | argument list, browser, os.startfile |
| `tray/app.py` | The default editor | Opening `tray.toml` from the tray | os.startfile |
| `tray/branding.py` | The tray again, under its branded launcher | Tray startup | argument list |

What each form means:

- **argument list** -- the program and each argument go to the OS as separate items, with no shell
  asked for.
- **browser** -- Python's `webbrowser.open`, which on Windows ends in `os.startfile`.
- **os.startfile** -- Windows opens the path with whatever program is registered for its type.
- **ShellExecute** -- the Windows `ShellExecuteW` or `ShellExecuteExW` call, which takes a program
  path and one parameter string.
- **shell string** -- one string that a shell parses and runs.

**What holds the argument-list starts.** Python hands the program and its arguments to the OS
without a shell, and `tray/actions.py` sets `shell=False` explicitly. That setting alone does not
keep `cmd.exe` out of a start; the second item below says why. Where the program is a Windows
system tool, the code pins its absolute path under the system directory, so a same-named program
planted in the working directory cannot run instead. The security lint marks the reviewed sites with
a `nosec` note naming the rule it answers.

`checks.py` runs `ruff` by its absolute path, from the first of three scripts folders that holds
it: the running interpreter's environment, its base installation, then the user scheme's
(`~/.local/bin` on Linux, where a pipx or `uv tool` ruff may live). It runs `mypy` as a `-m`
module of that interpreter, by its absolute path and with `-P`. So no `PATH` search picks
either copy. Only those three folders are read for `ruff`, so one elsewhere in the working
directory does not run, but a folder of the three can lie inside the working directory, at least
when the running interpreter's environment lives there, and its `ruff` then runs. `mypy`'s module
search keeps the working directory out only as far as the `_tool_installed` docstring in
`checks.py` says (BACKLOG #5375). `mypy` is also started with `--config-file=`,
an empty name, so it reads no configuration file at all. Without it, mypy reads a `mypy.ini`,
`.mypy.ini`, `pyproject.toml` or `setup.cfg` from the working directory or a parent folder, or the
user's own file, and such a file can name a plugin that mypy imports and runs. At least two
argument-list starts are not pinned that way:

- `verify/cipher_policy.py` runs `openssl` by bare name on Linux, as the manual check in
  [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) section 5.4 does, so the `PATH` the operator runs
  `verify` with picks the copy. That copy names the folder of the file the floor is read from. So
  without `OPENSSL_CONF`, the row also reads `/etc/ssl/openssl.cnf` itself, and the worse reading
  stands, so a planted `openssl` cannot hide that file's floor FAIL. Where that file is absent, a
  PASS on the file `openssl` named reads MANUAL. A planted `openssl` still supplies the suite
  verdict, from its own output. On Windows it runs Windows PowerShell by its system-directory
  path.
- `tray/actions.py` opens a folder in VS Code. It finds the `code` command, which on Windows is a
  batch file, `code.cmd`, and Windows runs a batch file through `cmd.exe`, which re-reads the whole
  command line. So the tray does not start that file where it can avoid it. `resolve_vscode` looks
  for the editor program beside the command's `bin` folder and starts that, with `repo_path` from
  `tray.toml` as one argument. No shell reads that start (BACKLOG #2327). Where no such program is
  found, the batch file is the fallback, and `cmd.exe` cannot be avoided. `open_repo` then refuses
  the start unless `repo_path` and the batch file's own path are made of plain characters only.
  It escapes nothing. [`TRAY.md`](TRAY.md) lists the characters it allows. The menu offers the start only
  when `repo_path` names an existing folder on a local drive letter; `open_repo` does not check
  that again. Nothing pins which `code` command is found: `shutil.which` can search the working
  directory on Windows, so a planted `code.cmd` may win, and it would run as the fallback. What
  holds that is that the tray runs as the signed-in user, who owns `tray.toml` and their own
  `PATH`.

**What each child is handed.** A process started with no environment of its own gets a copy of the
engine's, and the engine's environment holds its secrets. `messagefoundry/childenv.py` builds the
environment for each start the list after this paragraph names. The list says what each one gets;
the module's docstring says why that is not an isolation boundary by itself. The tray's branded
relaunch also takes its command line from that module, so it starts with `-P` like the engine's
Python children. Autostart starts the first tray
process with the same interpreter options plus `-E`, under the plain `pythonw.exe`. It goes through
the script only from a checkout. Windows hands that process the user's environment unfiltered.
`-E` makes the interpreter ignore its `PYTHON*` variables, so no `PYTHONPATH` entry reaches that
process's import path (vault BACKLOG #2852). The relaunch it starts repeats that `-E`, and the `-s`
the login command adds where `PYTHONNOUSERSITE` is set, as every Python child repeats its parent's
isolation (vault BACKLOG #2701). A tray started by hand gets none of the options, and its relaunch
reads the user's `PYTHONPATH`. Section 3, under
*Autostart starts the tray with the interpreter options; a tray started by hand does not*, says what that means for its import path.

What at least these starts get, read from the builder each calls. Each item names the modules
and the builders, and a test checks that each module named calls each builder named:

- The `icacls.exe` starts in `auth/trust_anchors.py` and `store/store.py`, the `sc.exe` starts in
  `service.py` and `service_status.py`, and the `powershell.exe` start in
  `verify/cipher_policy.py` get the platform's start-up names (`system_tool_environment`, vault
  BACKLOG #2716). The `powershell.exe` start's `PATH` is fixed to the system folders rather than
  the operator's, and it also gets a `PSModulePath` fixed to the system modules folder. So a
  program or module planted in a folder writable without administrator rights is not found
  through either.
  No other variable reaches these starts.
- The sandbox worker, in `pipeline/sandbox.py`, gets an allowlist (`worker_environment`): the
  platform's start-up names, the interpreter's own variables, and the names
  `[sandbox].pass_environment` lists. No other inherited variable crosses, and no `MEFOR_*` one. On
  Linux with `[sandbox].mem_mb` set, the engine also sets `MALLOC_ARENA_MAX=2` where the operator
  passed none.
- The disaster-recovery hook, in `pipeline/dr.py`, gets an allowlist (`hook_environment`), which
  the `[dr]` `pass_environment` row of CONFIGURATION.md describes. No secret is in the hook's own
  environment unless an operator lists its name; the hook still runs as the engine's account.
- The engine shards and the config-loading child, in `pipeline/supervisor.py`, and the tray's
  branded relaunch, in `tray/branding.py`, get the whole environment, secrets included, less any
  empty or relative `PYTHONPATH` entry (`engine_environment`).
- The two `openssl` starts in `verify/cipher_policy.py` are `openssl ciphers` and
  `openssl version -d`. They get the platform's start-up names (`system_tool_environment`). They
  also get the variables OpenSSL reads to find its configuration file, `OPENSSL_CONF` and
  `OPENSSL_CONF_INCLUDE`, and the provider modules and engines it loads, `OPENSSL_MODULES` and
  `OPENSSL_ENGINES`. No other
  variable reaches them, and no Python variable, since `openssl` is not Python. Both start
  through one call, so they find the same `openssl` on the same `PATH`.
- The `pip` and `pip-audit` starts in `security/audit_all_platforms.py` get an allowlist
  (`auditor_environment`): what a Python child needs to start, as the sandbox worker gets it, less
  any empty or relative `PYTHONPATH` entry; pip's own `PIP_*` variables; and the proxy,
  certificate, `NETRC` and XDG folder variables that pip and pip-audit read to reach an index;
  and each name the auditor's `--pass-environment` lists, which refuses an engine variable. No
  other variable is in their environment, a CI token or an engine secret among them.
- The advisory `ruff` and `mypy` starts in `checks.py` get an allowlist (`worker_environment`):
  what a Python child needs to start, as the sandbox worker gets it, plus the tools' own cache,
  stub-path, `XDG_CONFIG_HOME` and `VIRTUAL_ENV` variables, with `PYTHONIOENCODING` set to `utf-8`. No
  other variable is in their environment, a `MEFOR_*` value, `VAULT_TOKEN` or a CI token among
  them (BACKLOG #5375).

At least these pass on the environment they run with, on purpose: the tray's opens, where starting VS Code drops the two variables VS Code's own
launcher manages. The elevated service-control and install commands go through `ShellExecute`,
which takes no environment argument, so the code chooses none; which environment Windows gives a
child raised through the UAC prompt is not measured here. `tests/test_child_process_environment.py`
lists each of those with its reason, and fails a new start whose environment does not come from
one of that module's builders.

**The other forms are the ones to look at hardest.**

**The disaster-recovery hook runs a shell string.** `pipeline/dr.py` calls
`asyncio.create_subprocess_shell`, so the operator's command runs through a shell exactly as
written. Its own docstring says why: the command comes from `[dr]` in the service configuration,
never from a message, so it is trusted the same way the backup destination path is. That reasoning
holds only while that configuration file is as well protected as the config directory in section 1.
On a first deployment, whoever can edit it can run a shell command as the engine.
*Corrected 2026-12-01 (vault BACKLOG #6595):* the file is not the only source. Like every `[dr]`
key, the two hooks can also be set from the engine's environment, as `MEFOR_DR_TAKEOVER_HOOK` and
`MEFOR_DR_RELEASE_HOOK`, and nothing refuses that source. So the reasoning holds only while at
least the settings file and the service's environment, for example an NSSM `AppEnvironmentExtra`
entry, are as well protected as the config directory.

**Service control builds an elevated command line.** `service.py` starts, stops and restarts the
service through `cmd.exe /s /c` running `net.exe`, raised through the Windows UAC prompt with
`ShellExecuteW` or `ShellExecuteExW`. It needs `cmd.exe` because a restart chains two `net` calls
with `&`, so the service name is written into a line a shell reads, and that line runs as
administrator. The install action does the same with an elevated `powershell.exe`, writing the
environment name into its command line. What holds both: the code refuses a service name or
environment name with any character outside a short safe set, before it builds the line. It also
pins `cmd.exe`, `net.exe` and `powershell.exe` to the system directory.

The install line also carries the installer script's path, which is not checked the same way. The
code finds `scripts/service/install-service.ps1` beside the installed package and runs it as
administrator with `-ExecutionPolicy Bypass`. So that script is only as safe as the folder it sits
in: whoever can write there can run code as administrator the next time someone installs the
service.

**The host cipher read gives PowerShell script text.** On Windows, `verify/cipher_policy.py` starts
the system-directory `powershell.exe` with `-Command` and a script, so PowerShell parses and runs
that text, as a shell runs a shell string. The script is a constant in the module: no host data,
setting or message reaches it, and it calls `Get-TlsCipherSuite` through the system TLS module
imported by its path, never by name. No command it runs is looked up by a bare name, so a
program or script of that name on the `PATH` cannot answer for one. Its argument list is still the form in the table above. The
site check in the test suite counts a `-Command` start as a shell start, as it counts these two.
The module makes one start on Windows, `powershell.exe`, and up to two on Linux, both `openssl`.
Each
is bounded at 30 s (`_PROBE_TIMEOUT_S`). `subprocess.run` kills a probe that runs longer, and that
reading is an ERROR. The Linux row can so take twice that bound. The bound is on the probe, not
always on the call. On Windows, after the kill, `subprocess.run` waits for the probe's output pipes
to close, so a process the probe started that still holds them would keep the call waiting past
30 s.

**The tray opens files and URLs through Windows.** `os.startfile`, and `webbrowser.open` on Windows,
run whatever program is registered for the file type or URL scheme. The tray opens its log file,
`tray.toml` and the web console this way. What holds it: the console address must be a plain `http`
or `https` URL with a host before it reaches the browser. View Log opens only a `.log` or `.txt`
file on a local, unmapped drive, so a log path from `tray.toml` or the service's registry cannot
make it run a `.bat` or `.lnk`. [`TRAY.md`](TRAY.md), *What "View Service Log" will open*, states
the full rule. That rule does not stop every contact with a network host. At least two paths still
reach one:

- When the tray builds its menu, it checks whether the configured log path exists, before any of
  View Log's checks. So a network path in `log_path` reaches that host each time the menu opens.
- When View Log resolves a local symbolic link that points at a share, the tray contacts that share
  before it refuses the path. Planting one needs write access to the log's own folder.

`tray.toml` itself opens with the signed-in user's own rights.

---

## 5. Native library calls

25 modules import `ctypes` to call into C libraries. Most are Windows platform work that has no
pure-Python equivalent:

- Credential and key storage: `secrets_dpapi.py`, and `store/crypto.py`, which tries to pin key
  material in memory so it is not paged to disk, and to wipe it after use
- File owner and permission checks: `config/wiring.py`, `auth/anchor_path.py`, `store/store.py`,
  and `win32_sid.py`, the SID calls the first two share
- Config edit owner check: `config/atomic_edit.py`, which calls at least `advapi32`'s
  `ConvertStringSidToSidW`, on a SID string
- Backup staging owner probe: `pipeline/dr_backup.py`, which on Windows creates the probe it learns
  a staging root's owner from with `kernel32`'s `CreateFileW`, with a protected access list built by
  `advapi32` attached and `CREATE_NEW`, and reads that probe's owner, a staging root's, and its own
  lock file's from the open handle with `advapi32`'s `GetSecurityInfo`, never by path, so a rename
  in the staging root cannot choose the owner a sweep goes by (BACKLOG #4988). When no probe can be
  made, it calls at least these as well (BACKLOG #6633): `kernel32`'s
  `GetVolumeInformationByHandleW` and `ntdll`'s `NtQueryVolumeInformationFile`, through
  `restricted_file.py`'s reader, on the open handle, for the volume; and `advapi32`'s
  `OpenProcessToken`, `GetTokenInformation` and `ConvertSidToStringSidW`, then
  `ConvertStringSecurityDescriptorToSecurityDescriptorW` and
  `ConvertSecurityDescriptorToStringSecurityDescriptorW`, for the process token's default owner in
  the form an owner read gives. POSIX reads `fstat` of each one's open descriptor, and on Linux, for
  the volume, calls the C library's `fstatfs` through `ctypes`, by `restricted_file.py`'s reader
- Key file creation: `restricted_file.py`, which on Windows calls at least `kernel32`'s
  `CreateFileW` with the file's access list attached and `CREATE_NEW`, so a file that holds a key
  is restricted in the call that creates it and an existing file or link is refused. It asks
  `advapi32` to build that list and to resolve an account name to its SID. The new file's owner
  and access list are read back through the creating handle with `advapi32`'s `GetSecurityInfo`,
  never by name, and judged by the same exact check the key custody reads below make. A handoff
  file is made owned by Administrators in that same call, after `advapi32`'s
  `CheckTokenMembership` says this process holds that group enabled, and only for one account, which
  `advapi32`'s `LookupAccountSidW` must report as a user or computer account unless the SID has
  the shape of one service's own SID (`handoff_grantee_problem`). For a key custody file the
  volume is read through the creating handle too, with `kernel32`'s
  `GetVolumeInformationByHandleW` and `ntdll`'s `NtQueryVolumeInformationFile`, and a file on
  anything but a local NTFS or ReFS disk is removed while still empty. Creating the file on POSIX
  needs no `ctypes` of its own; it creates the file with `O_CREAT | O_EXCL` and mode `0o600`, and
  on Linux removes a POSIX access control list the file inherits from its directory before writing
  to it. For a key custody host file it first asks the C library, through `ctypes`, for the file
  system of the still-empty file (`linux_file_system_type`, below), and removes the file unless
  that file system is on an allowlist (`LINUX_HOST_FILE_SYSTEMS`)
- Key custody file reads: `store/custody.py`, which on Windows opens a host or handoff key file with
  `kernel32`'s `CreateFileW`, `FILE_FLAG_OPEN_REPARSE_POINT` and a share mode that admits only other
  readers, so a link is opened as itself and the file at that name cannot be replaced while it is
  checked, and `GetFileType` refuses anything but a disk file (vault BACKLOG #3411). Its owner and
  access list are read through that handle with `advapi32`'s `GetSecurityInfo`, and its volume
  with `kernel32`'s `GetVolumeInformationByHandleW` and `ntdll`'s `NtQueryVolumeInformationFile`
  (`restricted_file.key_file_handle_problem`), never by name. To consume a handoff,
  `consume_handoff_file` opens it with DELETE as well, and once the service has converted it,
  deletes it through that same handle with `kernel32`'s `SetFileInformationByHandle`, POSIX
  semantics first and the classic disposition where the volume has none
  (`restricted_file.delete_through_handle`), so the file deleted is the file read. On Linux it
  opens the file with `O_NOFOLLOW` and reads its mode, owner, group and POSIX access control list
  from the open descriptor. It asks for that descriptor's file system through
  `restricted_file.linux_file_system_type` (below), and refuses any file system not on the
  allowlist for that kind of file. Any other POSIX host opens none of these files
- Path checks: `tray/actions.py`, which asks `kernel32`'s `GetDriveTypeW` whether the drive letter
  of `log_path` or `repo_path` is a mapped network drive. It asks each time the tray menu is built,
  and again before View Log opens the file, so it can refuse one before touching it. And
  `transports/database.py`, which calls `GetDriveTypeW` and `QueryDosDeviceW` as inputs to the
  best-effort remote-path check on a generic ODBC file keyword (BACKLOG #2705). And
  `restricted_file.py`, which on Windows asks `kernel32`'s `GetDriveTypeW` whether a volume the
  walk of a key file's path reaches is a mapped network drive, and may load `mpr` to ask
  `WNetGetConnectionW` which share such a drive is mapped to (vault BACKLOG #5657). And
  `engine_secrets.py`, which on Windows asks `kernel32`'s `QueryDosDeviceW`, through the loader
  `auth/anchor_path.py` holds, what the drive letter of the secrets directory stands for, so at
  least a `subst` drive, and a drive defined by a raw NT target with a folder past its device, are
  refused. A target in the form of a network redirector's answer for that same drive letter is
  read as a share and passed, at any folder depth
  ([ADR 0214](adr/0214-a-secrets-directory-and-one-accessor-for-the-engine-s-secret-class-settings.md),
  vault BACKLOG #4708)
- Process and job control: `proctree.py`, which kills a child together with every process it
  started. Where it cannot set up the job or signal the group, its callers fall back to killing
  only the child, and a failed job setup or group signal logs a WARNING. The sandbox worker and
  the disaster-recovery takeover hook use it. On Windows it puts
  the child in a `kernel32` job object that ends the whole tree. The takeover hook starts
  suspended, so it joins the job before it can start anything, and `ntdll`'s `NtResumeProcess`
  then lets it run (vault BACKLOG #2622). POSIX needs no `ctypes` for this; the child leads its
  own process group, which gets `SIGKILL`
- Drop-folder confinement: `transports/file.py`, which on Windows calls `kernel32`'s `CreateFileW`
  with `FILE_FLAG_OPEN_REPARSE_POINT`, so it opens each path part as itself rather than through a
  link or junction, `GetFileInformationByHandleEx` to refuse a part that is one, and
  `GetFinalPathNameByHandleW` to confirm where the file it opened really is (BACKLOG #2507, #2535).
  It then moves and deletes the file through that handle with `SetFileInformationByHandle`, so the
  act cannot be redirected after the check. POSIX needs no `ctypes` for this; it opens each path
  part with `O_NOFOLLOW` and acts relative to the opened directory. The disaster-recovery backup's
  staging fail-safe, which empties the files a failed backup left in its staging directory, calls
  these same helpers on Windows rather than `ctypes` of its own. It holds each directory, opens each
  file as itself, and refuses a link or junction. It confirms that file lies under the staging
  directory before its filter serves it, except in the cases the backup staging row of
  [PHI.md section 2](PHI.md#2-where-phi-lives--data-at-rest-inventory) names, where the filter
  serves first. A deduplicated, cloud or tiered file is then truncated through a second open by
  name, which must reach the same file (BACKLOG #2420, #4992)
- Service, tray and shell integration: `service.py`, `service_status.py`, `tray/app.py`,
  `tray/winsvc.py`, `tray/winshell.py`, `tray/instance.py`, `tray/branding.py`
- Diagnostics: `crashdump.py`
- Start-up code check: `startupcode.py`, which on Windows opens each directory the interpreter
  reads start-up code from with `kernel32`'s `CreateFileW`, asking only for the right to add a
  file or a folder. Those are the site directories and every directory on the engine's import
  path, which its Python children share. Windows runs
  its own access check against the engine's token, so the engine learns whether its account
  could plant start-up code there. Nothing is created or changed. POSIX needs no `ctypes` for
  this; it asks `os.access` (vault BACKLOG #2701)
- Alternate file credentials: `transports/wincred.py`, covered in section 6

**What holds them.** Every library whose code runs is loaded by a name fixed in the code, never by a
path from configuration. On Windows that is a system library such as `kernel32` or `advapi32`. The
non-Windows loads include at least `store/crypto.py`, which reaches the C library already loaded
into the process to call at least `mlock` and `munlock`, and
`restricted_file.linux_file_system_type`, which reaches the same library on Linux to call
`fstatfs64` or `fstatfs`. Both reach it with `CDLL(None)`, which opens the process's own symbols and
loads no new library. One load takes a computed path: `tray/branding.py` opens the tray's own
launcher with `LoadLibraryExW`, but as a data file, to read its version resource, so none of that
file's code runs. Most sites declare argument and return types before the call, so a wrong-width
argument fails at the boundary rather than corrupting the stack. Not all do: at least `service.py`,
`service_status.py` and `store/crypto.py` make some calls without declared types, and so does
`restricted_file.py` for `GetDriveTypeW`.

---

## 6. One path changes who a thread is

`transports/wincred.py` reaches a Windows file share under credentials other than the service
account. The sequence is `LogonUser` to get a token, `ImpersonateLoggedOnUser` to apply it to the
current thread, the file operation, then `RevertToSelf`.

**Why it is built this way.** Windows caches one credential set per host per session, so two
connections to the same server under different accounts would collide. Per-thread impersonation
keeps them apart. The logon type requests no privilege the service account does not already hold.

**What holds it.** Three things. The work runs on a dedicated worker thread rather than the shared
pool, so an impersonated identity cannot leak into unrelated work. `RevertToSelf` runs in a
`finally` block. And the whole path is off unless a connection configures alternate credentials.

`config/wiring.py` also opens the current process token, to read it. It does not change it.

---

## 7. The parsers accept input an attacker chooses

Message payloads, partner replies, uploaded files, browser requests and archives all arrive from
outside. So do replies and sample files the VS Code extension reads. The tables below list at least
the parsers that read them. `CLAUDE.md` states the rule
this follows:
**treat all message content as untrusted data, never as instructions.**

**The HL7 parser is deliberately tolerant, and that is not a defect to fix.** Real clinical traffic
is not conformant. A sending system that has worked for fifteen years will send a segment no
specification allows, and refusing it drops patient data on the floor. So the fast path
(`parsing/peek.py`, the built-in parser of ADR 0054) accepts what it is given, and strict validation (`parsing/validate.py`,
hl7apy) is opt-in per connection.

**Nobody should reach a passing security grade by making the parser strict.** That would trade a
real clinical requirement for a paper control.

**What holds it instead.** Bounds and hardening, not rejection:

- Two pre-parse caps in `parsing/peek.py`, both checked before any parsing happens: a 16 MiB
  whole-message byte ceiling matching the MLLP and file ingress caps, and a 10,000-segment
  count ceiling. A pathological message is refused cheaply rather than walked whole. Either
  cap can be disabled per connection, which is the operator's choice to make.
- XML hardening in `parsing/xml/harden.py` against external-entity and entity-expansion attacks,
  with the lxml posture recorded in ADR 0015 and ADR 0122.
- defusedxml's refusal of entity declarations, and of DTDs where the call site asks for that, at
  the `xml.etree` parse sites: at least `RawMessage.xml()`, the Corepoint import and the SVG
  sanitizer. It comes from a copy vendored in `_vendor/defusedxml/`. The SOAP gate in
  `transports/soap.py` hardens its own `xml.sax` parser instead.
- A pinned pydicom floor in ADR 0025 that excludes a known path-traversal issue.
- Directory-listing names from a remote share checked as single safe path components before they
  are joined, so a partner cannot return a traversal sequence.

**How the parser list is found.** A test reads the code, so the list comes from the tree, not
from memory. You can re-run the same scan over `messagefoundry/`, `messagefoundry_toolkit/` and
`messagefoundry_webconsole/`. A module is a parse site when its syntax tree holds at least one of
these:

1. An import, at any depth, of a format library: `hl7`, `hl7apy`, `lxml`, `defusedxml` (or the
   engine's vendored copy, `messagefoundry._vendor.defusedxml`), `xml`,
   `xmlschema`, `signxml`, `pydicom`, `pynetdicom`, `pyx12`, `fhir.resources`, `fhirpathpy`,
   `cbor2`, `webauthn`, `spnego` (the module the pyspnego package installs), `csv`,
   `email.parser`, `email.feedparser`, `pickle`, `marshal` or `shelve`.
2. A JSON decode: a call to `json.loads`, `json.load` or the engine's `json_loads_or_refusal`, or
   any `.json()` method call.
3. A form, header or mail decode: a call to `parse_qs`, `parse_qsl`, `parse_http_list`,
   `parse_keqv_list`, `message_from_bytes` or `message_from_string`.
4. A hand-written byte parser: `split`, `rsplit`, `partition`, `rpartition`, `find`, `rfind`,
   `index` or `rindex` called with a bytes literal first, or any `unpack`, `unpack_from` or
   `iter_unpack` call.
5. An inbound connector: a call to `register_source`.
6. A certificate or key decode: a call to any function whose name starts `load_pem_`,
   `load_der_` or `load_ssh_`, or to `load_key_and_certificates` or `load_pkcs12`.

A hit inside a codec package under `parsing/`, such as `parsing/xml/`, counts for the whole package.
Every parse site the scan finds sits in exactly one of the first two tables below. The first holds
the modules where any code reads input from outside the engine, whichever call the scan matched.
The second holds the ones that read only what the engine wrote itself, what an operator supplied,
or, for the dependency audit, a requirements lock from the repository being checked. On a pull
request run that lock comes from whoever opened the pull request. The third table lists
hand-written parsers the patterns cannot see, found by reading the code.

**One rule decides a hand-over.** Some modules only hand outside input to other code. Such a module
is in the first table when it hands the input to a parser. A parser here is a format library, a
module under `parsing/`, or a module in the hand-read table. The module is in the second table when
it hands the input only to other engine code, which picks the parser. A module that does both is in
the first table. The rule places at least these modules:

- `pipeline/wiring_runner.py`, first. It hands each received body to `pipeline/ingress_guards.py`,
  and an HL7 body to `parsing/peek.py`.
- `pipeline/dryrun.py`, first. It reads fixture files itself, and hands bodies to `parsing/`.
- `pipeline/refused_body.py`, first. It hands a refused body to `pipeline/ingress_guards.py` and
  `parsing/`.
- `store/store.py`, `store/postgres.py` and `store/sqlserver.py`, first. Each hands a stored
  message body to `parsing/binary.py`.
- `transports/loopback.py` and `transports/passthrough.py`, second. They hand their bodies to the
  engine's intake.
- `__main__.py`, second. It hands at least dry-run fixtures to `pipeline/dryrun.py` and
  `pipeline/dryrun_trace.py`, and a backup to `pipeline/dr_backup.py`. The toolkit's
  `messagefoundry_toolkit/__main__.py` hands a Corepoint export to
  `messagefoundry_toolkit/corepoint_import.py` the same way.
- `auth/service.py`, second. It hands an identity provider's token to `auth/oidc/`, and a passkey
  response to `auth/webauthn.py`. The first table's identity provider and passkey rows cover them.

The scan leaves some parsing out on purpose, and it has limits:

- `tomllib` is not in pattern 1. It reads at least service settings, connection files, environment
  value files, de-identification rules, the tray's settings, code sets and a reference sync's file.
  Of those, only the reference sync's file is known to come from another system. The code-set
  loader, `config/code_sets.py`, parses it, and is in the first table through its `csv` import.
- Libraries parse their own wire: uvicorn's HTTP server, the HTTP clients, TLS and `ldap3`. FastAPI
  decodes every other API request body as JSON, and checks it against a model before a route sees
  it. [`RISKY-COMPONENTS.md`](RISKY-COMPONENTS.md) covers those libraries. The engine's own HTTP
  inbound listener is hand-written, and it is in the first table. `ssl` also parses the
  certificates it loads itself, from a file path or from text in memory. Pattern 6 does not see
  those loads.
- A hand-written parser that makes none of these calls is missed by the scan. The third table holds
  the ones found by reading, and there may be more. A parser passed as a value rather than called,
  as in `asyncio.to_thread(json.loads, raw)`, is missed too. Parsing inside your own Routers and
  Handlers is yours (section 1).
- Archives and compressed streams have a scan of their own, in the list after these tables.

**Parsers that read input from outside the engine.**

| Input | Where it comes from | Modules |
|---|---|---|
| Inbound connectors | Whatever a sender or a polled source delivers. `transports/http_listener.py` reads the HTTP request line and headers itself. | `transports/file.py`, `transports/http_listener.py`, `transports/remotefile.py`, `transports/tcp.py`, `transports/x12.py`, `transports/database.py` |
| The intake path | Every received body. `pipeline/wiring_runner.py` is the shared ingress code. It hands each body to the decode and size guards, and an HL7 body to the peek, then to the parsers below. The live router and transform workers call the routing and transform core in `pipeline/dryrun.py` (`route_only`, `transform_one`), which hands each body to the parser for its content type. `pipeline/refused_body.py` decides what is stored of a body the listener refused, or a captured reply a loopback re-ingress refused, whole or as a head, and hands it to `pipeline/ingress_guards.py` and `parsing/` to build that form (vault BACKLOG #2608, #4796). The scan's match in `pipeline/refused_body.py` is different: JSON the engine wrote itself, in the message's metadata. | `pipeline/wiring_runner.py`, `pipeline/dryrun.py`, `pipeline/refused_body.py` |
| Dry-run fixtures | The sample and batch files a dry run reads, such as the `--messages` files of `messagefoundry dryrun`. A fixture may be captured traffic. `read_fixture` reads each file, and `split_messages` hands a batch file to `parsing/split.py` to split. The scan's match in this module is different: a JSON decode of a value it encoded a moment before. | `pipeline/dryrun.py` |
| A stored message body, when retention strips its documents | The body a sender delivered, decrypted from the store. Each backend's retention pass hands it to `parsing/binary.py`, in the hand-read table below, to strip its embedded documents. The scan's matches here are different: JSON the engine wrote itself. | `store/store.py`, `store/postgres.py`, `store/sqlserver.py` |
| HL7 v2 | An inbound connection. Strict validation is opt-in. The tolerant parser is hand-written, so it is in the hand-read table below. | `parsing/message.py`, `parsing/validate.py` |
| MLLP frames and HL7 acknowledgements | An inbound sender, or the partner an outbound delivers to | `transports/mllp.py` |
| JSON and FHIR payloads | An inbound whose content type is `json` or `fhir`. They are parsed when a Router or Handler asks, as with `RawMessage.json()`. | `parsing/message.py`, `parsing/fhir/` |
| XML and SOAP | An inbound payload, a SOAP body fragment built from a message, or a partner's SOAP fault reply. `_vendor/defusedxml/` is the vendored defusedxml copy the stdlib-parser sites parse through. | `parsing/message.py`, `parsing/xml/`, `_vendor/defusedxml/common.py`, `_vendor/defusedxml/ElementTree.py`, `transports/soap.py` |
| X12 | An inbound whose content type is `x12` | `parsing/x12/` |
| DICOM | An inbound DICOM association or payload | `parsing/dicom/`, `transports/dicom.py` |
| A JSON payload for a database outbound | What a Handler built from a message | `transports/database.py` |
| An attachment inside a stored message, which may hold SVG: markup and gzip are read, and any other body has the head past its leading noise read for an `svg` start tag, which refuses it only under an SVG or HTML label | A sender, through the message. It is read when the attachment is downloaded. | `api/svg_sanitize.py` |
| An uploaded file | The body of `POST /uploads`, or of `POST /ui/uploaded-logs/upload`, which the same handler serves. `api/multipart.py` is a hand-written `multipart/form-data` parser (ADR 0134), and its own comment calls each part's header block attacker-supplied. The route needs the files-upload permission and step-up authentication. | `api/app.py`, `api/multipart.py`, `uploads.py` |
| A reference sync's file source | A file another system exports. `pipeline/reference_sync.py` re-reads it on a schedule and hands it to the code-set loader, and a dry run's reference preview in `pipeline/dryrun.py` does too. The same loader reads the code sets in the config directory, which are operator input. | `config/code_sets.py` |
| The sandbox child's replies | The child runs your Routers and Handlers, so the parent treats what it sends back as untrusted | `pipeline/sandbox.py`, `pipeline/_sandbox_codec.py` |
| Partner and service replies | A partner's HTTP reply headers, a REST peer's Digest challenge, a FHIR server, a DICOMweb server, a SMART token endpoint, the AI provider | `transports/bounded_read.py`, `transports/rest.py`, `transports/fhir.py`, `transports/dicomweb.py`, `transports/smart.py`, `transports/ai_broker.py` |
| Text a remote peer sizes | A reply field, a traceback or an error text, clamped and redacted before it is logged or shown | `redaction.py` |
| Replies from an engine address | Whatever answers at the address a client is given. It is meant to be the engine, but nothing proves that before the parse. | `apiclient/client.py`, `tray/probe.py`, `verify/smoke.py` |
| Identity provider replies | The OpenID Connect token response and key set, and an ID token's header and claims | `auth/oidc/flow.py`, `auth/oidc/jwks.py`, `transports/signing.py` |
| An HTTP 400 on the Transit audit MAC hop | The body of an HTTP 400 answering the audit chain's check of a stored row MAC (Transit `verify`, BACKLOG #2720), from whatever answers on that hop: at least Vault or OpenBao at `MEFOR_STORE_VAULT_ADDR`, or a proxy or firewall in front of it. The strict reply reader refuses a body over `MAX_VAULT_REPLY_BYTES`. What is read, and which error each outcome raises, is in at least `verify_audit_hmac`, `_refuses_only_version`, `_names_no_version_reason` and `_reply_errors`, which parses the body and holds the size bound it shares with the data-key decrypt (vault BACKLOG #6707). | `store/crypto_transit.py` |
| An HTTP 400 on the Transit data-key decrypt | The `errors` list of an HTTP 400 answering a decrypt of the store's data key, and the per-value `error` text of a 2xx batch reply (a batch Vault refuses is asked for value by value, and its body is not read), from whatever answers at `MEFOR_STORE_VAULT_ADDR`, a proxy or firewall in front of Vault included. Every entry of that list is read and compared, and the refusal counts as a tag refusal only when every entry is an AEAD authentication failure text. For a single decrypt, that reading decides at least whether the refusal is a cell tag failure or the cipher's plain refusal, and so whether the cell is audited and alerted, its row withheld from a list and its in-flight handoff dead-lettered rather than re-pended. So whatever answers on that hop can dead-letter the messages it is asked about. A batch result's per-value `error` changes only the class of the error the cipher-cell walk records, and so the class name its reason line shows, never containment, audit or alert. The strict reply reader refuses a body over `MAX_VAULT_REPLY_BYTES`, so the engine holds a body up to that bound; for a body hvac did not parse, only the JSON parse is skipped past `_REPARSED_BODY_MAX_CHARS`. The read is in at least `_reply_errors`, `_names_aead_failure`, `_is_aead_failure_text` and `TransitCipher._decrypt_batch` (BACKLOG #5650). | `store/crypto_transit.py` |
| A Transit batch reply | The `batch_results` list answering a batch encrypt or decrypt of stored values under the store's Transit data key, from whatever answers at `MEFOR_STORE_VAULT_ADDR`. The strict reply reader refuses a body over `MAX_VAULT_REPLY_BYTES`. A request of more than one value carries at most `BATCH_MAX_ITEMS` values and `BATCH_MAX_CHARS` characters of them (`store/crypto.py`); one larger value goes alone. The reply is checked in at least `_batch_replies`, `TransitCipher._decrypt_batch` and `TransitCipher._encrypt_batch` (vault BACKLOG #6706). | `store/crypto_transit.py` |
| A passkey response | A browser sends JSON with CBOR (Concise Binary Object Representation) inside. The `webauthn` library, from the optional `[webauthn]` extra, decodes the CBOR. | `auth/webauthn.py`, `messagefoundry_webconsole/routes/account.py` |
| A Kerberos sign-in token | The token a browser sends for Windows single sign-on, in its `Authorization: Negotiate` header. The API route decodes its base64, as the web console's `routes/sso.py` does, and pyspnego decodes the token. Kerberos sign-in is off unless configured. | `api/auth_routes.py`, `auth/ldap.py` |
| A TLS client's certificate | The certificate a TLS client presents, read again to find its issuer. The same module also decodes an operator's PKCS #12 file and certificate revocation lists. | `pki.py` |
| A partner's certificate | The recipient certificate a Direct outbound encrypts to. An operator names the file, but the partner issued what is in it. The module decodes it first, then checks it against the operator's trust anchor. It also reads the operator's own signing key. | `transports/direct.py` |
| Web console requests | The form bodies a browser posts, and the Content Security Policy reports it sends | `messagefoundry_webconsole/routes/_common.py`, `messagefoundry_webconsole/routes/connection_writes.py`, `messagefoundry_webconsole/routes/core.py`, `messagefoundry_webconsole/routes/monitoring_writes.py`, `messagefoundry_webconsole/routes/oidc.py` |
| A file from another system | A Corepoint export, read with `defusedxml` (section 2) | `messagefoundry_toolkit/corepoint_import.py` |
| A backup | The manifest and encrypted blocks `messagefoundry restore` reads. The archive list below says what bounds them. | `pipeline/dr_backup.py`, `store/backup_codec.py` |
| A config digest in the shared cluster store | Unsigned JSON in `cluster_config.config_digest`, which a node writes when it bumps the shared config version. A convergence reload reads it back through `shared_digest_of`, which caps its length before parsing and checks its keys and the types of its values. Nothing authenticates it. | `config/fingerprint.py` |
| The off-box audit tee line | An audit record's fields, which carry outside text such as a typed sign-in name, and its `detail`, which can carry an exception's text. For the C0 field scrub (vault BACKLOG #3045), the tee parses the `detail` and modelled sink readings of the tee line as JSON in some cases. To withhold a `recovery_wrap` value, it also parses at least the `detail` of an `audit.key_epoch` row, which only the engine writes, whose text holds that name and is no longer than the redaction window, and JSON text held in it that holds the name. The `emit_audit_tee`, `_tee_line` and `_withhold_detail` docstrings state the rules. | `store/audit_tee.py` |
| The app-log tail in a support bundle | The newest `.log` or `.txt` file (`_LOG_SUFFIXES`) directly under `[logging].log_dir` that `_log_candidates` does not pass over, read for the `app-log.txt` member of the zip `messagefoundry support-bundle` writes. The code does not check who wrote the file. The settings refuse at load a `[logging].file` inside `log_dir`, as the `file` row of [`[logging]`](CONFIGURATION.md#logging) says. Under NSSM the newest file can be at least the supervisor's capture of stdout, its capture of stderr, or a rotated capture, and any other file there with a log suffix can be newer. A capture can hold text no engine log filter saw; stream 1 of [`PHI.md`](PHI.md#logging-inventory-1611--1623) lists such text among its residuals. The log also carries outside text the engine logged, at least the text the off-box audit tee row above names. `_read_log_file` reads a bounded span from the end of the file (`_LOG_TAIL_MAX_BYTES`, whose comment gives the exact read) and, when the bound cuts into the file, finds the first line break in it to drop the cut line. When the cut leaves nothing but line breaks, the member is still written, holding the `MF-BUNDLE-LOG-003` code (`_diagnostic`) in place of a tail. Before it cuts the tail to its last lines, `_log_tail` masks PRIVATE KEY body lines across the lines of the read window, after the cut line is dropped (`mask_key_body_lines`, whose docstring lists at least the body lines that still print). `_log_tail` passes every string it returns through `redact_log_text`. That is a best-effort confidentiality pass, not a defence against hostile input: values survive it, and [`PHI.md`](PHI.md) stream 14 states the residual. | `support/bundle.py` |
| The app-log tail `GET /logs/tail` serves | The newest `.log` or `.txt` file directly under `[logging].log_dir`, which can hold what the support-bundle row above says. `_read_log_tail` picks it with its own listing, which follows a symbolic link and does not refuse a hard link, so it can read a file `_log_candidates` passes over. It reads the whole file, with no bound, splits it with `split_log_lines`, drops the off-box tee's audit copies for a reader who may not see them, masks PRIVATE KEY body lines across the page and the lines before it back to where a block covering the page could begin (`key_body_mask_from`, `mask_key_body_lines`), and passes each line it serves through `redact_log_record`. The route needs the `logs:view` permission. | `api/app.py` |

**Parse sites left out, and why.**

| Why it is left out | Modules |
|---|---|
| It reads rows or files the engine wrote itself: its store, the key custody host blob and the recovery wrap kept in its store (no command reads a wrap from an archive yet), audit details, approval requests and log spool. It also decodes JSON it encoded a moment before: each value in the sealed state and reference caches | `store/metadata.py`, `store/crypto.py`, `store/custody.py`, `store/sealed_cache.py`, `api/approvals.py`, `auth/audit_visibility.py`, `auth/channel_scope.py`, `auth/permissions.py`, `auth/service.py`, `auth/trust_anchors.py`, `log_spool.py`, `pipeline/security_signals.py` |
| It reads the responses the engine's own HTTP server writes | `api/protocol_headers.py`, `api/protocol_floor_selftest.py` |
| It reads what an operator supplies: service settings, the code sets in the config directory and edits to them, private key files, command-line JSON, the install's package metadata, a restore token file, the trust anchor files it chooses to trust, a systemd credential and a recovery key a person types | `config/settings.py`, `config/codeset_edit.py`, `keywrap.py`, `__main__.py`, `cli_common.py`, `integrity.py`, `pipeline/dr.py`, `auth/trust_anchors.py`, `store/custody.py` |
| It reads a hashed requirements lock from the repository being checked, never a received message: the engine's own locks in `security.yml`, a released line's lock at the tag a release names, an adopter's `requirements.lock` in the `audit-pin` job `messagefoundry-toolkit init` generates, or a lock a person names when running it by hand. On a pull request run the lock comes from whoever opened the pull request, and so do the workflow and the script that read it. It decodes the file as pip does, so a coding declaration in the lock picks the codec, which can be any text codec this Python knows; a declaration naming a codec that is not a text codec, such as `zlib`, `hex` or `rot13`, is refused. It splits each requirement line into its pin, marker, options and comment, to write a copy with the markers removed for `pip-audit`. It is a command run in CI or by hand; the engine never calls it. | `security/audit_all_platforms.py` |
| It is an inbound whose own code reads nothing. The timer emits a body an operator configured. The loopback and pass-through inbounds take bodies the engine hands over: a partner's captured reply, or a Handler's output. Those bodies are outside input, and the parsers in the first table read them. | `transports/timer.py`, `transports/loopback.py`, `transports/passthrough.py` |
| It parses no input. It builds messages or reads `hl7apy`'s own schema tables. | `messagefoundry_toolkit/generators/_core.py`, `messagefoundry_toolkit/generators/siu.py`, `messagefoundry_toolkit/hl7schema.py`, `messagefoundry_toolkit/hl7structures.py` |
| It reads a URL an operator configures, never a received body: an outbound's or a `FhirLookup`'s `url` setting, the value its `env()` reference resolves to, and, for the settings views, any URL-named setting such as `proxy_url` and an `env()` default. It splits the query string with `urllib.parse` to name the parameters that look like credentials. At least the ASVS 14.2.1 warning and loosening entry, the `verify_tls = false` credential refusal (vault BACKLOG #3230) and the off-box cleartext credential refusal (vault BACKLOG #3533) use those names. For the settings views it also splits the whole URL by hand, with one regular expression, at every `?`, `&`, `#` and `;`, and percent-decodes each segment's name; a URL it finds a credential name in is withheld whole. It runs at least when a `Rest`, `Soap`, `FHIR`, `DICOMweb` or `FhirLookup` connection is built, in `messagefoundry check`, on `GET /security/posture` on a running engine and on each settings view (`GET /metadata`, `graph --json`). The warning, the reports and the views put no bound on the URL's length, because the operator wrote it. Some refusals read it only after `enforce_outbound_length_limits` has refused one over `MAX_OUTBOUND_URL_LEN`, and some before, at least a `FhirLookup`'s off-box cleartext refusal. It returns parameter names, never values, and returns nothing rather than raising on a URL it cannot parse. | `secretscrub.py` |
| It reads a URL an operator configures, never a received body: the value an `env()` URL setting resolves to. `_url_credential_part` takes the userinfo with `urllib.parse.urlsplit` and splits the query with `urllib.parse.parse_qsl`, to find the credential values the secret-rotation watcher fingerprints (vault BACKLOG #5513). The `connector_secret_env_values` docstring says which settings it reads and what is done with the values. | `config/wiring.py` |

**Hand-written parsers the patterns cannot see.**

| What it parses | Modules |
|---|---|
| MLLP and TCP frames, before any other code sees the bytes | `framing.py`, `mllpcodec.py` |
| HL7 v2, in the engine's own tolerant parser (ADR 0054). It reads every inbound HL7 body, and the de-identification tools read captured traffic through it. | `parsing/_builtin_hl7.py`, `parsing/peek.py`, `messagefoundry_toolkit/anon/hl7.py` |
| HL7 batch files, split into messages | `parsing/split.py` |
| The first bytes of a payload, to check its declared content type | `parsing/sniff.py` |
| An inbound text body, decoded with its connection's declared character set and checked for NUL bytes and size, before the HL7 peek or a Router sees it. A binary body is only size-checked and base64-carried. | `pipeline/ingress_guards.py` |
| Base64 binary carriage (ADR 0028). Also the base64 documents a sender embeds in HL7 OBX-5, which intake detaches, retention strips and delivery puts back. | `parsing/binary.py` |
| The separators of a captured HL7 message, before de-identification | `messagefoundry_toolkit/anon/surrogates.py` |
| The reply from a network time server | `logging_setup.py` |
| Decision records, for `messagefoundry-toolkit adr-analyze`. It reads each `[0-9]*.md` file at the top of the `--adr-dir` folder, `docs/adr` by default. Regular expressions pick out each record's status, acceptance criteria and open items. For each `tests/`, `fixtures/`, `samples/` or `harness/` path a criterion names, it checks whether that path exists under `--repo-root`. A linked path that climbs out of that root with `..`, or has a part named for a DOS device such as `NUL` or `nul.py`, is reported and not checked, on every platform. A symbolic link inside that root is still followed. Nothing bounds a record's size, so a record is only as trusted as its author. | `messagefoundry_toolkit/adr_analyze.py` |

The first two tables rest on a judgement about where each input comes from, and the test cannot
check that judgement. Re-read a row when its module changes what it reads.

**How the extension's parser list is found.** The VS Code extension's TypeScript gets a scan of its
own, over `ide/src` without its `test` folder, as in section 9. It reads by pattern rather than by
syntax tree, and skips whole-line comments. A file is a parse site when a line of it holds at least
one of these:

1. A JSON decode: a call to `JSON.parse`, or any `.json()` call.
2. A line split: a `split` call whose first argument is a string or regular-expression literal that
   holds `\r` or `\n`.
3. A character read: a call to `charAt`, `charCodeAt` or `codePointAt`.
4. A network read: an import of Node's `http`, `https`, `http2`, `net`, `tls` or `dgram` module,
   with or without the `node:` prefix, or a call to the global `fetch` or `WebSocket`.

Every file this scan finds sits in exactly one of the first two tables below. The third lists files
the patterns cannot see, found by reading the code. The scan's limits include at least these:

- VS Code decodes a webview's messages before the extension sees them, and Node parses its own
  HTTP, TLS and URL formats. Those are left out, as the Python libraries are. What a webview page
  may ask the extension to do is section 9's subject.
- A regular expression is not a pattern, just as `re` is not one for Python. So the scan misses a
  file that parses text only with a regular expression, or that splits it on a named constant.
- A parser passed as a value, as in `.then(JSON.parse)`, is missed. So is a character read by
  index, as in `line[3]`.
- A page script kept inside a TypeScript template string is read as TypeScript. A line split
  there is written with a doubled backslash, so the scan misses it.
- A call is read one line at a time. A `split` whose argument starts on the next line is missed.
  A line inside a block comment that does not start with `*` counts as code, as it does for the section 9 counts.
- A type-only import of a network module counts as a network read, though it reads nothing. So
  does a call to a local function named `fetch`.
- Scripts outside `ide/src` are not scanned, such as the webview script in `ide/media/`.
- The web console's browser scripts, in `messagefoundry_webconsole/static/`, are not scanned. They
  parse what the console's own origin sends them (section 10), and what the browser keeps for that
  origin.

**Extension parsers that read input from outside.**

| Input | Where it comes from | Files |
|---|---|---|
| Replies from an engine address | Whatever answers at the engine URL setting. The file's own comment says that is not necessarily the engine, and a plain `http` URL gets no TLS. The Python clients' replies sit in the first table above for that reason too. Unlike `apiclient/client.py`, this client puts no size cap on a reply before it parses it, and a POST has no timeout. | `engineClient.ts` |
| An HL7 sample, and what a dry run made of it | The sample file you pick, which [`CONNECTIONS.md`](CONNECTIONS.md) lists as an upload feature, and the output a dry run built from it. The Test Bench diff splits them into segments and fields by hand, and the Steps view pulls the segment names out of the sample. A saved test case's recorded output is diffed the same way. `hl7diff.ts` does the same job as `messagefoundry_toolkit/anon/surrogates.py` in the hand-read table above. | `hl7diff.ts`, `hl7scope.ts` |
| A path setting's folder and file names | The path settings, which a workspace's own `.vscode/settings.json` can set. The Windows name checks split the path into names and read each name's characters by hand, to find a trailing dot or space, a colon, or a device name. The device-name check strips trailing spaces in linear time, because the value is the workspace's (BACKLOG #5404). | `workspaceContainment.ts` |

**Extension parse sites left out, and why.**

| Why it is left out | Files |
|---|---|
| It reads the JSON the MessageFoundry command line prints. The extension runs that command itself, and section 9 says when. Message content inside that JSON goes on to `hl7diff.ts`, in the table above. `connectionSchemaModel.ts` matches pattern 4 only because its caller passes it that command's result under the name `fetch`. | `cliJson.ts`, `connectionSchemaModel.ts`, `engineControlModel.ts`, `stepsModel.ts` |
| It reads your config source line by line, from the open editor or the config folder. That code runs when the engine loads it (sections 1 and 2), so reading its text trusts it no further. | `completionScope.ts`, `editorToolbar.ts`, `liveDebug.ts`, `stepsModel.ts`, `symbolIndex.ts`, `traceView.ts` |
| It reads your workspace's `.gitignore` and `.gitattributes`, to add the lines they lack | `sourceControl.ts` |
| It reads files that ship inside the extension: its HL7 schema tables and its snippets | `hl7schema.ts`, `insertElement.ts` |
| It reads a value you typed into the extension's connection form | `connectionForm.ts` |
| Its page script reads, as JSON, the text in a connection editor field that is a table or held a table or array. That text is at least the recorded value from your config, what you typed over it, and a choice the schema offered. Text that does not parse is posted trimmed, for the engine's validator to judge. | `connectionEditorWebview.ts` |
| It reads back the saved Test Bench collections it stored itself, as JSON, in VS Code SecretStorage. It checks each collection's shape and drops a malformed one. The case bodies inside go on to `hl7diff.ts`, in the table above, when a collection is rerun | `collectionStore.ts` |
| It takes the first line of hover text it built, for a menu title. That text can carry words from the engine's reply, which `engineClient.ts` already parsed. | `statusBar.ts` |
| It splits what the MessageFoundry command line and git printed into lines, to put a time stamp on each for the "MessageFoundry Checks" output. It reads nothing out of them. | `checksLog.ts` |
| It reads the characters of the Test Bench Debug program's text, which the extension holds itself, to name the program's file by a checksum (BACKLOG #5409) | `testBenchDebugProgram.ts` |
| It lower-cases the first letter of a promote notification sentence, which always starts with its own words | `promoteOutcome.ts` |

**Extension files that parse text the patterns cannot see.**

| What it reads | Files |
|---|---|
| The code you are typing, matched with regular expressions to offer completions | `completion.ts` |
| Its own page's menu values, matched with a regular expression | `wiringMapWebview.ts` |

Neither reads input from outside, and there may be more files like them.

**Archives and compressed streams are parsed too.** A small input can expand into a huge one, and
an archive names its own members, so each reader below bounds both. These modules import an archive
or compression library:

- `parsing/compression.py` (ADR 0123) decompresses gzip, zlib-deflate and zip from partner feeds.
  The File connector's `decompress=` option uses its gzip reader, and a Handler may call any of the
  three. Every decompress call must name an output ceiling, or pass `None` on purpose for none. The
  reader enforces a ceiling as it goes, so a decompression bomb stops there rather than expanding
  in memory. A trial pass that keeps no output checks the byte ceiling, and for gzip the member
  cap, before the real decompression starts (BACKLOG #1129). The File
  connector's ceiling, `max_decompressed_bytes`, defaults to 64 MiB; setting it to `0` turns it off.
  A connection with `decompress=` set and that ceiling off logs one warning when it is built.
  Its gzip member cap, `max_decompressed_members`, defaults to 1024 and cannot be turned off.
  A zip is refused whole for at least too many members, duplicate or overlapped members, bytes
  before or after the archive, or an entry compressed with any method but STORED or DEFLATED. The
  ceiling holds as it goes only for those two methods, because stdlib `zipfile` does not bound one
  read's output for the others (BACKLOG #5535). Each member's name must be a safe relative path, and its bytes must match the
  type its extension names. A zip member's name must also pass the Windows name check,
  `windows_member_name_reason` in `parsing/sniff.py`, which refuses at least a colon, a component
  ending in a dot or space, a reserved device name such as `con.hl7`, and a character Windows
  refuses in a name (BACKLOG #5369). Members come back as bytes in memory; this module writes no
  file.
- `parsing/dicom/_inflate.py` bounds a deflated DICOM object's inflate before `pydicom` reads it,
  because `pydicom` would otherwise inflate the whole stream with no limit.
- `parsing/dicom/_deps.py` imports `zlib` only to name `zlib.error` in the tuple of parse errors
  that the DICOM parsers turn into a `DicomError` (BACKLOG #5803). It calls nothing in `zlib`,
  decompresses nothing and opens no archive, so it has nothing to bound.
- `pipeline/dr_backup.py` reads a disaster-recovery backup, which is a tar archive, on
  `messagefoundry restore` and `restore-verify`. `_extract_member` never uses a member's stored name
  as a path: it streams the store member into one fixed file name. The reader accepts only an
  uncompressed tar, and both a member's declared size and the bytes actually read are capped. With
  `--config-to`, the restore writes the archive's config files under their own relative names. Each
  name must pass the archive-member safe-path check, `archive_member_name_reason`, and must resolve inside the destination.
  The restore uses only that check: it does not run the Windows name check,
  `windows_member_name_reason`.
  A member-count cap and a total-size cap apply too. An encrypted backup must decrypt with a store
  key, and every block of it must authenticate, so a tampered one fails before anything is
  extracted. With a store key configured, a plaintext backup is refused; one restores only on a
  machine with no store key.
- `api/svg_sanitize.py` inflates a gzip attachment on download, since an SVGZ file is a gzipped SVG
  (BACKLOG #2391). ADR 0105's correction of 2026-10-07 states the bounds and the rules; read them
  there. In short, the inflate is bounded as it goes, so it never expands in memory past the bound,
  but a small stored gzip can still drive an inflate and a parse of nearly that much. A first
  content byte other than `<`, in the head or in the whole output, marks the body as not markup.
  It is then served as stored unless its label is SVG or HTML and the 64 KiB from that byte on
  hold an `svg` start tag (BACKLOG #3257). The
  route refuses with HTTP 422 in at least these cases: damage the inflate reaches, such as a corrupt
  block, a failed check, a member cut short, too many members, or stray bytes between or after
  members; markup larger than the bound; SVG it cannot sanitize; SVG below a root that is not
  `svg`; and an `svg` start tag in SVG- or HTML-labelled bytes that are not markup, plain or
  gzipped. A sanitized SVG inside is served gzipped again. The inflated bytes stay in memory; nothing
  is written to disk, and the stored attachment is never changed.
- `support/bundle.py` only writes a zip, the support bundle. It reads none.
- `transports/dicom.py` imports `zlib` only for its CRC-32 and Adler-32 checksums. The DICOM SCU's
  `_unanswered_key` keys its count of unanswered stores by an outbound object's length and both
  checksums. It decompresses nothing and opens no archive, so it has nothing to bound.

---

## 8. The Windows service scripts change machine security settings

Each script in `scripts/service/` runs from an elevated PowerShell and stops at once without
administrator rights. What each one grants or changes:

| Script | What it grants or changes |
|---|---|
| `install-service.ps1` | Copies NSSM into `C:\Program Files\MessageFoundry\nssm`, or the administrator-only folder `-NssmDir` names. Registers the engine as a Windows service through NSSM, and sets the account it runs as. An account with no password, such as the default virtual account, gets "Log on as a service" through a `secedit` rewrite of local security policy, made in a new administrator-only folder under the Windows folder's `Temp`. Rewrites the permissions and owner of the data directory, and grants read on the config directory. With `-LockConfigDir`, instead rewrites the permissions and owner of the config directory and the folders it locks with it, and of the files and folders in them (see below). Sets the service's privilege list and its SID type. With `-EngineWheel`, first builds the engine install under `C:\Program Files\MessageFoundry\engine`: it runs the `-BasePython` interpreter and pip as administrator, installing the `requirements.lock` and engine wheel it checks against `-RequirementsLockSha256` and `-EngineWheelSha256`, binary wheels only ([`SERVICE.md`](SERVICE.md), *Install the engine where only administrators can write*). |
| `uninstall-service.ps1` | Removes the service. With `-RemoveLogonRight`, rewrites local security policy with `secedit` again, to take "Log on as a service" back, working in a new administrator-only folder under the Windows folder's `Temp`. With `-RemoveAccountAces`, removes the account's permission entries from the data and config directories. |
| `install-net-helper.ps1` | Registers `mefor-net-helper` (ADR 0056) as a service running as LocalSystem. It listens on the named pipe `\\.\pipe\mefor-net-helper` and adds or removes one floating IP address by running `netsh`. |
| `uninstall-net-helper.ps1` | Removes the helper service. With `-ReleaseAddress`, first asks the helper to remove the floating address from this machine. |
| `import-db-ca.ps1` | Adds the CA certificates in one file to the machine stores `Cert:\LocalMachine\Root` and `Cert:\LocalMachine\CA`. Which CA goes where, and what each store is a trust anchor for, is in [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) section 5.2. What makes it refuse the whole file and import nothing is stated once, in the help block at the top of the script. With `-WhatIf` it only shows what it would add, and runs without administrator rights. |
| `measure-store-access.ps1` | A measurement script, in the assessment's operator-run scope. [`ASVS-ASSESSMENT-METHOD.md`](ASVS-ASSESSMENT-METHOD.md) section 2 puts this folder in by its scope sentence, and names this script in by owner ruling of 2026-10-05. It measures whether the service account and the operator can both open one store; it is not a deployment step. It installs and uninstalls the service, and deletes the `-DataDir` it is given before it starts. Run it only on a disposable host: with its default `-ServiceName`, it would take over and then remove an engine service installed under that name. It also runs `python` from `PATH` while elevated. Unless `-AppExe` names another, it also takes the `messagefoundry` command from `PATH` (`Get-Command messagefoundry`) and runs it while elevated, at least for `gen-key`, which mints the run's store key, and `protect-key`, which writes the service's key file. The `python` probe starts import the engine's own code from whatever install that `python` finds, whatever `-AppExe` says. In the CI job `windows-service-smoke`, whose install step installs the engine editable, both are the checkout's. The installer's check of the engine install ([`SERVICE.md`](SERVICE.md), *Install the engine where only administrators can write*) never covers the `python` starts, and covers `protect-key` only when `-AppExe` names the launcher it checks; `gen-key` runs before the installer does. So whoever could write a folder on `PATH`, or the install those commands load, would run code as administrator and would see the store key. The `protect-key` start is handed that store key in its environment, as `MEFOR_STORE_ENCRYPTION_KEY`, which is cleared after it exits. So are at least the `python` probe starts that screen the password and provision the administrator. Those starts and the probe start that signs in are also handed, as `MEFOR_W0_ADMIN_PASSWORD`, the synthetic administrator password, or for the screen each candidate it tries. Without `-AppExe`, the service itself runs the engine in the installer's default install root, not the `PATH` `messagefoundry`. It runs NSSM only by full path, from the `-NssmDir` it hands the installer, so it runs the copy the installer checked. The CI job `windows-service-smoke`, which runs this script, runs NSSM the same way. |

**The run-as account is the setting to look at hardest.** `install-service.ps1` defaults to a
least-privilege virtual account, `NT SERVICE\<ServiceName>`, with no password. `-AllowLocalSystem`
opts out, and the engine then runs as LocalSystem, the most privileged local account. Section 1
then means that whoever can write the config directory can run code as LocalSystem.
`-ServiceAccount` names any other account, such as a group managed service account.

**The installer also limits the service's token, and the same switches loosen that.** It sets a
one-entry privilege list for every account. When the service runs as its own virtual account it
also sets a restricted service SID, so a grant to `Users` or `Authenticated Users` no longer lets
the engine write. `-SkipRestrictedServiceSid` opts out of the restricted SID: the engine can then
write wherever its account, or any group the account is in, can. `-AllowLocalSystem` has the same
effect, and so does `-ServiceAccount` when it names any account but the service's own virtual
account, because the installer sets the restricted SID only for that one. The restriction does not
contain code that runs inside the engine.
[SERVICE.md](SERVICE.md#restrict-the-service-token) says what such a token may write, what the
restriction covers and what it does not.

Other switches on `install-service.ps1` change more than the service:

- `-LockConfigDir` turns off permission inheritance on the config directory and limits it to
  SYSTEM, Administrators and the service account. It also makes Administrators the owner of the
  directory and of each file and folder in it that it does not skip, and resets each one's
  permissions to inherit from the directory, discarding the entries it carried itself; nothing
  records them. [SERVICE.md](SERVICE.md#lock-down-the-config-directory-config-2) says which items
  it skips. The switch does the same to the value file's folder, and to the settings file's folder
  when that holds no other folder ([SERVICE.md](SERVICE.md) says when).
  Without the switch, the script only adds a read grant.
- `-SuppressCrashDumps` writes machine-wide Windows Error Reporting keys under `HKLM`. They are
  keyed by program name. So they affect every process with that name on the machine, not only the
  engine.

**The installers run NSSM only from a folder administrators alone can write, and only a checked
copy.** `install-service.ps1` keeps the service's `nssm.exe` in `-NssmDir`,
`C:\Program Files\MessageFoundry\nssm` by default. It makes any folder it creates there
administrator-only. It then reads the owner and permissions of the file, its folder and each folder
above it, stopping below the drive root. It refuses when anyone else can write to or rename any of
them. It
fills the folder from `-NssmPath`, from `PATH`, or by downloading NSSM. It checks a download against
a fixed SHA-256 hash of the archive. Every copy, from any of those places, must also match a fixed
SHA-256 hash of `nssm.exe` itself before it is copied in. The installer refuses a `-NssmPath` copy
that does not match, and a copy already in the folder that does not match. It skips a `PATH` copy
that does not match, and downloads instead. Each message names both hashes. It then points the
service's registration at that copy, quoted, and reads it back. On a reinstall that replaces
whatever `nssm.exe` an earlier registration named. If it cannot, it disables the service.

The copy used to be cached in the data directory, where the engine's service account can modify
files. From there, code running as the engine could have replaced it, planted a library beside it,
or redirected the folder, and the next install would have run the result as administrator. A hash
check alone would have caught only the first of those three.

**The uninstall scripts run no NSSM at all.** Windows stops the service, and `sc.exe` removes it.

`install-net-helper.ps1` downloads nothing. It copies `mefor-net-helper.exe` from `-HelperSource`,
and `nssm.exe` from `-NssmPath` or `PATH`, into the helper's folder. `nssm.exe` must match the same
fixed hash. `mefor-net-helper.exe` must match `-HelperSha256`, a hash the operator has to pass.
This repository pins none for it, because each release builds the helper again. The script checks
each file before the copy. It checks the installed copies again, and deletes both if either fails,
or disables the service when it cannot delete them. It points the registration at the checked
`nssm.exe`, quoted, and reads it back. It prints the helper's signature status without requiring
one. It then starts the helper as LocalSystem.

**At least these gaps remain.** The hash check covers only the `nssm.exe` the two installers run
and register. Nothing checks an `nssm.exe` an administrator runs by hand, such as one on `PATH`.
`Start-Service` and `Restart-Service` need no NSSM. To run
NSSM by hand, use the checked copy in `-NssmDir`, or in the helper's folder, by its full path. That
copy was checked when it was installed, and it stays safe only while its folder is
administrator-only. `-HelperSha256` is only as good as the channel the operator took it from. With
`-AllowBroadAcl`, whoever can write the helper's folder can swap a binary, plant a library beside
it, or edit its configuration file, both between runs and during one.

It also runs the engine's `messagefoundry.exe`, from the repository's `.venv` unless `-AppExe`
names another, to read the address settings. It checks no hash on that program, and it runs it
elevated. So a planted `messagefoundry.exe` on that path would run as administrator.

**What holds the helper.** It refuses any request that names a different address, interface or
mask from the ones in its configuration file. It hands Windows only the values from that file. Its
pipe refuses network callers. Besides administrators, it admits only the engine service's own
account, or the account named with `-ClientAccount`. The installer refuses an install folder that
another account can write to or owns. It also refuses one whose permissions it cannot read. Whoever
can write there could replace a program that runs as LocalSystem. `-AllowBroadAcl` overrides that
refusal. The helper runs `netsh` from the system directory, never from `PATH`. Nothing in the
engine calls the helper yet.

**What holds the certificate import.** Every program on the machine trusts the machine store, not
only the engine. So a CA added there can vouch for any server. The script shows the certificate's
subject and thumbprint before it imports, and supports `-WhatIf`. It also accepts a `.p7b` bundle,
which it shows as one certificate but imports whole. So check every certificate in a bundle first.
SQL Server's ODBC Driver 18 reads only the machine store, so a SQL Server behind a private CA needs
this step. PostgreSQL can instead pin a CA file with `[store].ssl_root_cert`, which changes nothing
machine-wide.

The uninstall scripts leave most changes in place by default, and print a list of what is left
with the command that clears each item. "Log on as a service" stays by default because a shared
account may need it for other services.

---

## 9. The VS Code extension starts processes and runs webview scripts

The extension in `ide/` runs in VS Code with your own rights. These counts are over `ide/src`,
leaving out its `test` folder:

| Surface | Call | Sites | Files |
|---|---|---|---|
| Process starts | `execFile` | 5 | 3 |
| Terminals | `createTerminal` | 4 | 2 |
| Text typed into a terminal | `sendText` | 2 | 2 |
| Debug sessions | `startDebugging` | 1 | 1 |
| Links opened outside VS Code | `openExternal` | 3 | 3 |
| Webviews that run scripts | `enableScripts: true` | 14 | 13 |

**Process starts.** Node's `execFile` runs one program with an argument list and no shell.
`cli.ts` runs the MessageFoundry command line through a Python interpreter. It does so on its own,
not only when you ask. In a trusted workspace it runs `validate` and the graph and code-set reads
when the extension starts. It runs them again after you save a Python file or the config changes. Each of
those loads your config modules, so their top-level code runs each time (section 2).

Before it starts the engine, `statusBar.ts` runs that interpreter to check it, and to ask whether
an administrator account exists. What holds them: in a workspace you have not marked as trusted,
`cli.ts` refuses to run any interpreter. The extension never picks up a workspace `.venv` there,
and the engine start refuses there too. The interpreter setting, `messagefoundry.pythonPath`, is machine-scoped.
So a settings file checked into a repository cannot set it.

`git.ts` runs `git` for the source-control commands, and those do not check workspace trust. It
uses the path VS Code's own Git extension resolved. When that gives none, it runs `git` by bare
name with the workspace folder as its working folder. On Windows, that search may find a `git.exe`
in the workspace folder before the one on `PATH`, as section 4 says of the tray's `code` command.

**Terminals.** Two terminals run one program as the terminal's own process, with no shell reading
a command line: the engine's `serve`, and `provision-admin`. The other two type text into a shell:

- **MessageFoundry Setup** types each step of a generated setup plan with `sendText`, and runs it.
  It needs a trusted workspace and a yes in a dialog that lists every step first.
- **Install Git** types `winget install --id Git.Git -e` and does not press Enter. You run it
  yourself or close the terminal.

**Debug sessions.** The test bench's debug action starts a Python debug session. It runs
`messagefoundry dryrun` with `--show-phi` on one sample message, in a VS Code terminal. The config
folder it passes comes from the `messagefoundry.configDir` setting. To run it, the extension writes
a small Python program into its own global storage folder, under `testbench-debug`, and has the
debugger run that program. At least debugpy 1.8.0 and 1.8.21 put that folder at `sys.path[0]`, so a module
placed there shadows any module of that name the debuggee has not yet imported, the installed
`messagefoundry` package and the standard library included. The folder is not pruned, and nothing
checks its contents. `ide/src/testBenchDebugProgram.ts` says what it holds (BACKLOG #5409).

**Links.** `openExternal` hands a URL to the operating system, which opens it with whatever program
is registered for its scheme. The extension opens web console pages and the Git download page this
way. What holds it: the console links come from the engine URL setting. Each must pass a check that
allows only a web address before it reaches the operating system.

**Webviews.** Each script-enabled page carries a Content Security Policy with `default-src 'none'`
and a fresh nonce on `script-src`. So only the scripts the extension rendered into that page run.
`configEditors.ts` reuses the connection and code-set pages rather than building its own. Some page
scripts build markup with `innerHTML`, at least in `testBenchWebview.ts`. The policy blocks inline event
handlers, so markup injected that way cannot run script of its own.

A page script can also ask the extension to act. The Home view runs any VS Code command whose id
its page sends, with no list of allowed ids. The engine setup page, by contrast, runs only the
command behind a button it knows. So the Home view's policy is the only thing between its page and
every command VS Code has, including other extensions' commands.

**The extension also writes files that run later.** One is the new-route module in section 2.
Another is the git `pre-commit` hook that source-control setup writes to `.mefor-hooks/pre-commit`
and stages for commit. Setup then points git's `core.hooksPath` there, so git runs the hook on
every commit. It skips that step when git already has another hooks folder, or a `pre-commit` hook
in `.git/hooks`. Otherwise the new setting turns off every other hook in `.git/hooks`, such as a
`pre-push` or `commit-msg` hook, without a warning. In a linked worktree, where `.git` is a file,
the `pre-commit` check finds nothing, so even that hook can be turned off.

The hook runs `messagefoundry check`, which loads and dry-runs your config modules. So your config
code runs on every commit, and no workspace-trust check applies then. The hook prefers the
workspace's own `.venv` interpreter when one exists. So a repository that ships a `.venv`, or a
pulled change to the hook or the config, runs its own code on your next commit. The hook names
your config and message folders, which a checked-in `.vscode/settings.json` can set. Each is
single-quoted for the shell, so a crafted value cannot break out of its argument.

---

## 10. The web console writes server-built HTML into the page

The web console is a browser page the engine serves at `/ui`. Across its scripts, it writes HTML
into the page in 3 places, all through `innerHTML` in `messagefoundry_webconsole/static/app.js`:

- the live connections table, polled on an interval;
- the same table, pushed over a WebSocket;
- the fragment poller behind the Flow & trends page.

At each, the script writes an HTML fragment the engine built, as it arrived from the console's own
origin. It adds no markup of its own.

**What holds it.** The server builds its pages and fragments with
`messagefoundry_webconsole/_html.py`, which escapes every value unless the code wraps it in
`Markup` on purpose. So a message field is escaped unless some code chose to mark it safe. The
`/ui` Content Security Policy has no `unsafe-inline` or `unsafe-eval`. It comes in two forms. The
stricter one runs only scripts that carry that response's nonce, and scripts those load. The other
runs only scripts from the console's own origin. Under either, an event handler in injected markup
would not run.

The console's own Python starts no process, calls no native library, reads no archive and imports
nothing by name. It can ask the engine to reload its configuration, though. That runs section 2's
loader in the engine, which executes every config module again.

---

## 11. The test harness

`messagefoundry-harness` is a tool for testing an engine. It ships as its own distribution, and
the engine wheel holds none of it. A harness command never runs inside the engine. It runs with the
rights of whoever starts it, on the machine they start it on. The harness's `config/` modules are
the exception: an engine the harness starts loads and runs them in its own process. Paths in this
section are under `harness/`.

The harness is built for synthetic messages. Treat that as a rule for its operator, not a
property of the code. At least `load/corpus.py` replays a file of captured messages the operator
names, meant to be de-identified first, and `reconcile/capture.py` records whatever an engine
sends it. So what the harness carries is only as clean as what its operator gives it.

It holds at least four of the classes above, and one of its own. This section is a floor, not a
full list. No harness module imports an archive or compression library itself. That is a claim
about imports only. At least `sinks/dimse.py` inflates a compressed data set a peer
sends it, through the engine's own bounded inflate helper.

**Process starts.** 8 harness modules start a process, each from an argument list:

| Module | What it runs | When | Form |
|---|---|---|---|
| `__main__.py` | `git rev-parse HEAD` | Stamping a load report with the commit it ran at | argument list |
| `acceptance/runner.py` | `pytest`, under the harness's own interpreter | `python -m harness.acceptance`, unless `--no-pytest` is given | argument list |
| `e2e_smoke.py` | A probe of the harness's own interpreter that asks where it imports `messagefoundry` from, then `messagefoundry serve` | `python -m harness.e2e_smoke`, the end-to-end smoke | argument list |
| `load/failover.py` | `messagefoundry serve`, once per engine node | A run that starts its own engine, at least the failover and connection-scale runs | argument list |
| `load/shardcert.py` | `messagefoundry serve --shard`, and the harness again as a sender or a sink | The engine-shard certification runs | argument list |
| `load/connscale/batchbox.py` | The harness again, as `connscale-remote` | A batch drive split over several sender processes | argument list |
| `load/connscale/probe.py` | `powershell` on Windows, and `lsof` on a POSIX machine with no `/proc` | Sampling a started engine's handles, CPU time and memory | argument list |
| `load/rigadmin.py` | Itself, to provision the rig account, and the command its caller names | Before a run's engine starts, and when `rigadmin run` wraps a command in a sign-in | argument list |

**What holds the starts, and what does not.** No start asks for a shell. That is all that holds
them. At least five things are open:

- `load/connscale/probe.py` hands `powershell -Command` one string it builds at run time, and
  PowerShell parses that string. What holds it is that the only part that varies is a list of
  process ids, each an integer. The Form column cannot show this.
- Nothing pins a program's path. The harness runs `git`, `powershell` and `lsof` by bare name, so
  Windows may find a copy in the working directory before the one on `PATH`.
- Each Python child starts as `python -m <module>` with no `-P`. So the child's working directory
  comes first on its import path, unless the caller's environment sets `PYTHONSAFEPATH`. A file
  there named like a module the child imports would load in its place. At least two starts differ:
  the provisioning child runs `load/rigadmin.py` by file path with `-P`, and `e2e_smoke.py` starts
  its probe and its engine with `-P -X disable-remote-debug`, the `CHILD_INTERPRETER_FLAGS` of
  `messagefoundry/childenv.py`.
- No start takes its environment from `messagefoundry/childenv.py`'s builders, and
  `tests/test_child_process_environment.py` does not read the harness. So the check that holds
  every engine start to that module does not reach a harness start. For its engine's environment,
  `e2e_smoke.py` uses only that module's `outside_engine_namespace`, to drop the caller's engine
  variables before it adds its own. Some harness tests do check
  what one child is handed, at least `tests/test_rig_admin.py` for the provisioning child and the
  `rigadmin run` child.
- `rigadmin run` signs in, then starts the command its caller names with `--token=<session>`
  added. The session is an argument of that child. It is visible wherever the machine shows a
  process's command line.

**An engine the harness starts runs with checks loosened.** `load/failover.py` gives each engine
node at least these, unless the run sets them itself: `MEFOR_SECURITY_ENFORCEMENT=warn`,
`MEFOR_SECURITY_ALLOW_UNENCRYPTED_PHI=true`, `MEFOR_SECURITY_BLOCK_UNLISTED_OUTBOUND=false` and
`MEFOR_SECURITY_REQUIRE_MFA=false`. On Windows it adds `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE=1`. It
passes `--allow-insecure-bind` when the run binds the inbound listener off loopback. Some runs go
further. `load/multishard.py` and `load/shardcert.py` set `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE=1`
and `MEFOR_ALLOW_INSECURE_TLS=1` for their engines on every platform, whatever the run's own
environment says. `e2e_smoke.py` sets the same three `MEFOR_SECURITY_*` relaxations,
`MEFOR_SECURITY_REQUIRE_MFA=false`, and on Windows `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE=1`, for the
engine it starts on whatever graph `--config` names, the sample graph by default. It drops every
`MEFOR_*` variable the caller set, so a run cannot keep the enforcing posture. These suit a synthetic load graph. An engine started this way would not protect
real messages, so never point one at them.

**Import by name.** 2 harness modules import a module named at run time:

- `_discover.py` imports every module in a harness package whose name does not start with `_`.
  At least four packages use it: `drivers`, `endpoints`, `scenarios` and `sinks`. Each passes its own name,
  and the module names come from the package's own folder. So a `.py` file dropped into one of
  those folders is imported the next time a harness command loads that package, and its top-level
  code runs. What holds it is the permissions on the folder the harness is installed in, and
  nothing else.
- `acceptance/probes.py` imports `pyodbc`, by a name fixed in the code, to list the ODBC drivers.

**Native library calls.** 1 harness module imports `ctypes`:

- `sinks/file.py` loads `kernel32` by name, on Windows only, and calls its
  `GetFinalPathNameByHandleW` on the handle of each file it has read, to judge the file by where
  that handle really is. It passes the call a buffer it sizes itself, and reads no other symbol.

**Config modules.** 1 harness module calls the engine's config loader in its own process:

- `load/shardcert.py` loads `harness/config/shardcert`, a path it resolves from the working
  directory. Section 2 says what a load does: every module in that folder runs, here with the
  harness's rights. A run started from another folder loads whatever sits at that path there.

Every engine the harness starts also loads the config folder the run gives it, and executes it
(section 1). The runners name that folder the same way, as `harness/config/<name>` under the
working directory. At least the failover, connection-scale, estate and `multishard` runs do. So a
harness command started from another folder would make its engine run whatever sits at that path
there, not the folder the harness ships. That engine may also carry
`MEFOR_ALLOW_INSECURE_CONFIG_SOURCE=1`, described above, which eases the engine's check on who can
write its config folder.

**Emptying a message store.** At least `load/connscale/runner.py` and `load/shardcert.py` open the
store that the `MEFOR_STORE_*` variables name and delete rows from it before a step. The first
clears the pipeline tables. The second also clears at least the `state`, `leader_lease`, `nodes`
and `cluster_config` tables, and ignores any error from a delete. A run on a machine whose
environment names a store that holds real messages would delete them, and could clear that
store's cluster records too. Run the harness only where those variables name a test store.

**A run-time function swap.** This class is the harness's own. `provision-admin` reads the new
password from a terminal and takes it no other way. A test rig has no terminal. So
`load/rigadmin.py` imports the engine's command module and replaces its `_read_new_password`
function with one that returns a password the rig holds. It also wraps the command's
`_build_provision_auth_service`, so the service it builds refuses any store that holds an enabled
Administrator (vault BACKLOG #2711). On that service it replaces `provision_refusal` and
`provision_first_administrator` with wrappers. The pre-prompt refusal asks the shipped check and
then the rig's. The write asks the rig's check before the shipped write runs, so a refused store is
never written. That only narrows the command. It then calls the shipped
command's `main`. The rest of `provision-admin` runs as shipped.

When the rig also holds an authenticator key, for a leg whose engine requires MFA (vault BACKLOG
#2796), two more functions of the same module are replaced. `_enrol_totp_at_terminal` returns that
key and a code computed from it, where the shipped one shows a new key on the console and reads a
code back. `_show_recovery_codes_once` shows the recovery codes nowhere and returns `False`, as the
shipped one does when the console cannot show them. The shipped command still checks the code,
spends its step and writes the key.

What holds it:

- The swap runs only in a `rigadmin provision` process, and changes nothing on disk. Either
  `provision` started that process as a child, or a workflow step ran the command itself.
- No engine module imports the harness, so no shipped command gains a password path or an
  authenticator input.
- The password comes from the `MEFOR_RIG_ADMIN_PASSWORD` environment variable, and the key from
  `MEFOR_RIG_ADMIN_TOTP_KEY`. The process takes both out of its own environment before any engine
  code runs.
- The shipped command refuses a store that already has an enabled local Administrator with a
  usable password, and the swap does not change that. Since vault BACKLOG #2711, a directory or
  federated Administrator does not block the shipped command. The rig adds a check of its own: it
  refuses a store that holds an enabled Administrator of any kind, with or without a key.

What it means: on a store with no enabled Administrator, whoever can run the harness with access
to that store can create one with no terminal. With no key, the swap passes `--no-totp` and sets
`MEFOR_SECURITY_REQUIRE_MFA=false` in that process, so the account has no authenticator app. With a
key, the account's second factor is a key the caller chose rather than one the engine drew.

**Parsing.** Section 7's six patterns, run over the harness, find these modules:

| What it reads | Where it comes from | Harness modules |
|---|---|---|
| Engine API answers | An engine the run started, or the one `--engine` names | `load/failover.py`, `load/rigadmin.py` |
| An engine's replies to what the harness sends | The engine under test | `drivers/dimse.py`, `drivers/http.py`, `load/sender.py` |
| What an engine delivers to a harness sink | The engine under test, and anything else that connects on loopback | `scenarios/http.py`, `sinks/dimse.py`, `sinks/email.py` |
| Files a run or its operator wrote | A path on the command line, or a folder the run's processes share | `__main__.py`, `acceptance/runner.py`, `load/connscale/batchbox.py`, `load/coord.py`, `load/corpus.py`, `reconcile/compare.py` |
| The self-test probe servers' answers, read before the HTTP sink binds its port | One throwaway server per `SELF_TEST_CASES` entry, each started by `_probe` in the same process on the `LOOPBACK` address in `sinks/__init__.py`. They start every time an HTTP sink starts. The self-test sends each one fixed request on its own connection and reads the answer. Every HTTP sink runs its own self-test before it binds. With several HTTP sinks live in one process, a later sink's probes can run while earlier sinks still listen. A local process with no foothold beyond its own loopback connection can make the self-test fail, but not pass. At least these footholds let a process make it pass: reaching the harness process, writing a file the harness imports, and reading, injecting into, resetting or redirecting loopback connections. A process running as the same user usually has one. On a default Windows box it can reach the harness process. It can write the files the harness imports wherever that user owns the install or the working directory. Another user may have one too, at least as Administrator or root. At least two other reads in `sinks/_http.py` take input any local peer chooses, and the six patterns find neither. One is what reaches the sink's own port, the other what reaches a probe's port. Both are parsed mostly through the standard library's `http.server`. Neither read stops when its server closes. At least on CPython 3.14.7, the handler threads are daemon threads, and `server_close` does not join them. So a connection accepted while a server was open can still be parsed after that server closes, after `HttpSink.stop` too. Each read on it times out on its own, so a peer that sends a little at a time can keep it going long after the close. | `sinks/_http.py` |
| Nothing | These only build or write the format | `acceptance/report.py`, `load/connscale/report.py`, `load/report.py`, `scenarios/_dimse_dataset.py` |

`acceptance/runner.py` reads the JUnit file its own `pytest` child wrote, with the standard
library's `xml.etree`, not `defusedxml`. `load/rigadmin.py` also reads the JSON the shipped
`provision-admin` prints.

The scan reaches only what the six patterns reach, and those were written for the engine. They do
not see a module that parses through the engine's own `messagefoundry.parsing` or
`messagefoundry.mllpcodec` packages, and most harness readers do. So the harness holds more readers
than the table names. At least these: the other sinks under `sinks/`, `load/sink.py` and
`reconcile/capture.py`, each of which reads what an engine or any other peer sends it.

`sinks/__init__.py` states the rule that a sink under `sinks/` which listens binds `127.0.0.1`
only. That rule does not cover every harness listener. `load/sink.py` and `reconcile/capture.py`
bind the host the run gives them. Each defaults to `127.0.0.1`, and so do most `--sink-host`
options. At least one default is every interface: `harness batch-driver` binds its sinks on
`0.0.0.0` unless `--sink-host` says otherwise, and `run_batch_driver` in
`load/connscale/batchbox.py` has the same default. A listener bound that way reads frames from any
host that can connect. The engine side has the same shape. At least `harness shardcert-engine`,
`harness shardcert-engine-ladder` and `harness batch-engine` default `--inbound-bind-host` to
`0.0.0.0`, so the engine they start listens for messages on every interface. This page's test
reads neither the rule nor the bind addresses.

---

## What is deliberately not here

**Your Routers and Handlers.** The engine cannot know what they do. If yours shell out, call a
native library, or import by name, that is dangerous functionality in your deployment and belongs
in your own documentation.

**Third-party components.** [`RISKY-COMPONENTS.md`](RISKY-COMPONENTS.md) designates the risky ones.
Per-library decisions that matter to a deploying operator are recorded in the ADRs cited above.

## Keeping this page true

When you add a site in any class above, add it here in the same change. A highlight that has
quietly gone stale is worse than none, because a reader takes its silence for absence.

A test checks the lists and counts in seven sections. `tests/test_dangerous_functionality_doc.py`
reads the code and fails when one of these no longer matches it:

- the section 4 table: a new process start, or a start that changes form, such as a new
  `shell=True`. In the list under *What each child is handed*, each module an item names must call
  each builder it names. The host cipher probes' timeout, in the paragraph on the host cipher read,
  and the `OPENSSL_*` names, in the `openssl` starts' item, must match `verify/cipher_policy.py`,
  and each of its starts must pass that timeout;
- the section 5 module list: a new `ctypes` import, and every library load must name its library
  with a literal;
- the section 7 parser tables: a parse site the six patterns find that the first two tables omit,
  a site in both, or a name there the scan does not find. A hand-read parser must exist, and the
  scan must not find it. The six patterns the page states must be the ones the test uses. The
  extension's three tables are held to its four patterns the same way;
- the section 7 archive list: a new module that imports an archive or compression library;
- the section 8 table: a script added to or removed from `scripts/service/`, or one with no
  administrator check;
- the section 9 table: each count in it. It also fails on any `child_process` call other than
  `execFile`, any VS Code task, and any use of `cluster`, `worker_threads` or `process.dlopen`, and
  when a file its `innerHTML` sentence names is missing or writes no HTML into its page;
- section 10: the count of HTML writes. It also checks that the console's Python starts no
  process, imports no `ctypes` or archive library, and imports nothing by name;
- section 11: the harness's process-start table and its form column, the import-by-name list,
  the config-loader list and the native-library list, each with its count, and the parser table. A
  new archive import under `harness/` fails too. So does a new assignment to an attribute of an imported
  module, or one the section does not name.

The checks read TypeScript and JavaScript by pattern, so a call named in a trailing comment counts.
Some things no test checks. They include what a script grants, what holds a site, and sections 1,
2, 3 and 6. In section 4, no test checks the page's account of what each builder lets through
against `messagefoundry/childenv.py`; `tests/test_child_process_environment.py` tests the builders
themselves. Nor does any test check that the environment list names every start, or that a
module's start uses the builder named rather than another the module also calls. In section 7, no test checks which table a parse site belongs in, or whether either
hand-read table is complete. In section 11, no test checks the settings a harness-started engine
is given, the store reset, the listener bind addresses, or which row a parse site belongs in. The
import-by-name and config-loader checks match the called name, so a call through another name
passes unseen. The swap check sees an assignment or a `setattr` on a name the module imported, and
nothing less direct. Keep that prose true by hand.
