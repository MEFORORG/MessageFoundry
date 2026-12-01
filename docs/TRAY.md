# MessageFoundry tray (Windows notification-area service-manager)

A tiny, unprivileged Windows tray app for the box running the engine as a
[Windows service](SERVICE.md). It shows engine status at a glance and gives you one-click access to
the things the browser console can't do from inside itself — **start / stop / restart the service**,
open the monitor console, open the repo in VS Code, and view the service log.

Design + rationale: [ADR 0113](adr/0113-windows-tray-service-manager-stdlib-ctypes-tokenless.md).
It is built on stdlib `ctypes` (no PySide6, no Qt) and the Qt-free `messagefoundry.apiclient`.

## It is not a second operator console

The tray reads exactly two credential-free signals — the local **service state** (Windows SCM) and
the **tokenless** `GET /health` — and deep-links to `/ui` for everything else. It **never** signs in,
holds a token, or shows a message body, queue depth, connection row, or throughput number. The
operator console remains the web console (`/ui`, [ADR 0065](adr/0065-web-ops-dashboard.md)).
This boundary is frozen by a test (`tests/test_tray_boundary.py`) and by the tokenless-`/health`
guard (`tests/test_api_health_tokenless.py`) — widening it needs a new ADR.

## Launch

The tray ships **inside the `messagefoundry` wheel** — it is present on every `pip install
messagefoundry`, no repo checkout and no extra required. Installing the package puts a
`messagefoundry-tray` launcher on `PATH` (a `pythonw.exe`-backed GUI script → no console window):

```powershell
# any environment (or box) with `messagefoundry` installed:
messagefoundry-tray

# equivalent, if you prefer to be explicit about the interpreter:
pythonw -m messagefoundry.tray

# from a repo checkout, using the project's virtual environment:
.\.venv\Scripts\pythonw.exe -m messagefoundry.tray
```

`pythonw.exe` (not `python.exe`) launches with no console window — the `messagefoundry-tray` entry
point already resolves to it. The tray needs no elevation to run (service control prompts for
elevation per-action — see below). It is Windows-only at runtime; on any other OS `main()` prints a
friendly note and exits.

**A tray started from Explorer or a Start-menu shortcut may exit at once, with no message**, if
your environment sets `PYTHONFAULTHANDLER` or `PYTHONDEVMODE`, at least. All three starts above run
`pythonw.exe` without `-E`, and a start with no stderr then stops before any tray code runs. To
get past it, start the tray once from a terminal with those variables cleared, for example
`$env:PYTHONFAULTHANDLER = $null; $env:PYTHONDEVMODE = $null; messagefoundry-tray`, and turn on
**Start at Login**, whose command carries `-E`. A start from Explorer or the Start menu keeps
failing while the variables stay in your user environment, and so does every start where Start at
Login is refused for its length; remove the variables there to fix those starts.
`docs/DANGEROUS-FUNCTIONALITY.md` section 3 gives the measurement and what it did not cover.

To **start it automatically at login**, use the tray's **Start at Login** menu item (opt-in, off by
default). It writes an `HKCU\…\Run` entry pinning the absolute `pythonw.exe` you launched with, so it
keeps resolving after a reboot. The entry carries the interpreter options the engine's own Python
children get. So the folder Windows starts it in is not on its import path. It also carries `-E`,
so your `PYTHON*` variables cannot stop the first process at login. The tray that process
relaunches still gets your whole environment. A command too long for
a Run entry is refused, with a notice. `docs/DANGEROUS-FUNCTIONALITY.md` section 3 gives the two
forms of the command, the length limit, and what a tray you start by hand lacks.

## What the icon shows

A status-coloured disc, themed to your taskbar (light/dark), one per engine state:

| Icon | State | Meaning |
|---|---|---|
| 🟢 green | `RUNNING` | Service running and `/health` answering |
| 🟢 green (dev) | `RUNNING_UNMANAGED` | A dev `serve` is answering on the port, not the Windows service |
| 🟡 amber | `STARTING` / `STOPPING` | A service transition is in flight |
| ⚪ gray | `STOPPED` / `NOT_INSTALLED` | Service stopped, or not installed |
| 🔴 red | `WEDGED` | Service reports running but `/health` is not answering |
| 🟣 violet | `FOREIGN` | Something that isn't MessageFoundry answers on the port |
| ◻ slate | `UNKNOWN` | The service state could not be read |

`UNKNOWN` also covers the tray's own status check failing. A failed check does not change what the
tray remembers about the engine, so a wedged engine is still reported as wedged once the checks come
back. Service control and the console link stay greyed out while the state is `UNKNOWN`, because the
tray cannot say what it would be acting on.

`FOREIGN` also covers an engine behind a proxy that compresses `/health` (BACKLOG #1577). The tray
asks for an uncompressed reply and never inflates one, so it cannot read a compressed `/health` as
the engine's, and it discards it unread. It reads that as `FOREIGN` on purpose: Start, Stop and
Restart are greyed out, and a different program on the port is still flagged. Reading it as down
instead would show a running service as `WEDGED` with Stop and Restart enabled on a healthy engine,
and with the service stopped would hide a program squatting the port. `tray.log` records
the 1st, 2nd, 4th, 8th and so on discarded reply of a run with a `WARNING` naming the path and the
run's count so far, which is how you tell this case apart. The remedy is to stop the proxy compressing `/health`,
or to point `engine_url` past it.

Hover for a tooltip; the tray raises a brief balloon only on meaningful transitions (engine
came up, stopped unexpectedly, went unreachable), rate-limited so a crash-loop can't spam you.

- **Right-click / left-click** → the menu.
- **Double-click** → open the monitor console.

## Menu

- **Open Monitor Console** — opens `<engine_url>/ui` in your browser (disabled, with a hint, when the
  console isn't enabled — set `[security].serve_web_console = true` in the service settings).
- **Open Repo in VS Code** — opens the engine repo folder in VS Code, found through the `code` CLI.
- **Start / Stop / Restart Service** — drives the NSSM service; **Stop** and **Restart** ask for
  confirmation first (they halt message flow), then raise a single Windows **UAC prompt**. Cancelling
  the prompt is handled cleanly ("Action cancelled"). No standing admin rights are granted.
- **View Service Log** — opens the service's stdout log in your default viewer. It opens only a
  `.log` or `.txt` file on a local drive; see `log_path` under Configuration.
- **Start at Login** — the opt-in autostart toggle.
- **Edit Tray Settings** — writes a commented `tray.toml` template on first use (so the keys are
  self-documenting), then opens it in your default editor.
- **Exit** — quits the **tray only**; it never stops the engine.

## Configuration

Optional file at `%LOCALAPPDATA%\MessageFoundry\tray.toml` (all keys optional) — **"Edit Tray
Settings" creates a commented template here on first use**:

```toml
engine_url    = "https://127.0.0.1:8765"     # the engine's API base URL
engine_cacert = 'C:\ProgramData\MessageFoundry\api-generated-cert.pem'  # PEM to trust (see TLS)
service_name  = "MessageFoundry"             # the NSSM service name
repo_path    = 'C:\Users\me\Code\MyEstate'   # the folder "Open Repo in VS Code" opens
log_path     = 'C:\ProgramData\MessageFoundry\logs\service.out.log'  # the file "View Service Log" opens
poll_seconds = 5
```

When a key is absent the tray fills it in from sensible defaults and from the service's own NSSM
registry entry (`AppParameters` → host/port and the `--project-root` repo path, else `AppDirectory` → repo path, `AppStdout` → log path), which a standard
interactively-logged-on user can read without elevation. Registry values are treated as untrusted
hints (validated, never executed).

**Where the tray finds the engine's host and port.** From `serve --host` and `--port` in
`AppParameters` only. A part they leave unset is the engine's default, `127.0.0.1` or `8765`.

**Known limit: the tray does not read the bind from the engine's settings TOML**, nor from
`MEFOR_*` variables in the service's environment. This is deliberate: ADR 0113 is unchanged, by
the owner's ruling of 2026-11-20 on PR 3128. A bind set only through `[security].listen_address`
or `[api].port`, with no `serve --host` or `--port`, is not discovered: the tray probes
`127.0.0.1:8765` and keeps service control. A LAN `listen_address` does not listen on that
loopback, so the tray reads a running engine as down. A wildcard one, `0.0.0.0`, does listen there,
so the probe works, but the tray keeps service control for a bind that listens on every
interface. A non-default `[api].port` reads a running engine as down. Set the bind with
`serve --host` and `--port` instead. `scripts/service/install-service.ps1` always writes both into `AppParameters`,
from its `-ListenHost` and `-Port` parameters (defaults `127.0.0.1` and `8765`), so a service it
installed is discovered. Otherwise set `engine_url` in `tray.toml`. An `engine_url` naming a
loopback host (`127.0.0.1`, `localhost` or `::1`) keeps service control; one naming any other host
makes the tray monitor-only. An explicit `engine_url` also drops the certificate the tray found,
so set `engine_cacert` beside it (see TLS engines). Do not use a loopback `engine_url` to regain
service control on a wildcard `--host`: the tray then no longer knows the bind is a wildcard, and
treats it as loopback-only.

A wildcard `--host` is probed on the loopback address of the same family, `127.0.0.1` for
`0.0.0.0` and `::1` for `::`, because no client can connect to a wildcard address, and the tray is
monitor-only for it, because that bind listens on every interface. A `--host` naming any
non-loopback address, a wildcard included, with no `--port` is monitor-only too; before BACKLOG
#5936 the tray fell back to the loopback default for that bind and kept service control. The
certificate the engine mints for a wildcard bind names that same loopback, `127.0.0.1` or `::1`.
A pair the engine minted earlier for another bind is replaced at the next start when its
certificate does not name the address the tray dials for the current bind, or, for a bind the
engine treats as loopback, lacks any of `127.0.0.1`, `::1` and `localhost`. The new one names the
current bind, and keeps only the loopback names [SERVICE.md](SERVICE.md) lists, so a client that
dials any other name only the old one carried must change too. SERVICE.md states when the engine
replaces its pair and what to re-import. An operator certificate is never replaced, and on a wildcard bind it verifies only if
it names that loopback.
(BACKLOG #5936, #5973)

**What "View Service Log" will open.** Windows opens a file with whatever program owns its
extension, so a `log_path` naming a `.bat` or `.lnk` would run it. The tray therefore opens
`log_path` only when all of these hold. Otherwise it shows "Service log not opened" and opens
nothing.

1. The path starts with a local drive letter, such as `C:\`. A network share (`\\host\share`), a
   WebDAV path (`\\host@SSL\DavWWWRoot`), a `\\?\` or `\\.\` path, and a relative path are all
   refused before the tray touches them, so nothing is sent to a remote host.
2. The drive is not a mapped network drive.
3. The file name ends in `.log` or `.txt`, in any case, with no trailing dot or space and no `:`
   (an alternate data stream).
4. The file exists, and the path it resolves to passes the same tests. A shortcut (`.lnk`) is never
   followed; a symbolic link is judged by what it points at.

The menu applies tests 1 and 2 as well, each time it is built. A `log_path` that fails either one
greys out "View Service Log", and the tray does not check whether that file exists.

To read a log that lives on a share, copy it to a local drive first. One gap is left: checking for
or resolving a local symbolic link that points at a share contacts that share before the tray
refuses it. Planting one needs write access to the log's own folder.

**"Open Repo in VS Code" opens the wrong folder?** By default `repo_path` is the service's
registered `--project-root`, which the installer sets to the folder above `-Config`. With none, it
falls back to the *engine service's* install directory (its NSSM `AppDirectory`). To open your own
config/conversion estate instead, set `repo_path` in `tray.toml` (edit it via the menu) and restart
the tray.

**How "Open Repo in VS Code" starts the editor.** The tray finds the `code` command, then starts
the editor program itself: `Code.exe`, one folder above the `bin` folder that holds `code.cmd`. It
hands that program the folder as a single argument, with no command shell. So a folder under
`C:\Program Files (x86)`, or one with `&` or `%` in its name, opens like any other.

**The one case where a folder is refused.** Some setups have a `code.cmd` with no `Code.exe` in
that place, for example a shim from a package manager. `code.cmd` is a batch file, and Windows
runs a batch file through `cmd.exe`, which reads some characters in the command line as commands.
Only then, the tray opens a `repo_path` made of nothing but letters, digits, spaces and
`\ / : . _ - ~ + @ #`. For any other character, such as `&`, `%`, a comma or a bracket, it shows
"Repo not opened" and starts nothing. This is wider than `cmd.exe` strictly needs. Rename the
folder, or open it from VS Code itself. If that `code.cmd`'s own path fails the same test, the
tray does not use it at all.

If Windows cannot start the editor program, the tray shows "Repo not opened: the launch failed"
and writes the error type to `tray.log`. A failure after the program has started is not reported.

The menu item is greyed out and marked "(unavailable)" in at least these cases: no usable `code`
command was found, the folder does not exist, `repo_path` does not start with a local drive letter, or
that drive is a mapped network drive. The tray judges the last two from the text of the path and
the local drive list, and only then checks that the folder exists. So the menu does not contact a
`repo_path` that names a share. A local link that points at a share is not caught: the menu's
check follows it, and VS Code then opens the share.

## Why the icon is named "MessageFoundry Tray"

Windows names a notification-area icon in **Settings → Taskbar → Other system tray icons** after its
owning **process executable's** version info — not the tooltip. Launched as `pythonw -m
messagefoundry.tray` that would read "Python". So on first run the tray creates a branded launcher,
`MessageFoundryTray.exe`,
in the venv `Scripts\` directory (a copy of the base interpreter with its `FileDescription` rewritten
to "MessageFoundry Tray" and its runtime DLLs staged beside it, ~7 MB) and re-executes itself through
it. This is entirely **fail-soft**: if the branded launcher can't be created (AV block, read-only dir),
the tray just runs unbranded and is listed as "Python" — nothing else changes.

**Scope: the local single box.** If `engine_url` points at a **remote** engine, the tray degrades to
**monitor-only** — service control and Open-Repo are disabled (they are meaningless against a remote
host). Multiple engine shards / `supervise` are not supported by the tray.

## TLS engines

**Almost every engine is one.** Since [ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)
the engine always serves TLS, minting a self-signed pair on first run when the operator has
configured no chain. The single exception is `[api].tls_terminated_upstream`, which declares a
reverse proxy terminating TLS in front of the engine and speaking plaintext to it.

A loopback engine that terminates TLS is **fully managed** — https is not remoteness, and only the
host decides whether the tray offers Start/Stop/Restart and Open-Repo. (This was a bug before
2026-07-22: enabling TLS on the loopback bind used to grey those out and report the running engine
as down. See the ADR 0113 amendment.)

The tray discovers the scheme the same way it discovers host and port — from the service's NSSM
registry entry. There is no `serve` TLS flag, so it also reads the engine's own settings TOML
(`serve --service-config`, a relative path resolving under the registered `--project-root` when
there is one and under the service's `AppDirectory` otherwise; with no `--service-config`,
`messagefoundry.toml` under `AppDirectory`) and takes
two facts about the scheme from it: whether `[api].tls_cert_file` is set, and whether
`[api].tls_terminated_upstream` is declared. That read is read-only and fail-soft — a missing or
malformed file means the engine is running on its own defaults, which mint, so the tray assumes
https. Setting `engine_url` in `tray.toml` overrides all of it.

The engine's certificate **is verified**, against one of two trust anchors:

- **The engine's own minted certificate, pinned.** A stock engine writes it beside its store
  database as `api-generated-cert.pem`. The tray finds it from the same registry entry: `--db` in
  `AppParameters`, else `[store].path`, else `messagefoundry.db` under `AppDirectory`. It trusts that
  one file and nothing else, so a stock install works with no import step. The data directory is
  locked to SYSTEM, Administrators and the service account, so when the engine mints the pair it
  grants local users read on the certificate alone. The certificate is public, since every client
  receives it in the TLS handshake. The key stays restricted ([PHI.md](PHI.md), "Key files"). Set `engine_cacert` in
  `tray.toml`, as an absolute path, when the tray cannot find the file, for example under
  `--project-root`.
- **The Windows trust store**, when the engine serves your own `[api].tls_cert_file`. An
  internal-CA / AD-CS cert then works on a domain-joined box with no extra setup. A self-signed
  operator cert works once you import it into the **Local Computer** store under **Trusted Root
  Certification Authorities**, or name it in `engine_cacert`.

An explicit `engine_url` in `tray.toml` drops the found certificate, because that URL may name a
different engine. Set `engine_cacert` beside it if that engine needs a pin.

The engine mints its pair on its first run. A tray started before then reports the engine down
until the file loads, then picks it up on its next poll with no restart.

There is no option to skip verification. If the certificate does not verify, the probe fails and the
tray reports the engine as down rather than trusting an unidentified responder — check the cert's
trust chain and that its subject matches the host in `engine_url` (`127.0.0.1` and `localhost` are
different SANs).

## Windows 11: promoting the icon out of the overflow

New tray icons land in the **overflow flyout** (the `^` chevron) by default. Only you can pin it to
the always-visible area: **Settings → Personalization → Taskbar → Other system tray icons** (or run
`ms-settings:taskbar`) and turn **MessageFoundry Tray** on. There is no API to do this for you.

## Regenerating the icons

The `.ico` assets under `messagefoundry/tray/assets/` are checked in and generated by a pure-stdlib script (no
Pillow needed at runtime or to regenerate):

```powershell
python scripts\tray\make_icons.py
```

The current art is a functional status-colour disc; a later pass can render richer glyphs without
any runtime change (the app only *loads* the files).

## Logs

The tray logs to `%LOCALAPPDATA%\MessageFoundry\tray.log` (rotating, INFO). The tray never
signs in, so it holds no session token, message body or PHI to write. The file holds at least
these:

- Two lines at startup. The first gives the tray module's own version number, which is not the
  installed package version. The second gives the engine URL, the service name and `monitor_only`
  as the tray resolved them. The URL is written much as it was set, so keep credentials out of
  `engine_url`. Some service names of two or more capitalized words are written as `[redacted]`.
- From a second tray that finds one already running: the version line, then a line saying so.
  It then exits.
- Some menu actions that were refused or failed: `Console not opened` and `Service log not opened`,
  each with the reason, and `autostart not turned on` when the login command is too long.
- A traceback when a menu action or a double-click raises.
- A warning at startup when the pinned engine certificate cannot be loaded. Later, a line when the
  tray reads a certificate file that differs from the one it holds, saying whether it loads.
- The status-check failures and their recovery, described below. A check or icon update that raises
  while the tray is stopping gets one INFO line with no traceback.
- `tray crashed`, with a traceback, when the tray stops on an unhandled error.

`tray.log` does **not** hold state transitions, menu actions that worked, or the result of a
service Start, Stop or Restart. That includes whether the UAC prompt was accepted. It also holds
no line for a status check that completes and finds the engine down, a failed certificate
verification included. Where the tray reports one of these, it uses the icon, the tooltip or a
balloon, and it keeps no record: see [What the icon shows](#what-the-icon-shows) and
[Menu](#menu). Exit has no line of its own. The branded-launcher step writes nothing here either,
because it runs before the tray opens the file.

Every record also passes the engine's PHI redaction, credential scrub and control-character scrub
before it is written, tracebacks included. So a traceback that quotes engine reply text or a
credential is redacted in `tray.log` rather than written as it came.

One engine filter is left out: the one that masks OIDC `code` and `state` values in a request URL.
The tray holds no OIDC credential. It also holds the `httpx` and `httpcore` loggers at WARNING,
so their per-request URL lines never reach `tray.log`.

Each line starts with the time in UTC, in the engine log's form: `2026-01-02T03:04:05Z`. It is not
the PC's local time, so allow for the offset when you look for an event you saw on screen.

When a status check fails, or the icon update that follows it fails, the tray logs the error with a
traceback and keeps running. **Those tracebacks are deliberately not written on every attempt.** A
check that stays broken retries every few seconds, so one traceback per attempt would fill the
rotating log within hours and push out the first one — the record naming the original cause. So the
tray writes the 1st, 2nd, 4th, 8th and so on, and each record ends with the number of consecutive
failures it stands for:

```
ERROR ... tray status poll raised; publishing UNKNOWN for this tick (consecutive failures: 512)
```

Read that as: it has now failed 512 times in a row, and the 511 attempts since the previous record
were not written. A cause that **changes** is never held back — the new one starts its own count,
so a second fault appearing during a long failure is logged straight away rather than hidden behind
the first. When the checks recover, the tray writes one line saying how long the run lasted:

```
INFO  ... tray status poll recovered after 512 consecutive failures
```

That line is the one to look for before concluding the tray is healthy: without it, no recent
traceback could equally mean recovered or still failing and merely gone quiet.

## Dependencies

The tray's only third-party dependency is `httpx` (via the shared `messagefoundry.apiclient`), with
`truststore` lazily imported only for an https engine URL. Both are **base** dependencies of the
`messagefoundry` wheel — the wheel-packaging change moved them out of the `[harness]`/`[dev]` extras,
and there is **no** `[tray]` extra — so the tray is present and runnable on every
`pip install messagefoundry`, no extra required (ADR 0113 wheel-packaging amendment; BACKLOG #239).

## Manual QA checklist (Windows-only behaviours)

The pure logic (state machine, menu, config, probe classification, elevation command shape) is
unit-tested and runs in CI; the interactive Windows-shell behaviours below need a desktop + an
installed `MessageFoundry` service and are verified by hand:

- [ ] Icon appears; tooltip + colour track the real service state (stop/start the service and watch).
- [ ] Start / Stop / Restart each raise **one** UAC prompt; **Restart** is a single prompt.
- [ ] Cancelling the UAC prompt → "Action cancelled", no state change.
- [ ] `Stop` / `Restart` show the confirm dialog first.
- [ ] Live taskbar light↔dark theme switch flips the icon (no invisible icon).
- [ ] `taskkill /f /im explorer.exe` then relaunch → the icon re-adds itself (`TaskbarCreated`).
- [ ] Launching a second instance shows "already running" and exits; the first keeps its icon.
- [ ] **Start at Login** toggles the `HKCU\…\Run` value; survives a reboot.
- [ ] Open Monitor Console is disabled (with a hint) when `serve_ui = false`; enabled when true.
- [ ] A dev `python -P -X disable-remote-debug -m messagefoundry serve` on the port with the service stopped → `RUNNING_UNMANAGED`.
- [ ] **Exit** removes the icon and leaves the engine service running.
- [ ] Log-off / shutdown removes the icon cleanly (no ghost after re-login).
