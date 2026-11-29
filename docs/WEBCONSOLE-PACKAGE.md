<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# The web console package (`messagefoundry-webconsole`)

The browser ops console served under `/ui` is a **separately released second distribution** —
`messagefoundry-webconsole` (import `messagefoundry_webconsole`) — that the engine **mounts in-process,
same-origin**, rather than an in-tree part of the engine wheel. This is "Option B" of
[ADR 0065](adr/0065-web-ops-dashboard.md): the console's routes, rendering, and write-action registry
became independently *developable / testable* without editing engine core, and build as their own
wheel, while keeping the proven same-origin security model (the console was previously the
in-engine `messagefoundry/api/webui/` tree). It is not released on its own schedule: every engine
release has a console release at the same version ([section 1](#1-architecture) states the rule).

This is the authoritative doc for that package: its architecture, the injection **seam** the engine and
package agree on, the **version-skew gate** that keeps the two in lockstep of *meaning* (a shared
version number does not guarantee it), how to develop and test it, and its **honest scope** (what
the extraction does and does not decouple).

> **The wheel is published; the engine-side extra is still not wired.** The distribution name
> `messagefoundry-webconsole` was registered on PyPI on 2026-07-29 by the first `webconsole-v*` release,
> so `pip install messagefoundry-webconsole` resolves to this project's own wheel. What is still missing
> is the **engine** side: the engine `pyproject.toml` declares no `webconsole` key, so an install of the
> engine's `webconsole` extra still fails. Install the console as its own distribution, or from a
> checkout by path (`pip install -e packaging/messagefoundry-webconsole`). Wiring the extra is step 1 of
> [`../packaging/messagefoundry-webconsole/RELEASE.md`](../packaging/messagefoundry-webconsole/RELEASE.md).

---

## 1. Architecture

- **A second wheel from the monorepo.** The import package `messagefoundry_webconsole/` lives at the
  **repo root** (a distinct top-level import root — *not* under `messagefoundry.*`, which would collide
  with the engine's regular package namespace). Its build config is
  [`packaging/messagefoundry-webconsole/pyproject.toml`](../packaging/messagefoundry-webconsole/pyproject.toml)
  (hatchling), which force-includes the tree into a wheel. The **engine wheel does not contain it** — the
  same mechanic that keeps `harness/` out of the engine wheel — so a plain `pip install messagefoundry`
  stays byte-identical. The console is on by default for a loopback bind (ADR 0143); with it absent,
  the engine serves the JSON API only and prints a warning at startup.
- **The console carries the engine's version, and every release includes it.** This is the one
  statement of the version rule; other documents link here. The engine, the web console, the
  toolkit and the harness carry one version number (owner ruling 2026-11-28). Every release ships
  each of them at that number, the console included when it did not change, and a console-only fix
  ships as a patch release of all four, never as a `.postN` release. So console 0.5.3 pairs with
  engine 0.5.3. Each package still reaches PyPI only through its own publish job and gate; the
  harness's upload, for one, waits on `PUBLISH_HARNESS` (release.yml's header). **Nothing tags the
  console for you.** The engine tag does not build or publish it:
  a maintainer pushes `webconsole-v<version>` once the engine release is on PyPI
  ([`RELEASE.md`](../packaging/messagefoundry-webconsole/RELEASE.md) step 6), and no job checks that
  the engine is there first. The console still keeps its **own** `__version__` in
  `messagefoundry_webconsole/__init__.py`, set by hand in the engine version bump rather than read
  from the engine as `messagefoundry-harness` does, and its own `webconsole-v*` tag, changelog and
  release job. `tests/test_packaging.py::test_each_lockstep_distribution_ships_at_the_engine_version`
  fails while the console's `__version__` differs from the engine's.
  It depends on the engine through a PEP 508 **floor with no ceiling** (`messagefoundry>=X`), not
  an exact pin; [the next section](#the-engine-requirement-is-a-floor-with-no-ceiling) says why. **The
  floor moves only when the seam does.** X is the first engine release that carries the console's
  seam, so a release that leaves the seam where it was leaves the floor too. Console 0.4.0 set the first
  one, `messagefoundry>=0.5.0`, console 0.5.0 raised it to `messagefoundry>=0.5.2`, and console
  0.5.3 raised it to `messagefoundry>=0.5.3`; 0.3.0 and earlier declared a bare `messagefoundry`
  dependency. Step 2
  of [`RELEASE.md`](../packaging/messagefoundry-webconsole/RELEASE.md) sets it, and the
  `release-webconsole` job refuses a console wheel whose engine requirement has no lower bound.
- **Mounted same-origin, in-process.** `create_app` grafts the console onto its FastAPI app with a single
  call from the `serve_ui` tail: `mount_ui(app, deps)`. Because `create_managed_app` delegates to
  `create_app` and the tests call `create_app` directly, that one call site covers the CLI/service path
  and the test path. The `/ui` routes are **clients of the reused JSON handlers by reference** (not over
  HTTP) — the single audited PHI path, per-channel RBAC, and summary redaction are reused verbatim.
- **Narrow, one-way imports.** The package imports only `fastapi`, the leaf-safe engine surface
  (`messagefoundry.api.security` / `.models` / `.auth_models` / `.validation` / `._ui_seam`), `messagefoundry.auth`, and
  the pure `messagefoundry.parsing` library — **never** `pipeline` / `store` / `transports` / `config`
  (CLAUDE.md §4). The direction package → engine-api-leaf is the only allowed one.

### The engine requirement is a floor with no ceiling

Each console release sets two lower bounds and no upper bound (BACKLOG #1585):

| Where | Requirement | The value |
|---|---|---|
| The console's [`pyproject.toml`](../packaging/messagefoundry-webconsole/pyproject.toml) | `messagefoundry>=X` | X is the first engine release that carries the seam the console supports. |
| The engine's `[webconsole]` extra | `messagefoundry-webconsole>=A` | A is the console version being released. |

**The floor is the fix.** A bare dependency is satisfied by any engine already installed, so `pip`
keeps an older engine that lacks the functions the console calls. The floor makes resolution refuse
that engine.

**There is no ceiling, for four reasons:**

1. Nobody can choose one honestly. `ENGINE_UI_SEAM` is a derived digest that moves whenever the
   engine functions the console uses change, and `SUPPORTED_ENGINE_SEAMS` holds exactly one value
   (BACKLOG #279). So at release time nobody knows which engine version will move the seam next.
2. A ceiling protects weakly. An engine-only `pip install -U messagefoundry` installs the new engine
   anyway and only reports the conflict afterwards.
3. A ceiling blocks compatible engine patch releases.
4. The startup handshake, `assert_engine_seam`, already guards the upper side exactly
   ([section 2](#2-the-seam)).

**The floor is raised at the console release, not ahead of it.** `main`'s engine still reports its
last released version while it already carries a newer seam. A floor naming the next engine would
not resolve against `main`'s editable engine until that engine is published, and the CI jobs that
install the console editable would break. So engine X ships first, and the console release commit
raises the floor to X. Between releases the floor on `main` lags the engine; that is harmless,
because only the released wheel's value matters. The release gate checks that a floor exists, not
that its value is current, so choosing X stays a release step.

### Before it imports the console, `serve` checks whose package it is

The engine runs the console in its own process, so whatever sits at the import name
`messagefoundry_webconsole` runs with the engine's privileges. A wheel's code runs when it is
imported. So `messagefoundry serve`, and the service that runs the same command, checks the console
**before** it imports it (ASVS 15.2.4).

The check reads two things:

1. Which installed distributions claim the import name `messagefoundry_webconsole`. No distribution
   other than `messagefoundry-webconsole` may claim it.
2. Where the module file sits. It must sit inside that installed distribution, or inside a source
   checkout of this repository, such as an editable install from `packaging/messagefoundry-webconsole`.

It is **not** a signature check. It consults no package index, and it does not read what the
distribution contains. It also cannot reach an embedder that calls `create_app(serve_ui=True)` in its
own process, or an sdist, whose build code runs during `pip install` before any engine exists.

When the check fails, `serve` refuses to start and names the cause. Each cause has its own fix:

| Cause | What `serve` reports | Fix |
|---|---|---|
| A bare directory with no `__init__.py` holds the import name | a namespace package with no module file | Install the console. An installed package takes precedence over a bare directory. |
| Another installed distribution also claims the import name | the distribution names, beside the expected one | Uninstall the other distribution, then install the console if it is not installed. Reinstalling the console alone does not remove the other claim. |
| The file that would run belongs to no recognised install | the path of the file that would run | If it is the console you installed, reinstall it so its file list is recorded. If not, remove that file or take its directory off the import path (`PYTHONPATH`, the working directory); reinstalling the console does not help then, because that file is found first. |

To run the JSON API without the console instead, set `[security].serve_web_console = false`.

**The opt-out, for a layout the check cannot recognise.** A vendored install, a distro-built
package or a zipapp can fail this check even though the code is yours. Set the environment variable
`MEFOR_ALLOW_UNVERIFIED_WEBCONSOLE=1` (`true`, `yes` and `on` also count) for the engine process.
The refusal then becomes a warning that names the cause, and `serve` imports the console anyway. It
is an environment variable on purpose, not a config key: an operator who takes it can see it in the
process environment. Set it only when you have checked the reported path yourself.

---

## 2. The seam

The engine and package agree on a small, explicit contract centred on one engine **leaf** module,
[`messagefoundry/api/_ui_seam.py`](../messagefoundry/api/_ui_seam.py). It imports no engine core and no
console package, so `import messagefoundry.api.app` still succeeds with the console **uninstalled**
(`add_auth_routes` runs unconditionally and returns an `AdminHandlers` built from this leaf, so its
concrete type must live engine-side).

### `ENGINE_UI_SEAM` — the handshake digest

`api/_ui_seam.ENGINE_UI_SEAM: str` is the contract identity the engine ships: a 16-hex-character
SHA-256 digest of the contract surface, **derived and never chosen** (BACKLOG #1220). **Read the
current value from that module**; it is deliberately not restated here, because a value quoted in
prose goes stale silently (this line said "currently 1" back when the seam was a hand-picked
integer). The console declares `messagefoundry_webconsole.SUPPORTED_ENGINE_SEAMS: frozenset[str]`
and refuses a skew
at startup via `assert_engine_seam(engine_seam)`, which raises `UiSeamMismatch` with a clear message
rather than a raw `TypeError`. The handshake is designed in **three layers**; the two that are wired
fail loud:

1. **Install-time** — the floor on the engine dependency makes `pip`/`uv` refuse an engine older
   than the console's seam. It has no ceiling, so it never refuses a newer engine; layer 2 does
   that. It fires only for a console released with the floor: 0.4.0 is the first, and 0.3.0 and
   earlier declared a bare dependency (see §1).
2. **Startup-time** — `create_app`'s `serve_ui` tail calls `assert_engine_seam(ENGINE_UI_SEAM)`
   **before** it builds the deps bundle, so a package that changed the bundle *shape* for a new seam
   surfaces as `UiSeamMismatch`, not a kwargs `TypeError`. A second identical assert at the top of
   `mount_ui` is belt-and-suspenders. A pair far enough apart fails one step earlier, at the
   engine's import of the console, when one package imports a name the other lacks. The engine
   names that case too (BACKLOG #1907): `serve` prints `error: refusing to mount the web console:`
   and exits with code 2, and `create_app` raises a `RuntimeError`. Each says the console is
   installed but failed to import, and names `ENGINE_UI_SEAM` and the installed console version.
   The engine holds no minimum console version, so it names none.
3. **CI** — the package suite runs against the supported engine seam(s); the engine repo's snapshot gate
   (below) fails on an incompatible change the seam did not follow.

### `mount_ui(app, deps)` and the injected bundle

The engine injects a single frozen `UiDeps` dataclass (defined in `api/_ui_seam.py`) into `mount_ui`:

- `engine_seam`, `get_engine`, `get_gate`, `cookie_secure`, `default_scan_limit` — module-level engine
  callables that cross the seam without closure capture;
- `core: CoreHandlers` — the ~30 `create_app`-nested JSON handlers the moved `/ui` routes call directly
  (`list_connections`, `get_message`, `replay_message`, `purge_connection`, `search_messages`, …);
- `admin: AdminHandlers` — the ~26 `add_auth_routes`-nested admin/account/audit handlers plus two sync
  DTO-projection helpers (`user_summary_scoped`, `current_user`). `add_auth_routes(app)` **returns** this
  bundle (it runs before `create_app`'s own handlers exist, so the bundle is the only way to reach them).

Handler fields are typed `Callable[..., Awaitable[Any]]` (engine/gate params inside their signatures are
`Any`) so the console never imports `Engine`/`ApprovalGate` (both pull `store`/`pipeline`). `mypy
--strict` at the engine's `deps = UiDeps(...)` construction site still catches builder-signature drift
*within* a seam.

The auth dep factories — `require`, `require_step_up`, `require_reauth_only`, `get_auth`, `authorize_ws`,
`ws_token` — are **not** injected; the console imports them directly from `messagefoundry.api.security`
(leaf-safe). Their public surface is part of the seam's compat scope even so (a re-signature there
moves the seam) and is captured by the snapshot gate.

### The `app.state` hooks

`mount_ui` installs at least these always-on couplings as `app.state` hooks so the engine boots with the console
absent and the default deployment stays byte-identical:

| `app.state` hook | Installed value | Read by (engine) | Absent behaviour |
|---|---|---|---|
| `ui_csp` | the package-provided `UI_CSP` string (co-versioned with `app.js`/`app.css`) | the security-headers middleware, applied only when present | no `/ui` CSP (the `/ui` branch matches nothing) |
| `ui_ws_authorize` | `authorize_ui_ws` (browser cookie/CSWSH auth) | `/ws/stats` handshake | native `Authorization`-header path |
| `ui_connections_render` | `pages.connections_fragment` (server-rendered enrichment) | `/ws/stats` push | counts-only push |
| `ui_interrupted_render` | `pages.operation_interrupted` (the "Operation interrupted" page) | the `OperationInterrupted` 503 handler, for a `/ui` path (BACKLOG #5903) | the JSON 503 |

Because CSP moves with the client assets it governs, a CSP tweak for a new `app.js` source is a
**package-only** change: it edits no engine code. It still ships in a release of every package
([section 1](#1-architecture)).

---

## 3. The version-skew gate

Two separately installed wheels are exactly what makes runtime skew possible, matching version
numbers or not, so the engine repo carries a **contract-snapshot gate**. Its purpose: a silent,
incompatible change to the injected contract — a renamed handler field, a re-signatured
`api.security` dep or `AuthService` method, or a renamed field on a **DTO the console renders**
(which breaks render, not import, so `mypy` alone misses it) — must fail CI until `ENGINE_UI_SEAM`
is regenerated.

**The surface is DISCOVERED, not enumerated** (BACKLOG #1220). It used to be five hand-maintained
tuples in the generator, and three of them had drifted: a list like that cannot detect its own
omissions, because the gate's coverage *is* the list. Nothing below asks you to keep one current.

Four files implement it:

- [`scripts/seam_discovery.py`](../scripts/seam_discovery.py) — walks the console's own imports and
  uses to derive the surface it depends on: the `api.security` deps, every other name it imports
  from `auth.service` (constants, exceptions, result dataclasses; BACKLOG #2015), the `AuthService`
  members (methods **and** properties), the `app.state` attributes, and the DTOs it renders, closed over
  nested models. An idiom the walk cannot resolve exactly raises `SeamDiscoveryError` rather than
  being skipped, so a new blind spot is loud instead of silent.
- [`scripts/webconsole_seam_snapshot.py`](../scripts/webconsole_seam_snapshot.py) — emits a stable,
  deterministic text serialization of that surface: `ENGINE_UI_SEAM`; the `UiDeps` / `CoreHandlers` /
  `AdminHandlers` dataclass field names; the discovered cross-seam surface consumed outside the
  bundle; the DTO field sets, closed over nested models; and the enum member sets and `Literal` value
  sets those DTOs expose. Field names alone are not the contract — the console indexes a dict by
  `UploadedFileList.scope`, so a renamed literal would `KeyError` at runtime while a
  field-name-only snapshot stayed byte-identical. It also records what the console installs on
  the app, its route gates above all (BACKLOG #2709; the reason is the #2709 entry in
  `messagefoundry/api/_ui_seam.py`). That section is read from a live mount of the console with
  stub handlers. It always reads this repository's console: when the process already holds a
  console from another tree, such as the copy an install puts in site-packages, the script moves
  that copy aside for the read and imports the console from this repository. It refuses when the
  repository has no console. `console_route_gates` in the script lists at least what it covers and
  what it misses: for example, module-level data a gate reads is not covered, nor is a route's
  endpoint body.
- [`tests/golden/webconsole_seam.snapshot`](../tests/golden/webconsole_seam.snapshot) — the checked-in
  golden.
- [`tests/test_webconsole_seam_snapshot.py`](../tests/test_webconsole_seam_snapshot.py) — regenerates the
  snapshot and diffs it against the golden, failing with an actionable hint on any drift. It also
  pins the digest itself: `test_the_stored_seam_equals_the_derived_digest` fails any value that was
  not derived from the current surface.

This gate is the **sole backstop** against a *future* engine's render-breaking DTO rename that the
seam did not follow (the package CI matrix only covers engines that exist at package-CI time), so it
must stay comprehensive and blocking.

### Refreshing the seam on an intentional contract change

**You cannot know the new value in advance, and you never type one.** The seam is a digest of the
surface `seam_discovery.py` finds, so it exists only once the change is made and regenerated, and
`test_the_stored_seam_equals_the_derived_digest` fails any hand-written value.

When you deliberately change the injected contract (add/rename a `CoreHandlers`/`AdminHandlers` field,
change an `api.security` dep signature, rename a rendered DTO field or one of its `Literal` values,
add/remove an `app.state` hook or a consumed `AuthService` member, rename a name the console imports
from `auth.service`, add a console route or change a route's gate, BACKLOG #2709):

1. Make the contract change in the engine (and the matching consumer change in the package).
2. Regenerate the engine side:

   ```bash
   python scripts/webconsole_seam_snapshot.py --write
   ```

   That rewrites **both** `ENGINE_UI_SEAM` in
   [`messagefoundry/api/_ui_seam.py`](../messagefoundry/api/_ui_seam.py) and the golden
   [`tests/golden/webconsole_seam.snapshot`](../tests/golden/webconsole_seam.snapshot).

   **Use `--write`, never a shell redirect over the golden**, and note that this fails in the worst
   direction. A redirect writes the golden and never the constant, in every shell. The golden *embeds*
   whatever `ENGINE_UI_SEAM` currently says, so redirecting makes the golden agree with a stale or
   hand-typed value and `test_webconsole_seam_snapshot_matches_golden` goes **green** — measured
   against a fabricated `deadbeefdeadbeef`. Exactly one test refuses it,
   `test_the_stored_seam_equals_the_derived_digest`. (Windows PowerShell 5.1 also emits UTF-16LE with
   a BOM there, which the test cannot decode as UTF-8 at all; `pwsh` 7 does not.)
3. Set the console side **by hand, in the same commit**. `--write` deliberately leaves it alone — a
   tool that wrote both halves would turn the handshake into a self-consistent tautology, removing
   the one place a human states that this console build matches this engine contract. Its output
   prints the exact one-line edit, with the new value already in it; paste that.

   `messagefoundry_webconsole.SUPPORTED_ENGINE_SEAMS` in
   [`messagefoundry_webconsole/__init__.py`](../messagefoundry_webconsole/__init__.py) holds exactly
   one value (BACKLOG #279), and a test asserts `SUPPORTED_ENGINE_SEAMS == {ENGINE_UI_SEAM}`, so
   forgetting this step reds CI on the same commit rather than becoming a hard startup refusal at a
   deploying site. Widening it back to a range requires landing the cross-seam CI matrix in the same
   change.
4. Confirm green: `python -m pytest tests/test_webconsole_seam_snapshot.py -q`.
5. At release, set the floor on both sides: the engine `[webconsole]` extra and the package's
   `messagefoundry>=X` dependency. Set no ceiling; see
   [the floor section](#the-engine-requirement-is-a-floor-with-no-ceiling) and the RELEASE checklist.

**After any merge that moved the contract surface, regenerate. A clean merge is not evidence of a
correct digest.**

On a conflict, neither side is correct. If your branch and the base both moved the surface, the
*merged* surface derives a **third** digest matching neither branch, so taking either side ships a
value describing a tree that does not exist — and it looks like an ordinary conflict resolution.
Resolve the markers to anything at all, rerun `--write`, then set the console side by hand from its
output.

The quieter half is why the rule is worded for every merge rather than for conflicts. The three files
do not conflict together: the constant is one line and collides visibly, while the golden is long and
its sections **auto-merge**. That is the #1220 origin story exactly — two branches, a cosmetic conflict
in the constant's comment block, a golden that merged clean carrying both changes, and *resolving the
visible conflict correctly still shipped the fault*. Nothing raises its hand for the half that merged
quietly.

What catches it is that `test_the_stored_seam_equals_the_derived_digest` **recomputes** from the
surface rather than comparing two stored copies, so a stale digest reds CI. The consequence is
therefore a red leg and a clean `main`, not a shipped wrong seam — but it presents as an
unrelated-looking test failure on a merge somebody just resolved by hand, which is how a reader ends
up debugging the gate instead of rerunning `--write`.

If you see the snapshot test fail **without** having intended a contract change, that is the gate doing
its job: an incompatible change leaked in. Fix the change, or make the contract change deliberately and
rerun `--write` — never hand-edit the constant or the golden to silence it.

---

## 4. Developing and testing the package

The console is not standalone-buildable: it needs the engine present (it imports the engine's DTOs and
`parsing.tree.TreeNode`). Develop it editable, alongside the engine, in one venv:

```bash
# from the repo root, in the engine venv
pip install -e ".[dev]" -e packaging/messagefoundry-webconsole   # engine + console, editable

# the console's OWN suite (moved /ui tests live here, not in the engine's tests/)
python -m pytest packaging/messagefoundry-webconsole/tests -q
```

- The package's `[tool.pytest.ini_options]` sets `asyncio_mode = "auto"` (the relocated ASGI/security
  tests are bare `async def` with no marker — without this they would silently **not run**), plus the
  two session loop-scope keys matching the engine and a `--timeout` addopt so a hung ASGI test fails
  fast.
- The engine's own `pytest` no longer collects the `/ui` tests (engine `testpaths = ["tests"]`); CI runs
  the package suite as a second step on the same leg (`ci.yml`), so both suites exercise the same engine
  build. There is no cross-seam matrix, and none is needed while `SUPPORTED_ENGINE_SEAMS` holds a
  single value (BACKLOG #279 resolved the untested-range claim by narrowing it). Re-widening the set
  requires adding that matrix in the same change.
- Lint/type-check cover both trees:
  `ruff check messagefoundry messagefoundry_webconsole` and `mypy messagefoundry messagefoundry_webconsole`.
- The **package-absent** path is exercised by
  [`tests/test_webconsole_absent.py`](../tests/test_webconsole_absent.py) without needing a second
  venv. With the console uninstalled, the engine still imports, and `create_app(serve_ui=False)`
  builds a JSON-only app. `serve` decides before it builds any app, and the result turns on whether
  `serve_web_console` was set explicitly, in the file or the environment:

  | `serve_web_console` | `serve` with the console absent | Test |
  |---|---|---|
  | unset (on by default) | warns, serves the JSON API only, keeps running | `test_serve_default_on_soft_degrades_to_json_only_when_absent` |
  | explicit `true` | prints an error and exits with code 2 | `test_serve_explicit_console_refuses_when_absent` |
  | explicit `false` | serves the JSON API only and never looks for the console | none |

  Both tests mock the app and the server, so they check the exit code and the message, not a live
  JSON-only serve. An embedder that calls `create_app(serve_ui=True)` directly gets a clear
  `RuntimeError`, not a bare `ImportError`. A console that is installed but fails to import is a
  different case, with its own message, and
  [`tests/test_webconsole_import_failure.py`](../tests/test_webconsole_import_failure.py) covers it.

---

## 5. Honest scope — what this does and does not decouple

Option B decouples **development and test**. It does **not** buy release or deploy independence:
the console is released with every engine release, at its version ([section 1](#1-architecture)).

**Genuine wins**

- The route paths and the WebAuthn ceremony JSON contract are now co-versioned with `app.js` (all in the
  package), resolving the previous latent JS-vs-endpoint split.
- The `/ui` CSP is co-versioned with the `app.js`/`app.css` it governs (via the `ui_csp` hook), so a
  client-asset CSP change is a package-only change.
- Console-internal changes — presentation, client JS, `app.js` CSP tweaks — are **package-only**
  changes: they edit no engine code and leave the seam where it was. They still ship in the next
  release of every package ([section 1](#1-architecture)). Since BACKLOG #2709 at least these are
  not package-only: a change that adds a console
  route or changes a route's gate, and an edit to a console function a gate reaches by plain
  name, such as an `_auth` helper it calls, or to a middleware argument or the WebSocket
  authorizer. The seam digest records each of those, so the change moves the seam and needs an
  engine that ships the new value. A helper reached another way, such as through a module
  attribute, is not recorded, so an edit to it does not move the seam. That is the point: a console released from a tree
  whose route gates differ in what the digest records pins a different digest, and is refused at
  mount. Section 3 says where the list of what it records, and misses, is kept.

**Residual coupling (unchanged by the extraction)**

- **Deploy.** The package is co-installed in the engine's venv and mounted in-process, so shipping a new
  console build still requires an **engine process restart** to rebuild the app — no hot-reload, no
  separate process/origin. This is the accepted cost of keeping the same-origin security model.
- **New engine-data features.** A console change that needs a new engine handler, a new DTO field, or a
  new `/ws` push field still requires an engine edit **plus a seam change plus a coordinated release**.
  Only changes expressible over the existing contract are package-only.
- **Hard cross-seam import.** `api.security`'s dep surface is imported directly (outside `UiDeps`), so a
  signature change there breaks the console outside the type-checked construction site — it is in the
  seam's compat scope and the snapshot gate.
- **Same-origin security is unchanged.** The console's `SameSite=Strict` session cookie, the
  `Origin`/`Sec-Fetch-Site` CSRF check on every `/ui` POST, the CSWSH `Origin` WS check, step-up
  re-auth + `reauth_next` unlock mapping, and dual-control all moved **verbatim** and read
  `request(.websocket).app.state`, not `create_app` locals — see [SECURITY.md](SECURITY.md).

---

## Related

- [ADR 0065 — web ops dashboard](adr/0065-web-ops-dashboard.md)
- [`packaging/messagefoundry-webconsole/RELEASE.md`](../packaging/messagefoundry-webconsole/RELEASE.md) — the owner publish checklist
- [`packaging/messagefoundry-webconsole/CHANGELOG.md`](../packaging/messagefoundry-webconsole/CHANGELOG.md)
- [SECURITY.md](SECURITY.md) — the `/ui` same-origin security model
- [ARCHITECTURE.md](ARCHITECTURE.md), [MENTAL-MODEL.md](MENTAL-MODEL.md)
