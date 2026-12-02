# 0149 — Multi-ecosystem SBOM, VEX, and an SBOM quality gate

- **Status:** Accepted  <!-- build in progress; owner-approved "go" 2026-07-21 -->
- **Date:** 2026-07-21
- **Related:** ADR 0017 (container image) · ADR 0088 (apiclient) · [`docs/SUPPLY-CHAIN.md`](../SUPPLY-CHAIN.md) · `.github/workflows/release.yml` · `.github/workflows/security.yml` · deep-research report 2026-07-21

---

## Context

MessageFoundry already ships a strong software supply-chain baseline: a release-time CycloneDX SBOM,
Sigstore keyless signing, SLSA build provenance, PyPI PEP 740 attestations, and pip-audit / npm-audit /
bandit / gitleaks / semgrep / Trivy / OpenSSF-Scorecard gates in CI. A deep-research pass against the
current CISA/NTIA/OpenSSF guidance (verified claim set, 2026-07-21) surfaced four concrete gaps that a
healthcare integration vendor selling to hospital security teams should close. MessageFoundry is **not**
an FDA-regulated medical device (owner-confirmed), so this is **procurement/trust hardening driven by
customer expectations, not a regulatory mandate** — which is exactly where the project already leads.

The gaps, measured against the shipped baseline:

1. **Licenses absent + no lifecycle declared.** The SBOM was generated with `cyclonedx-py requirements
   requirements.lock`; the `requirements` parser has no package metadata, so component **licenses** were
   empty (a draft-2025 CISA minimum element), and no `metadata.lifecycles` (CISA "Build" SBOM Type /
   "Generation Context") was declared.
2. **Single-ecosystem coverage.** The SBOM covered only the all-extras Python lockfile. The **VS Code
   extension** (npm) and the **container image** (Debian base + system libs + installed Python) — both
   real distribution surfaces — had no SBOM, though pip-audit/npm-audit/Trivy already watch their trees.
   NTIA's *Software Consumers Playbook* expects a container-contents manifest and enumeration of runtime
   dependencies across ecosystems.
3. **No SBOM quality measurement.** Nothing scored the SBOM's completeness against the NTIA minimum
   elements, so a regression in SBOM quality would pass unnoticed.
4. **No VEX.** An SBOM lists what is *present*; it cannot say whether a flagged CVE is *exploitable* in
   context. Without a VEX companion, hospital operators running their own scanners must chase every CVE
   against our dependencies rather than the ones that actually matter.

This must not weaken any existing invariant. In particular it must not touch the **[reliability
invariant](../../CLAUDE.md)** (staged queue / at-least-once) or the **count-and-log invariant** — these
are build/release-pipeline and documentation changes only, with one new **stdlib-only, side-effect-free**
helper script. It must also respect the publishing rule that **security-posture docs stay private**
(the retired publish deny-list covered
`docs/security`); the SBOM/VEX and the operator guide are **transparency artifacts meant to be public**,
so they live outside the deny-listed paths.

## Decision

Close all four gaps with build/release-pipeline changes plus one committed helper and two data/doc
artifacts — **no engine code changes**:

1. **License-complete, lifecycle-declared Python SBOM.** Generate via `cyclonedx-py environment` from an
   install of the **hash-locked core runtime** (`docker/locks/requirements-core.lock`) — environment mode
   reads installed dist metadata, so licenses populate — then run a new
   [`scripts/security/sbom_finalize.py`](../../scripts/security/sbom_finalize.py) to inject
   `metadata.lifecycles=[{"phase":"build"}]` and backfill the hatchling-**dynamic** root-component version
   (which `--pyproject` leaves null). The core lock is the honest closure `pip install messagefoundry`
   pulls; the all-extras `requirements.lock` stays covered by pip-audit. **`--output-reproducible` is
   deliberately NOT used** — it strips the SBOM timestamp, itself a CISA/NTIA minimum element; artifact
   reproducibility is already provided by the SLSA/Sigstore attestation.
2. **Multi-ecosystem SBOMs.** Add a **container-image** CycloneDX SBOM (`trivy image --format cyclonedx`,
   in the existing `trivy` job that already builds the image — captures OS + Python layers) and a **VS
   Code extension** CycloneDX SBOM (`@cyclonedx/cyclonedx-npm@6.0.0 --package-lock-only`, install-free
   like the npm-audit job — the **full** tree, since the extension is esbuild-bundled with no runtime npm
   deps, so its build toolchain is the only npm supply chain worth inventorying). Both are finalized by the
   same helper and retained as CI artifacts. *Amended 2026-11-17 (PR 3039):* the `cyclonedx-npm`
   version is the one [`ci/npm-tools/package.json`](../../ci/npm-tools/package.json) pins, not
   `6.0.0`. That file also declares the schema-validator packages the tool's major-7 line no longer
   installs, and `security.yml` passes `--spec-version 1.6 --validate`, so the extension SBOM stays on
   1.6 and a run fails when the validator is missing rather than skipping validation. Why, and what a
   failure there does, is that step's comment; removing those packages breaks the step.
3. **SBOM quality gate.** Score the Python engine and npm extension SBOMs with `sbomqs` (pinned `v2.0.11`,
   checksum-verified) — advisory (`sbomqs score -b` + NTIA breakdown), printed to the CI/release log, never
   blocking. *Amended 2026-09-30 (owner ruling, BACKLOG #1698):* the SCORE stays advisory, but in
   `release.yml` a failure to verify the sbomqs binary against its pin now blocks the release; see
   Consequences. *Amended 2026-09-18 (BACKLOG #1698): "checksum-verified" now means two different things by
   workflow.* `security.yml` still verifies against the release's own `checksums.txt`, which is adequate in
   a job holding `contents: read`. `release.yml` verifies against a **SHA-256 literal held in this repo**,
   because that copy runs inside `id-token: write` — beside the identity that Sigstore-signs and publishes
   the release, and before the signing step — and a same-origin checksums file is replaced by whoever
   replaces the asset it attests. (The container-image SBOM is generated + retained in the separate `trivy` job but not scored,
   to avoid a second pinned-tool install there; it can be scored on demand from the retained artifact.)
4. **VEX companion.** Maintain an **OpenVEX** source of truth at
   [`security/vex/messagefoundry.openvex.json`](../../security/vex/messagefoundry.openvex.json). Wire it
   into our own Trivy gate (`--vex … --show-suppressed`) so an assessed `not_affected`/`fixed` CVE is
   suppressed (and logged) here too, and **ship it** — the release attaches, Sigstore-signs, and
   SLSA-attests it alongside the SBOM, so operators feed the same file to their own scanners. It starts
   with **zero statements** (an honest, valid empty document — no fabricated assessments); a maintainer
   adds statements when a real CVE needs triage (process: `security/vex/README.md`).

The shipped release additionally **signs and attests the SBOM and VEX** themselves, not just the code
artifacts, so their provenance is verifiable too.

## Acceptance Criteria

- **AC-1** — WHEN `sbom_finalize` runs on a CycloneDX BOM with no `metadata.lifecycles`, THE SYSTEM SHALL
  inject `[{"phase":"build"}]` (overridable via `--phase`).
  → `tests/test_sbom_finalize.py::test_injects_build_lifecycle`
- **AC-2** — WHEN the primary component version is null AND `--set-version-from` is given, THE SYSTEM SHALL
  backfill it from that file's `__version__`.
  → `tests/test_sbom_finalize.py::test_backfills_dynamic_version`
- **AC-3** — IF the document's `bomFormat` is not `CycloneDX`, THEN THE SYSTEM SHALL exit non-zero so a
  release cannot ship a broken SBOM.
  → `tests/test_sbom_finalize.py::test_rejects_non_cyclonedx`
- **AC-4** — THE SYSTEM SHALL be idempotent: a second run over a finalized BOM changes nothing.
  → `tests/test_sbom_finalize.py::test_idempotent`
- **AC-5** — WHERE a shipped SBOM has a non-null primary-component version, THE SYSTEM SHALL NOT overwrite
  it (npm/container SBOMs keep their own version).
  → `tests/test_sbom_finalize.py::test_preserves_existing_version`
- **AC-6** — WHEN a release or the daily security workflow runs, THE SYSTEM SHALL emit license-complete
  CycloneDX SBOMs for the Python engine, the npm extension, and the container image, plus attach the
  OpenVEX companion to the release. → verified by the `release.yml` `workflow_dispatch` dry-run and the
  `security.yml` `sbom`/`trivy` jobs (CI-observed; no pytest).

## Options considered

1. **CycloneDX everywhere, per-ecosystem SBOMs, OpenVEX, sbomqs advisory — CHOSEN.** Reuses the format
   MessageFoundry already emits (native VEX story), the jobs that already build the artifacts, and the
   install-free lock/lockfile sources. Lowest blast radius, no engine code.
2. **Aggregate one SBOM across all ecosystems (e.g. Syft over the whole repo).** Rejected: conflates three
   distinct distribution artifacts with different PURLs/lifecycles; per-artifact SBOMs are what NTIA and
   consumers expect, and it would add a new heavyweight tool where `cyclonedx-py`/`cyclonedx-npm`/`trivy`
   already fit each ecosystem.
3. **Dual-emit SPDX alongside CycloneDX.** Deferred (not rejected): both are feature-equivalent and
   `sbomqs`/Syft can convert, but no consumer has asked for SPDX; revisit if SPDX-centric procurement
   appears. Recorded as an open item, not built here.
4. **Make sbomqs / Trivy-image / VEX BLOCKING.** Rejected for now: these are advisory first (matching the
   existing SBOM/Trivy posture) so a fast-moving external tool or vuln-DB day cannot wedge a PR. Promote to
   blocking deliberately once a baseline is established.

## Consequences

**Positive** — Licenses + lifecycle + primary-component version now populate the shipped SBOM; three
distribution surfaces (PyPI package, npm extension, container image) each get a CycloneDX SBOM; SBOM
quality is machine-scored every run; a signed, attested VEX travels with each release and is wired into
our own scanner, closing the SBOM→VEX→gate loop. Strengthens the answer to hospital procurement security
questionnaires — a differentiator vs. Mirth/Corepoint, which ship no SBOM.

**Negative / risks** — More release/CI surface to maintain (pinned tool versions: `cyclonedx-bom~=7.3`,
`@cyclonedx/cyclonedx-npm@6.0.0`, `sbomqs v2.0.11` — bump deliberately; *amended 2026-11-17:*
the `cyclonedx-npm` pin is the one in `ci/npm-tools/package.json`, see Decision item 2). *Amended 2026-09-18:* bumping
sbomqs in `release.yml` is now **two coupled edits in one commit** — `VER` and `SBOMQS_SHA256` — and the
new digest should be taken from **both** the release `checksums.txt` and GitHub's server-side asset
`digest` field, two independent routes, which is what makes the literal evidence rather than a copied
line. Moving only `VER` fails the `sha256sum -c`. *Amended 2026-09-30 (owner ruling, BACKLOG #1698):*
this sentence used to say that step was `continue-on-error: true`, so the release still succeeded while
shipping no sbomqs score, silently. That no longer holds in `release.yml`. The download, the in-repo pin
check and the install are now their own step with no `continue-on-error`, so a pin failure **blocks the
release**; only the `sbomqs score` step stays advisory. `security.yml`'s copy is unchanged. *(Corrected for BACKLOG #5475: `security.yml`'s SBOM jobs now split the same way, so a failed sbomqs checksum fails the scheduled run; `sbom` still verifies against the release's own `checksums.txt`.)* What no offline test can catch is whether a digest is the RIGHT one for a version —
that means fetching the asset, the network dependency the in-repo pin exists to remove. What a test
*could* catch, and does not today, is the two literals moving apart at all: pinning the `(VER,
SBOMQS_SHA256)` pair, and asserting release.yml's `VER` matches security.yml's, would force both edits
into one commit. Filed, not built — recorded here so the gap is not re-derived as unavoidable. The core-lock-derived SBOM
represents the default runtime, not every extra (mitigated: pip-audit audits the all-extras set; the doc
states the scope). The VEX is hand-maintained and must not drift into stale/false assessments (mitigated:
`security/vex/README.md` process + honesty requirement).

**Out of scope** — SPDX dual-emit (option 3); publishing/pushing the container image or the `.vsix` to a
registry/marketplace via CI (unchanged: operators build the image, the extension ships separately);
promoting any of these gates to blocking; automated VEX generation.

## Amendment 2026-09-30 — a second engine SBOM, resolved on Windows

**Finding.** The core lock carries `sys_platform` markers. `colorama` and `sspilib` install only on
`win32`; `uvloop` installs where its marker allows, which excludes at least `win32`. `cyclonedx-py environment` lists what is installed, so the one
engine SBOM, built on `ubuntu-latest`, listed `uvloop` and left out the other two. The engine runs as a
Windows service (`docs/SERVICE.md`) as well as in the Linux container. So a deploying site on Windows
would have received an SBOM naming a package it does not run and missing two it does. Measured
2026-09-30 on Windows, Python 3.14.6, `cyclonedx-bom` 7.3.1, from the same recipe: 40 components with no
pip, each with a license, version and PackageURL, including `colorama` 0.4.6 and `sspilib` 0.5.0, and no
`uvloop`.

**Decision.** Ship two engine SBOMs: `messagefoundry-sbom.cdx.json` (Linux, unchanged) and
`messagefoundry-sbom-windows.cdx.json` (Windows).

- `release.yml` gains a `sbom-windows` job on `windows-latest`. It holds `contents: read` only, builds
  the SBOM and uploads it as a workflow artifact. The `release` job `needs:` it, downloads the file,
  and signs, SLSA-attests, scores and attaches it exactly as it does the Linux SBOM. Nothing from the
  artifact executes in the privileged job. A release that cannot build the Windows SBOM does not ship,
  rather than shipping without it.
- `security.yml` gains a matching `sbom-windows` job, the pre-tag dry-run for the release job, as `sbom`
  already is for the Linux step. `tests/test_ci_venv_pinning.py` holds each runner's pair of installs
  byte-identical.
- The Windows scratch venv takes the Linux step's shape: made with `--without-pip` and filled by the
  outer interpreter's pip through `--python`, so the venv's seeded pip is not listed as an engine
  component. Every path to it is absolute: a relative `--python` path fails on Windows with WinError 2.
- `sbom_finalize.py --record-sys-platform` records the finalizing interpreter's own `sys.platform` in
  each engine SBOM, as the `metadata.properties` entry `messagefoundry:resolved-for:sys_platform`
  (`linux` or `win32`). The two files share a root component, so without it only the filename told
  them apart. The helper runs in the same step as the install, so the value names the runner that
  resolved the lock. It is not a check on the components.

**Options considered.**

| Option | Verdict |
|---|---|
| One SBOM listing the union, with a platform property per component | Rejected. CycloneDX has no standard field that scopes a component to a platform, and scanners such as `trivy sbom` would read the union as installed everywhere. A site would get findings for packages it does not run. It also needs a hand-written merge step beside the generator. |
| Build the Windows set on Linux with `pip install --platform win_amd64` | Rejected. `--platform` changes which wheel tags pip accepts. pip still evaluates environment markers against the interpreter running it, so the markers this amendment is about would resolve as Linux. |
| A Windows matrix leg of the `release` job | Rejected. That job holds `id-token: write`, so every signing and publishing step would need a platform guard, and the Windows leg would run beside the signing identity. |
| A separate unprivileged Windows job, handed over as an artifact | **Chosen.** |

**Costs.** One `windows-latest` job per release and per nightly `security.yml` run. This repository is
public, so hosted runners cost no money, but each run takes a Windows runner from the shared pool. The
release now also depends on a Windows runner being available.

**Not changed.** The npm extension and container-image SBOMs. The container SBOM already covers the Linux
image as a whole.

**Follow-up, same day: the Linux SBOM leaves the signing job too.** The `release` job still built the
Linux SBOM itself, so the release-tools install, the core-lock install and `cyclonedx-py environment`
ran beside its `contents: write`, `id-token: write` and `attestations: write`. The reason this amendment
gave for building the Windows SBOM apart applies to the Linux one unchanged: producing an SBOM needs no
write scope.

- `release.yml` gains a `sbom-linux` job on `ubuntu-latest`, shaped like `sbom-windows`: `contents:
  read` only, the same job guard as `release`, and an upload that fails on a missing file. Its build
  step is the Linux step moved verbatim, so its install lines stay byte-identical to `security.yml`'s
  `sbom` job.
- The `release` job `needs:` both jobs and builds no SBOM. It downloads both files, then scores, signs,
  SLSA-attests and attaches them. `tests/test_release_pipeline.py` refuses a `cyclonedx_py` step back
  inside it.
- Two jobs rather than one matrix job. The two build steps differ in every path, so a matrix would carry
  one platform-guarded step per runner. `tests/test_ci_venv_pinning.py` also pairs each release step with
  its `security.yml` twin by the job's literal `runs-on`, and a matrix makes that an expression.
- Cost: one more `ubuntu-latest` job per release. A failure in either SBOM job now skips the whole
  `release` job, including its always-run artifact upload, as a Windows failure already did.

## Amendment 2026-10-16 — the Linux container is not a supported v1 deployment path

> Append-only. It records an owner ruling and does not change the Status line above.

The 2026-09-30 amendment above says the engine runs "in the Linux container". Under the owner's
2026-10-16 v1 platform [ruling](../SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target),
neither the container nor a Linux host is a supported way to deploy v1. The Windows SBOM describes
the core runtime of the supported v1 install. The release still ships the Linux SBOM, `security.yml` still
builds the container-image SBOM, and nothing in the jobs above changes.

## To resolve on acceptance

- [x] Confirm MessageFoundry is not FDA-regulated (owner-confirmed 2026-07-21) — no medical-device SBOM
      field mandate applies.
- [ ] After the first daily `security.yml` run, capture the sbomqs baseline score and decide whether to
      promote scoring/Trivy-image to blocking (tracked separately, not in this ADR).
