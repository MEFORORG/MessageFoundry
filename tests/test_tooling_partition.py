# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Pin the tooling partition against the tree, and against ci.yml.

``tests/tooling_manifest.txt`` decides which tests run on the engine legs and which move to the
path-gated ``tooling`` job. Nothing else does -- there is no filename pattern and no directory. That
makes the manifest load-bearing in a way a list of names usually is not, and it can rot in two
directions with opposite costs:

* A NEW HARNESS TEST NOBODY LISTS runs on every engine leg forever. Costs wall-clock on the critical
  path, which is the whole thing the partition exists to remove. Merely wasteful.
* A LISTED TEST WHOSE SUBJECT IS ENGINE SOURCE stops running on engine PRs. It goes on passing in the
  tooling job -- on a `scripts/**` path gate that an engine PR never trips -- so nothing reports a
  gap. That is a gate resting on a false premise (CLAUDE.md section 11), and it is why the rule for a
  new entry is "when ambiguous, leave it off".

The second is why ``_STAYS_WITHOUT_IMPORTING`` is an explicit list rather than an ``and not
name.startswith(...)`` escape hatch: every file that looks like harness but is not gets named here,
once, with the reason visible in review.

Three regex classifiers were tried before this file existed and each got a different obvious case
wrong. Relocating the tier into ``tests/tooling/`` was tried next and reverted -- the files are
coupled to their location in at least five ways. This test is the residue of both: keep the list
honest, and let the mechanism stay boring.
"""

from __future__ import annotations

import ast
import functools
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

from tests import _tooling_manifest as tooling_manifest
from tests._bash_resolver import explain_returncode, probe_env, require_bash
from tests._ci_paths import plant_lists

_ROOT = Path(__file__).resolve().parents[1]
_TESTS = _ROOT / "tests"
# Python reads the manifest through tests/_tooling_manifest.py (BACKLOG #1434), so its path comes
# from there too. test_the_manifest_has_one_reader reds on at least the shapes a copy has taken.
_MANIFEST = tooling_manifest.MANIFEST
_CI = _ROOT / ".github" / "workflows" / "ci.yml"

# `messagefoundry_webconsole` MUST be named explicitly. `\b` does not end the alternation after
# `messagefoundry`, because `_` is a word character and there is no boundary between them -- so a bare
# `(messagefoundry|...)\b` does NOT match `from messagefoundry_webconsole...`. That is not a passive
# hole. This pattern is used in BOTH directions: test_no_listed_test_imports_the_engine stays green on
# a listed test that imports the shipped console, and test_every_non_engine_test_is_classified runs it
# in reverse and therefore DEMANDS every console-importing test be listed as tooling. It admitted
# test_webconsole_monitoring_fips.py to the manifest, where it then ran in no CI job at all.
#
# The console is shipped product source (packaging/messagefoundry-webconsole, mounted in-process at
# /ui), so a test importing it is an engine test by subject. Keep the `_webconsole` arm explicit
# rather than widening to `messagefoundry\w*`: the point is to name what counts as the product, and a
# wildcard would silently absorb any future `messagefoundry_`-prefixed helper that is not.
#
# `_toolkit` is named for the same reason (ADR 0201). The toolkit distribution receives code that
# moves out of messagefoundry/, so a test that imports only the toolkit is still an engine test by
# subject. Without the arm it would be pushed into the path-gated tooling job, and stop running on
# the pull requests that change the toolkit.
_ENGINE_IMPORT = re.compile(
    r"^\s*(from|import)\s+(messagefoundry(?:_webconsole|_toolkit)?|harness|tee)\b", re.M
)

# Tests that do NOT import the engine and nonetheless belong on the engine legs. The criterion,
# stated here once: a change to the test's SUBJECT sets ci.yml's `code` output but not its
# `tooling` output, so only the engine legs would meet that change (vault BACKLOG #3766 item 43).
# Most entries read messagefoundry/** off disk; at least some read other files the tooling path
# gate does not match, and each comment names what it reads. A scanner is still a guard on the
# thing it scans.
_STAYS_WITHOUT_IMPORTING = frozenset(
    {
        # Reads messagefoundry/config/models.py (the ActiveWindow/Schedule window evaluator, as its
        # positive control) and rglobs messagefoundry/auth/**.py (the absence assertion). The absence
        # arm is exactly why this cannot be tooling: what it guards against is a time-window read
        # appearing inside auth/, which arrives as an ENGINE diff and does not trip the tooling job's
        # path gate (ci.yml's `changes` job). Listed as tooling it would face nothing on
        # the change that breaks it. Its other half reads docs/SECURITY.md, which is what makes it a
        # doc-drift guard, but the doc half is not the reason it stays.
        "test_adaptive_attributes_doc_drift.py",
        # Reads messagefoundry/api/app.py to pin the ADR 0167 gate's log-line prefixes that
        # scripts/service/measure-store-access.ps1 tells apart. An engine diff that rewords them must
        # meet this test, and the tooling job's path gate would not run it then.
        "test_measure_store_access_gate_refusal.py",
        # Reads tests/conftest.py and packaging/messagefoundry-webconsole/tests/{conftest,
        # _ui_clients}.py off disk, the two copies of the in-process browser stand-in that every
        # /ui write test in both suites runs through (vault BACKLOG #3316). No messagefoundry/**
        # file, but its subject is how the engine and console suites measure the /ui origin
        # check, and a drift arrives as a test diff on the engine or console side that the
        # tooling job's path gate would not see. Ambiguous, so it stays.
        "test_browser_standin_copies_agree.py",
        # Reads messagefoundry/config/ai_policy.py, messagefoundry_toolkit/anon/__init__.py and
        # harness/load/corpus.py off disk (BACKLOG #2996). It fails when the ai_policy or corpus
        # docstring calls the anonymizer's output PHI-free again. Its anon/__init__.py arm is about
        # the "byte-identical tee/anon/" claim only: it fails when that docstring makes the claim
        # again. Either change arrives as an ENGINE, toolkit or harness diff, which does not trip
        # the tooling path gate. Its other arms read docs/*.md, and they are not the reason it stays.
        "test_anon_doc_claims.py",
        # Reads messagefoundry/config/settings.py off disk and parses the comment above
        # AuthSettings.require_mfa (vault BACKLOG #3474). It fails when that comment gives the old
        # exposure rule again, which arrives as an ENGINE diff the tooling path gate does not see.
        # Its other arms read docs/SECURITY-LOOSENING.md and docs/CONFIGURATION.md, and they are
        # not the reason it stays.
        "test_exposure_rule_doc_drift.py",
        # Lists messagefoundry/ as a directory and holds every folder token in the Mermaid blocks of
        # docs/architecture-diagram.md (`pipeline/`, `store/`, ...) to a folder that exists. What
        # breaks that arm is an engine package being renamed or removed, which arrives as an ENGINE
        # diff, and the `tooling=true` predicate in ci.yml names no `messagefoundry/` path. Listed
        # as tooling it would run on no leg for that change. Its other arms read docs/*.md. The
        # tooling predicate does name `docs/`, so those arms alone would be reached there, but they
        # are not the reason it stays.
        "test_architecture_diagrams.py",
        # Starts uvicorn the way serve does (by host and port, on uvicorn's "auto" loop) and reads
        # IPV6_V6ONLY off the API's listening socket (vault BACKLOG #3764 item 6). It imports no
        # engine module, but its subject is the engine's API listener and the uvloop dependency in
        # messagefoundry's own metadata, so a change that breaks it arrives as an ENGINE or
        # dependency diff the tooling path gate does not see.
        "test_api_listener_ipv6_only.py",
        "test_asvs_apply.py",
        # The same writer as test_asvs_apply.py, so it stays where that file stays (BACKLOG #5455).
        "test_asvs_apply_header_splice.py",
        "test_asvs_residual_lint.py",
        # Loads scripts/bench/stage_residency.py by path, and that tool imports
        # messagefoundry.config.settings and messagefoundry.store.base at module scope. An ENGINE diff
        # to either can break it and does not trip the tooling path gate.
        "test_bench_stage_residency.py",
        # Reads changelog.d/ and CHANGELOG.md (BACKLOG #2080). A changelog fragment arrives on an
        # ENGINE pull request -- that is where every entry is written -- and does not trip the tooling
        # job's path gate, so listed as tooling this would face nothing on the change that breaks it.
        # It loads scripts/release/changelog_fragments.py by path; that is the RULE, not its subject.
        "test_changelog_fragments.py",
        # Reads messagefoundry_webconsole/static/app.js off disk. That is shipped product source by
        # this file's own stated rule -- the `_webconsole` arm of _ENGINE_IMPORT above exists to say
        # the console counts as the product -- so a test whose SUBJECT is that file is engine-subject
        # even though it imports nothing. The guard fires when the console starts writing a browser
        # storage prefix docs/PHI.md does not name, which arrives as a console diff and does not trip
        # the tooling path gate.
        "test_browser_storage_doc_drift.py",
        "test_c901_delta.py",
        # Reads messagefoundry/**, messagefoundry_webconsole/**, messagefoundry_toolkit/** and
        # harness/** off disk with ast, and fails when a raw client-address read appears outside
        # api/security.client_ip (BACKLOG #2289). What breaks it is an ENGINE or console diff, which
        # does not trip the tooling path gate, so listed as tooling it would run on no leg for that
        # change.
        "test_client_ip_single_extractor.py",
        # Reads the engine and console packages off disk with ast, and fails when a new reader of the
        # connection flag appears (BACKLOG #2623). What breaks it is an engine or console diff.
        "test_connection_flag_readers.py",
        # NOT engine source, but it meets the criterion above and the claim is spelled out
        # for review. Its subject is the TEST TREES: it scans both `testpaths` roots for a bare
        # `import conftest`, which binds to whichever root pytest loaded first (BACKLOG #1255). The
        # gating argument is the one that keeps test_control_char_check.py here, applied to a
        # different scanned population: what it guards is `tests/**` and
        # `packaging/messagefoundry-webconsole/tests/**`, and a change to either sets `code=true` (a
        # .py path) but NOT `tooling=true` -- that gate names only four tests/ files (conftest.py,
        # _tooling_manifest.py, tooling_manifest.txt, test_tooling_partition.py). Listed as tooling
        # it would be deselected by `-m 'not tooling'` on the engine legs AND unreached by the
        # tooling job's path gate, so the PR that adds the offending import would face nothing.
        "test_conftest_name_collision_guard.py",
        # NOT engine source, but it meets the criterion above, as
        # test_conftest_name_collision_guard.py above does. Its subject is docker/Dockerfile, a
        # shipped artifact: it holds the base image to a digest and every pip install to a hash
        # (BACKLOG #1193). A Dockerfile edit sets `code=true` but NOT `tooling=true`, so listed as
        # tooling it would be deselected on the engine legs and unreached by the tooling path gate.
        "test_container_build_pins.py",
        # Same widening as test_container_build_pins.py above: its subject is docker/Dockerfile, the
        # postgres lock and the two HA templates (BACKLOG #5933), shipped artifacts whose diff sets
        # `code=true` but NOT `tooling=true`.
        "test_container_postgres_variant.py",
        # Reads docker/Dockerfile's ENTRYPOINT and rglobs messagefoundry/**.py, and holds ci.yml's
        # `docker` path arm to the named engine start-path modules (vault BACKLOG #3455). What
        # breaks it includes at least a start-path module renamed or removed, an ENGINE diff, and an
        # ENTRYPOINT edit, a docker/ diff. Neither of those trips the tooling path gate. It also
        # holds two tests of tests/_workflow_contexts.py, an edit to which alone trips no tooling
        # arm either (BACKLOG #5472).
        "test_ci_docker_gate.py",
        "test_cp1252_console_safety.py",
        # Arrived with #421 while this branch was in flight. Same shape as cp1252_console_safety and
        # licence_header_gate above: a repo-wide scanner over TRACKED TEXT, which includes
        # messagefoundry/**. A control byte landing in engine source is caught by this gate and no
        # other, so gating it behind scripts/** would leave the engine change that introduced one
        # facing nothing. It builds most cases in tmp_path, but test_list_reports_scope_and_exits_zero
        # reads the real `git ls-files` scope -- which is the half that makes it engine-subject.
        "test_control_char_check.py",
        "test_crypto_inventory_scanner.py",
        "test_ech_record_premise.py",
        # Same shape as control_char_check and licence_header_gate above, and listed for the same
        # reason: a repo-wide scanner over TRACKED SOURCE, which includes messagefoundry/**. An
        # invalid escape landing in engine source becomes a SyntaxError on a future Python and takes
        # that whole module at COLLECTION -- so it surfaces as FEWER TESTS, not as a failure, and
        # this gate is the only thing that catches it. Gating it behind scripts/** would leave the
        # engine change that introduced one facing nothing. Most arms build in tmp_path, but
        # test_the_tracked_tree_is_clean and test_list_reports_scope_and_exits_clean read the real
        # `git ls-files` scope -- which is the half that makes it engine-subject.
        "test_escape_sequence_check.py",
        # AST-walks messagefoundry/**, messagefoundry_webconsole/**, messagefoundry_toolkit/** and
        # harness/** for every path join and holds each site to its census (BACKLOG #1130). A new
        # join arrives as an ENGINE diff, which does not trip the tooling path gate, so as tooling
        # it would face nothing there.
        "test_file_path_join_census.py",
        # AST-scans messagefoundry/**/*.py for every `raise ... from None` and holds each site to a
        # reviewed list (BACKLOG #1796). A new site arrives as an ENGINE diff,
        # which does not trip the tooling path gate, so as tooling it would face nothing there.
        "test_from_none_is_not_redaction.py",
        "test_licence_header_gate.py",
        # NOT engine source, but it meets the criterion above, as
        # test_conftest_name_collision_guard.py does and for the same reason. Its subject is
        # tests/_log_absence.py, the positive control that at least the engine and console suites'
        # log-absence checks call (vault BACKLOG #3766 item 9). A change to that helper arrives as
        # a tests/ diff, which sets `code=true` but NOT `tooling=true`, so listed as tooling this
        # would run on no leg for the change that breaks it.
        "test_log_absence_helper.py",
        # Parses messagefoundry/api/app.py (the factories' allow_no_auth pass-through) and every
        # other source file outside tests/ off disk without importing them. What it guards is a
        # sign-in-off app appearing in shipped code, which can arrive as an ENGINE or harness diff
        # that does not trip the tooling path gate (ADR 0203 amendment 2026-10-03).
        "test_no_sign_in_off_app_outside_tests.py",
        # Scans the TRACKED messagefoundry/ and harness/ trees for files the release member gate
        # would refuse, so an engine commit adding one is exactly the diff it has to catch
        # (BACKLOG #1840). Listed as tooling it would be deselected on the engine legs AND unreached
        # by the tooling path gate, which is the silent-coverage-loss case this list exists for.
        # It loads scripts/release/forbidden_members.py by path; that is the RULE it reads, not its
        # subject.
        "test_packaged_tree_denylist.py",
        # NOT engine source, and it does NOT meet the criterion above: it reads docs/PHI.md
        # off disk, and a docs/ edit sets `tooling=true`. It stays because ci.yml's merge_group
        # arm pins `tooling=false`, so as tooling it would run in no queue entry. On a docs-only
        # pull request it runs only once ci.yml's DOC_GUARDS list names it.
        "test_phi_reencrypt_on_write_doc.py",
        # NOT engine source, but it meets the criterion above, as
        # test_conftest_name_collision_guard.py does and for the same reason. Its subject is the
        # test trees' log quiesce: it reads tests/conftest.py's ``_Baseline`` as pytest loaded it
        # and parses packaging/messagefoundry-webconsole/tests/conftest.py off disk (vault
        # BACKLOG #2990). A change to the console conftest sets `code=true` but NOT
        # `tooling=true`, and the merge_group arm pins `tooling=false`. Ambiguous, so it stays.
        "test_quiesce_baseline_reads_a_quieted_logger.py",
        "test_release_pipeline.py",
        # Reads messagefoundry/** (redaction.py and logging_setup.py among them), docs/** and the
        # other trees off disk, and fails when a comment or docstring names the exception-message
        # convention as THE control for a redaction residual again (BACKLOG #3464). That arrives as
        # an ENGINE diff, which does not trip the tooling path gate.
        "test_redaction_convention_claim.py",
        # Parses messagefoundry/store/{store.py,postgres.py,sqlserver.py} off disk without importing
        # them. What it guards is the erased-body predicate going missing from a replay statement,
        # which arrives as an ENGINE diff and does not trip the tooling path gate (BACKLOG #1560).
        "test_replay_erased_body_scope.py",
        # Reads messagefoundry/** and messagefoundry_webconsole/** off disk and pins every HTTP
        # response emitter of a known shape against a register (BACKLOG #1120). A new emitter
        # arrives as an ENGINE diff, so as tooling it would face nothing on that change.
        "test_response_emitter_inventory.py",
        # NOT engine source either, but it meets the criterion above and the claim is
        # spelled out for review, as test_conftest_name_collision_guard.py above does. Its subject is
        # the DEPENDENCY CLOSURE: it holds docs/RISKY-COMPONENTS.md closed over
        # security/runtime-closure-core.txt, and holds each runtime-closure file both to the
        # exported lock it copies and to requirements.lock: five locks, at least. The
        # gating argument is the one that keeps the repo-wide scanners here. Several paths it
        # reads match neither arm of ci.yml's tooling path gate: security/runtime-closure-*.txt,
        # security/risky-component-readings.json, security/bundled-code-survey.json and
        # harness/**.py. And the tooling tier does not run in the merge queue. Listed as tooling
        # this would be dropped by `-m 'not tooling'` on the engine legs and reached only when the
        # path gate happens to match, so a PR that edited only those paths could face nothing,
        # which is the one thing the designation exists to prevent (BACKLOG #1189). CORRECTED
        # 2026-11-26 (BACKLOG #5472): this read "holds that to two exported locks".
        "test_risky_component_designation.py",
        "test_sandbox_worker_logging.py",
        "test_scan_forbidden.py",
        "test_scan_tokens_source.py",
        # NOT engine source, but it meets the criterion above and the claim is spelled
        # out for review, as test_conftest_name_collision_guard.py and
        # test_risky_component_designation.py above do. Its subject is `.well-known/security.txt`,
        # and the gating argument is this file's standard one, checked against ci.yml rather than
        # assumed. Editing that file sets `code=true` -- it matches none of the docs-only detector's
        # noncode patterns, so the full suite runs -- but NOT `tooling=true`, whose gate names
        # `scripts/**`, `.github/**` and the ledger and does not reach `.well-known/`. Listed as
        # tooling it would be deselected by `-m 'not tooling'` on the engine legs AND unreached by
        # the tooling path gate, so the PR that broke the file would face nothing.
        # A SECOND REASON is stronger than the first and is why widening `tooling=true` to reach
        # `.well-known/` would not fix it either: ci.yml pins `tooling=false` on the merge_group
        # arm, and the tooling job's `if:` names merge_group nowhere, so THE TOOLING TIER DOES NOT
        # RUN IN THE MERGE QUEUE AT ALL. A manifest entry would take this guard off the engine legs
        # via `-m 'not tooling'` AND out of every queue entry, where `ci-gate` reads a skipped need
        # as a pass -- the same defect ci.yml already records against `.gitignore` (BACKLOG #327).
        "test_security_txt_rfc9116.py",
        # NOT engine source, and it does NOT meet the criterion above: it reads docs/SECURITY.md
        # off disk, and a docs/ edit sets `tooling=true`. It stays because ci.yml's merge_group
        # arm pins `tooling=false`, so as tooling it would run in no queue entry. On a docs-only
        # pull request it runs only once ci.yml's DOC_GUARDS list names it.
        "test_security_events_feed_doc_once.py",
        # LEFT THE MANIFEST (vault BACKLOG #3652). NOT engine source, but it meets the
        # criterion above, as test_conftest_name_collision_guard.py does. Its subject is the
        # server-DB store suites (tests/test_postgres_store.py, tests/test_sqlserver_store.py and
        # the others ci.yml's server-DB steps run): it AST-reads their messagefoundry imports and
        # holds ci.yml's `serverdb` arm to admit each one. What breaks it includes an engine
        # import added to one of those suites, a test diff that sets `code=true` but NOT
        # `tooling=true`, and the merge_group arm pins `tooling=false`. Engine PR 2335 was that
        # diff: it merged green, and the push run went red.
        "test_serverdb_ci_coverage.py",
        # Engine-subject for the same reason as control_char_check and escape_sequence_check above,
        # and the reason is the one arm that does not use tmp_path: the screen's DEFAULT SCOPE is
        # messagefoundry/api/app.py and auth_routes.py, so test_the_live_api_scope_still_surfaces_the
        # _unjudged_candidate parses real engine source. A username re-appearing as an access key
        # arrives in an API route -- an engine diff -- and the tooling job's path gate (ci.yml's
        # `changes` job) is not tripped by one, so gating this behind scripts/** would
        # leave exactly the change that reintroduces the defect facing nothing.
        "test_username_access_key_screen.py",
        # NOT engine source, but it meets the criterion above, as
        # test_conftest_name_collision_guard.py does and for the same reason. Its subject is the
        # TEST TREES: it AST-scans both `testpaths` roots for `assert not <collected list>` with no
        # earlier count assertion (BACKLOG #1746 limb 2). What it catches arrives as a new test in an
        # ordinary engine PR, which sets `code=true` but NOT `tooling=true`, so listed as tooling it
        # would run on no leg for the change that adds the vacuous assertion.
        "test_vacuous_absence_assert_lint.py",
        # Reads messagefoundry/** off disk: every row of scripts/ci/invariant_mutations.toml names
        # engine text that must occur exactly once (BACKLOG #1746 limb 5). What breaks a row is an
        # engine refactor moving that text, which is an engine diff the tooling path gate does not
        # see, so listed as tooling the list would rot on exactly the change that stales it.
        "test_invariant_mutations.py",
        # AST-scans messagefoundry/store/store.py and reds on any `execute("BEGIN")` -- or on the
        # nested-transaction verbs `SAVEPOINT`, `ROLLBACK TO` and `RELEASE` -- outside
        # `_writer_txn` (ADR 0159). Same shape as sqlserver_encrypt_pass_tables below -- a guard whose
        # subject is a store module it reads rather than imports -- and it stays here for this file's
        # standard gating reason, checked against the gate rather than assumed: what it catches is an
        # eighteenth writer hand-rolling its own transaction, which arrives as a diff to
        # messagefoundry/store/store.py, and the `tooling=true` predicate in ci.yml does not name
        # `messagefoundry/` at all. Listed as tooling it would be deselected by `-m 'not tooling'` on
        # the engine legs AND unreached by the tooling gate, so it would run on ZERO legs for the one
        # change it exists to stop.
        "test_writer_txn_is_the_only_begin.py",
        # Its sibling, same reason: an AST scan of messagefoundry/store/store.py, read off disk,
        # that reds on any SQLite writer taking the lock bare instead of through `_writer_guard`
        # (BACKLOG #1803). What it catches arrives as a store.py diff, which the tooling gate does
        # not see, so listed as tooling it would run on no leg for the change it exists to stop.
        "test_writer_guard_covers_every_short_writer.py",
        # The four below were WRONGLY LISTED as tooling in the first cut of the manifest and were
        # caught by adversarial review, not by any guard here. Each reads real engine source without
        # importing it, so the marker took them off every engine leg while the tooling job's path gate
        # (ci.yml's `changes` job) is not tripped by an engine diff -- they ran on ZERO
        # legs for the change that would break them. Named individually, with what each reads, because
        # the whole point of this list is that a reviewer can check the claim:
        #   sqlserver_encrypt_pass_tables -> messagefoundry/store/sqlserver.py. Its own docstring is
        #     the reason it cannot move: every SQL Server CI step runs keyless, so the encrypt loop is
        #     unreachable at runtime and source-reading on the plain leg is the ONLY coverage there is.
        "test_sqlserver_encrypt_pass_tables.py",
        #   reply_hint_thread_affinity -> messagefoundry/pipeline/wiring_runner.py
        "test_reply_hint_thread_affinity.py",
        #   adr0071_statement_rt_inventory -> drives a real SqlServerStore through its bench module
        "test_adr0071_statement_rt_inventory.py",
        # Same shape as adr0071 above, reached through a sibling helper rather than a bench module:
        # it drives the real SqlServerStore handoffs and pins their round-trip counts (ADR 0075
        # AC-5), but every engine import lives in tests/adr0075_batch_harness.py, which the
        # classifier does not follow (BACKLOG #1799). A regression arrives as a
        # messagefoundry/store/sqlserver.py diff, which the tooling path gate does not see.
        "test_adr0075_rt_count_gate.py",
        # install_instruction_provenance left this list when it began importing the engine's
        # published-distribution record (BACKLOG #3786), which classifies it as an engine test.
        #   sds_rule_ids_are_stable -> :397 rglobs messagefoundry/**/*.py. Milder than the four above
        #     (it catches a dangling SDS-N.N citation in an engine docstring, not a correctness bug),
        #     and it is listed here anyway: the value of this list is that it is exhaustive for its
        #     stated rule, and "same class but it does not matter much" is how the next exception gets
        #     argued in.
        "test_sds_rule_ids_are_stable.py",
        # this file: it guards the partition, so it must run wherever the partition matters
        "test_tooling_partition.py",
        # Guards tests/timing_quarantine.txt, which takes ENGINE tests off the engine legs (BACKLOG
        # #4773). An edit to that list alone does not trip the tooling job's path gate, so listed as
        # tooling this guard would not run on the change that breaks the list.
        "test_timing_quarantine.py",
        # Reads every module under messagefoundry/ and harness/ and lists each call that hands a
        # posture toward a Vault hop (vault BACKLOG #2983). What breaks it is a new caller in the
        # engine, which arrives as an ENGINE diff. Its one import of a test module is how it
        # shares that module's walk of the package.
        "test_vault_posture_census.py",
        # Reads messagefoundry/**, messagefoundry_webconsole/** and messagefoundry_toolkit/** off
        # disk through tests/_ast_sites.package_trees and pins the warn_query_credentials callers it
        # can see there; its docstring lists at least the shapes it misses (vault BACKLOG #3766
        # item 4). What breaks or blinds it is at least a caller added, moved or removed in one of
        # those packages, or an edit to tests/_ast_sites.py; each arrives as an ENGINE, console,
        # toolkit or tests/ diff, and the tooling path gate sees none of them.
        "test_warn_query_credentials_callers.py",
        # NOT engine source, but it meets the criterion above, as
        # test_risky_component_designation.py above does, and its reason is the queue half of that
        # one's: the paths it reads now trip the tooling gate, but the tier skips the queue. It pins
        # security.yml's windows-lock-install job to the hashed runtime locks, and its
        # test_every_runtime_lock_exists reads requirements.lock, docker/locks/, security/locks/ and
        # ci/locks/ off disk (BACKLOG #5594). A lock removed, or renamed without the matching
        # security.yml edit, now sets `tooling=true` as well as `code=true` (ci.yml's tooling
        # predicate names `(ci|docker|security)/locks/`, requirements.lock and `.github/`); but the
        # tooling tier does not run in the merge queue at all, and a change that breaks it from a
        # path the predicate omits would face nothing there. Listed as tooling it would run on no
        # queue run for any change. It spawns no subprocess, so staying on the
        # engine legs costs them almost nothing. CORRECTED 2026-11-26 (BACKLOG #5472): this read
        # "as test_risky_component_designation.py above does and for the same reason".
        "test_windows_lock_install.py",
        # Imports its receipt and policy helpers from tests/test_dast_auth_sweep.py, an engine-tier
        # test that reads messagefoundry/api/** through the sweep (BACKLOG #5443). A change to
        # those helpers arrives as a test diff the tooling path gate does not see.
        "test_dast_policy_shape_5443.py",
        # Reads messagefoundry/auth/oidc/claims.py off disk: the one comment line the leak gate's
        # OIDC core allowlist entry excuses, as the control that the line stays clean (BACKLOG
        # #5445). A reworded comment arrives as an ENGINE diff the tooling path gate does not see.
        "test_scan_allowlist_whole_line_5445.py",
        # NOT engine source, but it meets the criterion above, as
        # test_windows_lock_install.py above does and for the same reason (the path gate).
        # Pins the cap on the workers `pytest -n auto` starts: tests/_xdist_worker_cap.py and at
        # least the four places that register it, the `addopts` of pyproject.toml and of the web
        # console's pyproject.toml, tests/conftest.py and the web console suite's conftest. ci.yml's
        # `tooling=` path predicate matches both pyproject.toml files and tests/conftest.py but not
        # tests/_xdist_worker_cap.py or the console conftest, so an edit to one of those two alone
        # does not trip the tooling path gate; listed as tooling this
        # guard would not run on the change that breaks it. It starts two child pytest processes,
        # each stopped before any worker spawns.
        "test_xdist_auto_worker_cap.py",
        "test_b622_5828_compose_host_ports.py",  # docker/compose.yaml: no tooling=true path
        "test_b622_8298_compose_ha_postgres_start.py",  # docker/compose.yaml: no tooling=true path
        "test_b20003_ha_store_password_source.py",  # docker/compose.yaml: no tooling=true path
    }
)


def _unclassified_remedy(names: list[str]) -> str:
    """The text ``test_every_non_engine_test_is_classified`` fails with.

    WRITTEN TO BE ACTIONABLE FROM A CI LOG ALONE, because its reader usually cannot ask. Measured
    2026-09-03: this assertion reds all three required ``test`` legs, and the two Builders who
    tripped it that night had each exited before any leg reported. The message is therefore the
    whole remedy, and its predecessor named the offending file and stopped -- so both of them left
    a red branch nobody was on.

    Line one carries the two registry paths and the file list, because that is the line a truncated
    summary keeps. NOTHING HERE IS A HAND-WRITTEN PATH: the example is built from a real offender,
    and both registries are rendered from ``_MANIFEST`` and ``__file__``, so a rename moves the
    message with the file instead of leaving it pointing at a path that no longer exists.
    """
    example = names[0] if names else "test_example.py"
    manifest = _MANIFEST.relative_to(_ROOT).as_posix()
    here = Path(__file__).resolve().relative_to(_ROOT).as_posix()
    return (
        f"UNCLASSIFIED TEST FILE(S) -- add each to {manifest} or to "
        f"_STAYS_WITHOUT_IMPORTING in {here}: {names}\n"
        "They import no engine module, so nothing decides which CI legs run them. Choose one, per "
        "file, in the SAME pull request:\n"
        "  (a) HARNESS subject (a path ci.yml's `changes` job gates the tooling tier on, at "
        f"least scripts/**, .github/** and docs/**) -> append `tests/{example}` "
        f"to {manifest}, keeping the `tests/` prefix (ci.yml matches whole changed paths against "
        "these lines).\n"
        f'  (b) ENGINE subject it READS off disk without importing -> add `"{example}"` to '
        f"_STAYS_WITHOUT_IMPORTING in {here}, with a comment naming the file it reads, when a "
        "change to that file runs the engine legs but not the tooling tier.\n"
        "  A test that IMPORTS the engine needs neither entry -- which is why most files here sit "
        "in no list at all.\n"
        "WHEN AMBIGUOUS CHOOSE (b). (a) is the answer that loses coverage silently: a wrongly "
        "listed engine test leaves the engine legs, and the tooling job's path gate is "
        "not tripped by an engine diff, so it runs on NO leg for the change that would break it."
    )


def test_every_manifest_entry_resolves_as_written() -> None:
    """A stale entry silently un-marks a test back onto the engine legs.

    RESOLVED AS WRITTEN, not by basename, and that is the strengthening. The predecessor read this
    file through a basename reader, which rsplits the directory away -- so it proved a file of
    that NAME exists somewhere in tests/ and was blind to the path actually written down. That
    blindness matters because ci.yml's ``changes`` job summons the tooling job by matching WHOLE
    changed paths against these lines (``grep -qxFf`` over ``git diff --name-only``). A bare
    ``test_x.py`` or a ``./tests/`` prefix still MARKS the test -- the one parser,
    tests/_tooling_manifest.py, rsplits on ``/`` -- so the test leaves the engine legs
    by ``-m 'not tooling'``, and then a later pull request editing only that test matches no arm of
    the gate and summons no tooling job. Deselected everywhere, green.

    Two clauses, because one does not cover it: the entry must name a real file, AND it must be
    spelled the way git spells it. ``./tests/test_x.py`` satisfies the first and fails the second.
    """
    bad: list[str] = []
    for line in tooling_manifest.entries():
        target = _ROOT / line
        if not target.is_file():
            bad.append(f"{line} (names no file)")
        elif line != target.resolve().relative_to(_ROOT).as_posix():
            bad.append(f"{line} (not the repo-relative path git reports for it)")
    assert not bad, (
        "tooling_manifest.txt entries must be repo-relative paths naming a real file, exactly as "
        "`git diff --name-only` spells them, or ci.yml's path gate cannot match the changed file "
        f"and the tier stops being summoned by an edit to it: {bad}"
    )


def test_manifest_has_no_duplicates() -> None:
    names = tooling_manifest.names()
    dupes = sorted({n for n in names if names.count(n) > 1})
    assert not dupes, f"tooling_manifest.txt lists the same file twice: {dupes}"


def test_no_listed_test_imports_the_engine() -> None:
    """Importing the engine is sufficient proof the subject is the engine, so it cannot be harness."""
    wrong = sorted(
        n
        for n in tooling_manifest.names()
        if _ENGINE_IMPORT.search((_TESTS / n).read_text(encoding="utf-8", errors="replace"))
    )
    assert not wrong, (
        "these are listed as tooling but import the engine, so they would stop running on the "
        f"engine legs that exercise what they test: {wrong}"
    )


def _assert_every_test_is_classified(
    tests_dir: Path, listed: set[str], stays: frozenset[str]
) -> None:
    """The gate itself, over a NAMED directory rather than the real one.

    Parameterised for one reason: so ``test_the_gate_raises_the_remedy_and_not_a_bare_list`` can
    drive this exact assertion into failure against a tmp_path and read the message it actually
    raises. Asserting on ``_unclassified_remedy``'s return value instead was tried and MEASURED
    VACUOUS -- reverting the call site below to the predecessor string left all the content arms
    green, because they never touched the call site. The instrument was answering "does the helper
    return good text" while the question is "does the gate FAIL with good text" (CLAUDE.md 11,
    SDS-3.8).
    """
    unclassified = sorted(
        p.name
        for p in tests_dir.glob("test_*.py")
        if p.name not in listed
        and p.name not in stays
        and not _ENGINE_IMPORT.search(p.read_text(encoding="utf-8", errors="replace"))
    )
    assert not unclassified, _unclassified_remedy(unclassified)


def test_every_non_engine_test_is_classified() -> None:
    """The drift guard: a NEW harness test must land in the manifest or be named as staying.

    Without this, a new worktree-gate test quietly joins the engine legs and the tier grows back.
    """
    _assert_every_test_is_classified(
        _TESTS, set(tooling_manifest.names()), _STAYS_WITHOUT_IMPORTING
    )


#: The offender the two arms below fabricate. One spelling, so renaming it cannot leave an
#: assertion comparing against a stale literal.
_SENTINEL = "test_made_up_harness_thing.py"


def _raised_remedy(tmp_path: Path) -> str:
    """Drive the real gate into failure over one unclassified file and hand back its message.

    Doubles as the mechanism's positive control: a gate that cannot be made to fire here would
    satisfy every arm below while reporting nothing on the real tree.

    The empty lists are deliberate rather than incidental -- they keep this arm hermetic against
    someone later adding ``_SENTINEL`` to the real manifest or stay list.
    """
    (tmp_path / _SENTINEL).write_text("def test_x() -> None:\n    assert True\n", encoding="utf-8")
    with pytest.raises(AssertionError) as caught:
        _assert_every_test_is_classified(tmp_path, set(), frozenset())
    return str(caught.value)


def test_the_gate_offers_a_line_the_manifest_parser_accepts(tmp_path: Path) -> None:
    """The message hands out a manifest line; the manifest parser must read it back.

    Taken off the RAISED message, so it cannot drift from the assertion that issues it, and fed
    through ``tooling_manifest.names_from``, so it cannot drift from the reader that consumes it.
    That is the same function the conftest hook applies the marker through, so the line is proven
    against the reader that matters rather than a copy of it (BACKLOG #1434).
    """
    rendered = _raised_remedy(tmp_path)
    recommended = f"tests/{_SENTINEL}"
    assert f"`{recommended}`" in rendered, rendered
    assert tooling_manifest.names_from(recommended) == [_SENTINEL], (
        "the manifest parser does not read back the line the failure message recommends"
    )


def test_the_gate_raises_the_remedy_and_not_a_bare_list(tmp_path: Path) -> None:
    """A reader who only ever sees this string must be able to act on it.

    Both Builders who tripped this gate on 2026-09-03 had exited before any leg reported, so there
    was nobody to ask what the remedy was.

    THE PATHS ARE RESOLVED, NOT MATCHED. A literal needle for ``tests/tooling_manifest.txt`` here
    would be a literal checked against a literal: rename or move either registry and the message and
    the test go stale together, green. So every ``tests/...`` path the message offers is pulled out
    of the rendered string and required to name a real file, and the stay list is required to be
    defined in the file the message sends the reader to.

    Read off the RAISED message, so reverting the call site to the predecessor (which named the
    offending file and stopped) turns this red. Reading ``_unclassified_remedy`` directly did NOT --
    measured, and it is the whole reason this arm is shaped this way.
    """
    rendered = _raised_remedy(tmp_path)

    offered = set(re.findall(r"tests/[A-Za-z0-9_./-]+\.(?:py|txt)", rendered))
    named_files = {p for p in offered if not p.endswith(f"/{_SENTINEL}")}
    assert len(named_files) >= 2, f"the message offers fewer than two registry paths: {offered}"
    unresolvable = sorted(p for p in named_files if not (_ROOT / p).is_file())
    assert not unresolvable, (
        f"the failure message sends its reader to paths that do not exist: {unresolvable}"
    )
    assert _MANIFEST.relative_to(_ROOT).as_posix() in named_files, (
        f"the message never names the manifest itself: {sorted(named_files)}"
    )

    stay_list_home = next(p for p in named_files if p.endswith(".py"))
    assert "_STAYS_WITHOUT_IMPORTING" in (_ROOT / stay_list_home).read_text(encoding="utf-8"), (
        f"the message sends the reader to {stay_list_home} for _STAYS_WITHOUT_IMPORTING, and it is "
        "not defined there"
    )

    # The prose half. These carry no path to resolve, so they are needles -- and they are the three
    # claims that make the message a remedy rather than a report.
    for needle, why in (
        ("HARNESS subject", "the criterion is the test's SUBJECT, not its location"),
        ("ENGINE subject", "the other half of that criterion"),
        ("WHEN AMBIGUOUS", "the tie-break, without which a hurried reader picks (a)"),
    ):
        assert needle in rendered, f"the failure message no longer states {why}: {needle!r}"

    assert rendered.splitlines()[0].endswith(f"['{_SENTINEL}']"), (
        "line one must still end with the offending files -- it is the line a truncated CI summary "
        "keeps, and it must name both the registries and the files at once"
    )


def test_stay_list_holds_only_real_files() -> None:
    missing = sorted(n for n in _STAYS_WITHOUT_IMPORTING if not (_TESTS / n).is_file())
    assert not missing, f"_STAYS_WITHOUT_IMPORTING names files that do not exist: {missing}"


def _engine_importers(tests_dir: Path, stays: frozenset[str]) -> list[str]:
    """The stay-list entries whose file imports the engine, over a NAMED directory.

    Parameterised so the planted arm below can drive it over a tmp_path, the same reason
    ``_assert_every_test_is_classified`` takes a directory. A name with no file is skipped here
    because ``test_stay_list_holds_only_real_files`` already reports it.
    """
    return sorted(
        n
        for n in stays
        if (tests_dir / n).is_file()
        and _ENGINE_IMPORT.search((tests_dir / n).read_text(encoding="utf-8", errors="replace"))
    )


def test_stay_list_holds_no_engine_importer() -> None:
    """An entry whose file imports the engine is dead, and a dead entry hides the next one.

    ``_assert_every_test_is_classified`` reads the stay list only for files that import nothing, so
    the classification gate never consults such an entry, and it states a false reason for review.
    Its one remaining effect is through ``test_the_two_lists_are_disjoint``, and there it is
    redundant: ``test_no_listed_test_imports_the_engine`` already refuses an engine importer in the
    manifest. Five sat here unnoticed until BACKLOG #2517 measured them; this assertion keeps the
    list to its stated rule.
    """
    dead = _engine_importers(_TESTS, _STAYS_WITHOUT_IMPORTING)
    assert not dead, (
        "these _STAYS_WITHOUT_IMPORTING entries import the engine, so the partition gate never "
        f"consults them -- remove each entry, the import already keeps the file on the engine legs: "
        f"{dead}"
    )


def test_the_engine_importer_check_fires_on_a_planted_entry(tmp_path: Path) -> None:
    """Positive control: an armed check must name the importer and pass over the non-importer."""
    (tmp_path / "test_reads_source.py").write_text("import pathlib\n", encoding="utf-8")
    (tmp_path / "test_imports_engine.py").write_text(
        "def test_x() -> None:\n    from messagefoundry.auth import service\n", encoding="utf-8"
    )
    stays = frozenset({"test_reads_source.py", "test_imports_engine.py"})
    assert _engine_importers(tmp_path, stays) == ["test_imports_engine.py"]


def test_the_residency_tool_test_stays_on_the_engine_legs() -> None:
    """RED when: the test of a tool that imports the engine moves back to the tooling tier.

    It loads the tool by path, so ``_ENGINE_IMPORT`` does not see that import in the test file.
    """
    tool = (_ROOT / "scripts" / "bench" / "stage_residency.py").read_text(encoding="utf-8")
    assert _ENGINE_IMPORT.search(tool), "the premise: the tool imports the engine"
    assert "test_bench_stage_residency.py" in _STAYS_WITHOUT_IMPORTING


def test_the_two_lists_are_disjoint() -> None:
    """The stay list must have POWER over the manifest, not merely opinions about it.

    Without this the stay list is inert: ``test_every_non_engine_test_is_classified`` skips anything
    already in the manifest, so a file can sit in BOTH and the manifest silently wins. Mutation-
    verified before this assertion existed -- appending ``tests/test_dependency_boundaries.py`` to the
    manifest left the whole pin file at 8 passed, while ``-m tooling`` then collected its 3 tests. That
    file is the engine's one-way import rule, and it is the case the commit history records a regex
    classifier nearly shipping. The one artifact naming the files that must not move had no way to stop
    them moving -- including this file, despite the comment above asserting it must run wherever the
    partition matters.

    That measurement is history. ``test_dependency_boundaries.py`` imports the engine, so BACKLOG
    #2517 took it off the stay list, and ``test_no_listed_test_imports_the_engine`` is what now
    refuses it in the manifest. Repeating the mutation today reds that test, not this one.

    Disjointness is the whole guarantee: a name in both lists is a contradiction the author has to
    resolve, not a precedence rule to be quietly applied in the manifest's favour.
    """
    both = sorted(set(tooling_manifest.names()) & _STAYS_WITHOUT_IMPORTING)
    assert not both, (
        "these files are in BOTH tests/tooling_manifest.txt and _STAYS_WITHOUT_IMPORTING; the manifest "
        "would win silently and the file would leave the engine legs. Decide which list it belongs in: "
        f"{both}"
    )


class _Item:
    """The parts of a pytest item the conftest hook reads, so it can be driven without a session."""

    def __init__(self, path: Path, *, marked: bool) -> None:
        self.path = path
        self.nodeid = f"tests/{path.name}::test_x"
        self.marks: list[str] = ["tooling"] if marked else []

    def add_marker(self, mark: pytest.MarkDecorator) -> None:
        self.marks.append(mark.name)

    def get_closest_marker(self, name: str) -> str | None:
        return name if name in self.marks else None


def test_a_tooling_mark_outside_the_manifest_is_refused(request: pytest.FixtureRequest) -> None:
    """The tier's test shards run only manifest files, and the engine legs deselect the mark, so a
    self-marked file outside the manifest would run nowhere. The hook refuses it on every platform;
    ci.yml's partition guard sees it only where it collects, on Linux. Falsified by making the
    `if stray:` never true: RED. Restored."""
    hook = next(
        p
        for p in request.config.pluginmanager.get_plugins()
        if Path(str(getattr(p, "__file__", ""))).resolve() == (_TESTS / "conftest.py").resolve()
    ).pytest_collection_modifyitems
    listed = _Item(_TESTS / tooling_manifest.names()[0], marked=False)
    plain = _Item(_TESTS / "test_not_in_the_manifest_x.py", marked=False)
    hook([listed, plain])
    assert listed.marks == ["tooling"] and plain.marks == [], "the control did not mark as expected"
    stray = _Item(_TESTS / "test_not_in_the_manifest_x.py", marked=True)
    with pytest.raises(RuntimeError, match="not in tests/tooling_manifest.txt"):
        hook([listed, stray])


def test_marker_is_registered() -> None:
    """An unregistered marker is a warning, not an error -- and `-m tooling` would still select 0."""
    cfg = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    markers = cfg["tool"]["pytest"]["ini_options"]["markers"]
    assert any(m.startswith("tooling:") for m in markers), (
        "the `tooling` marker must be declared in pyproject markers, or --strict-markers runs and "
        "typo'd selections fail open"
    )


#: How the `tooling` job uses the matrix. Pinned here because the tests that read these steps run
#: inside the tier, and a leg that ran the wrong test shard could drop them.
_TOOLING_JOB_WIRING = [
    ("TOOLING_SHARD: ${{ matrix.shard }}", "each leg must run its own test shard"),
    (
        '--suite tooling --shard "$TOOLING_SHARD"',
        "the selector must be given the leg's own test shard",
    ),
    (
        "matrix: ${{ fromJSON(needs.changes.outputs.tooling_matrix) }}",
        "the job must take its legs from the `changes` job",
    ),
]


def _assert_wired(ci_text: str, needle: str, why: str) -> None:
    assert needle in ci_text, f"{needle!r} missing from ci.yml: {why}"


@pytest.mark.parametrize(
    ("needle", "why"),
    [
        (
            # The whole engine expression since the timing quarantine (BACKLOG #4773) joined it.
            # The bare `-m 'not tooling'` now appears only in comments, so it would match nothing
            # that runs. Back to the bare form when the quarantine is retired.
            "-m 'not tooling and not timing_quarantine'",
            "the engine legs must DESELECT the harness tier -- without it the partition buys nothing",
        ),
        (
            "-m tooling",
            "the tooling job must SELECT it -- without it the tier stops running anywhere",
        ),
        *_TOOLING_JOB_WIRING,
    ],
)
def test_ci_wires_both_halves(needle: str, why: str) -> None:
    """Every spelling must appear. One missing is a silent half-failure."""
    _assert_wired(_CI.read_text(encoding="utf-8"), needle, why)


@pytest.mark.parametrize(("needle", "why"), _TOOLING_JOB_WIRING)
def test_removed_tooling_job_wiring_is_seen(needle: str, why: str) -> None:
    """The control: cut the text once from an in-memory ci.yml, and the check above must red."""
    text = _CI.read_text(encoding="utf-8").replace(needle, "", 1)
    with pytest.raises(AssertionError, match="missing from ci.yml"):
        _assert_wired(text, needle, why)


# ---------------------------------------------------------------------------------------------------
# THE TIER'S LEGS, CHECKED FROM OUTSIDE THE TIER. ci.yml's `changes` job builds `tooling_matrix` from
# the ubuntu list `TU`, and derives the windows list `TW` from it, so a test shard dropped from `TU`
# is dropped on both systems. tests/test_ci_tooling_gate.py checks the legs too, but that file runs
# in one test shard of the tier, so an edit that drops that test shard drops the check. These run on
# the engine legs, which a ci.yml edit always sets `code=true` for. They check the matrix the step
# emits, and not the `tooling` output or how the `tooling` job uses the matrix.
#
# THE LEGS ARE SPELLED OUT HERE, not imported from that file, so one edit cannot move both.
# ---------------------------------------------------------------------------------------------------

_UBUNTU_LEGS = [("ubuntu-latest", shard, "3") for shard in ("1", "2", "3")]
_WINDOWS_LEGS = [("windows-2025", shard, "3") for shard in ("1", "2", "3")]
_SOURCE_REPO = "MEFORORG/MessageFoundry"


@pytest.fixture(scope="module")
def bash_path(tmp_path_factory: pytest.TempPathFactory) -> str:
    return require_bash(tmp_path_factory.mktemp("resolve-bash"))


@functools.cache
def _changes_step() -> str:
    """The `changes` job's detector step, read from the workflow once per process."""
    steps = yaml.safe_load(_CI.read_text(encoding="utf-8"))["jobs"]["changes"]["steps"]
    found = [str(step["run"]) for step in steps if step.get("id") == "f"]
    assert len(found) == 1, f"expected one `changes` step with id `f`, found {len(found)}"
    return found[0]


def _assert_legs(legs: list[tuple[str, str, str]], expected: list[tuple[str, str, str]]) -> None:
    """The check itself, shared with its control so that the control cannot pass without it."""
    assert legs == expected, (
        f"ci.yml's `tooling_matrix` is not the legs the tier needs: {legs}, expected {expected}. If "
        "the test shard count moved on purpose, move the legs in this file with it"
    )


def _tooling_legs(
    bash: str, cwd: Path, script: str, *, event: str, repo: str = _SOURCE_REPO, changed: str = ""
) -> list[tuple[str, str, str]]:
    """Run the step and return its `tooling_matrix` legs as sorted (os, shard, of).

    ``git`` is a shell function that answers the step's one diff with ``changed`` and fails on any
    other call.
    """
    path = cwd / "changes.sh"
    stub = (
        'git() { [ "$*" = "diff --name-only --no-renames base...HEAD" ] || '
        '{ echo "unexpected: git $*" >&2; return 1; }; printf \'%s\\n\' "$CHANGED_PATH"; }\n'
    )
    path.write_text(stub + script, encoding="utf-8", newline="\n")
    plant_lists(cwd)
    out = cwd / "gh_output"
    env = probe_env(Path(bash), dict(os.environ))
    env.update(
        EVENT_NAME=event,
        BASE_SHA="base",
        CHANGED_PATH=changed,
        GITHUB_REPOSITORY=repo,
        GITHUB_OUTPUT=str(out),
    )
    proc = subprocess.run(  # noqa: S603  # nosec B603 - resolved interpreter, fixed argv, tmp paths
        [bash, "-e", str(path)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        # A hang backstop. A leg whose per-test cap is lower (60 seconds on ubuntu) ends first.
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, (
        explain_returncode(proc.returncode, "the `changes` step")
        + "\n"
        + proc.stderr.decode("utf-8", "replace")
    )
    lines = out.read_text(encoding="utf-8").splitlines()
    found = [line.partition("=")[2] for line in lines if line.startswith("tooling_matrix=")]
    assert len(found) == 1, f"expected one tooling_matrix line, found {found}"
    matrix = json.loads(found[0])
    # Another key (`exclude`, an axis) would change the legs without changing `include`.
    assert list(matrix) == ["include"], matrix
    return sorted((leg["os"], leg["shard"], leg["of"]) for leg in matrix["include"])


@pytest.mark.parametrize(
    ("event", "repo", "changed", "expected"),
    [
        ("push", _SOURCE_REPO, "", _UBUNTU_LEGS + _WINDOWS_LEGS),
        ("workflow_dispatch", _SOURCE_REPO, "", _UBUNTU_LEGS + _WINDOWS_LEGS),
        ("pull_request", _SOURCE_REPO, "scripts/x.py", _UBUNTU_LEGS + _WINDOWS_LEGS),
        ("pull_request", _SOURCE_REPO, "docs/ARCHITECTURE.md", _UBUNTU_LEGS),
        ("push", "someone/fork", "", _UBUNTU_LEGS),
    ],
    ids=["push", "dispatch", "code-pr", "docs-only-pr", "fork"],
)
def test_the_tooling_matrix_has_every_leg(
    event: str,
    repo: str,
    changed: str,
    expected: list[tuple[str, str, str]],
    tmp_path: Path,
    bash_path: str,
) -> None:
    """A missing leg drops a third of the tier on that system, with every leg that did run green."""
    legs = _tooling_legs(
        bash_path, tmp_path, _changes_step(), event=event, repo=repo, changed=changed
    )
    _assert_legs(legs, expected)


@pytest.mark.parametrize("leg", _UBUNTU_LEGS + _WINDOWS_LEGS, ids=lambda leg: f"{leg[0]}-{leg[1]}")
def test_a_dropped_tooling_leg_is_seen(
    leg: tuple[str, str, str], tmp_path: Path, bash_path: str
) -> None:
    """The control: drop one leg from an in-memory copy of the step, and the check above must red.

    An ubuntu leg is cut out of ``TU`` before ``TW`` is derived, so it goes on both systems.
    """
    system, shard, of = leg
    name = "TU" if system == "ubuntu-latest" else "TW"
    text = json.dumps({"os": system, "of": of, "shard": shard}, separators=(",", ":"))
    cut = f",{text}" if shard == "3" else f"{text},"
    script, count = re.subn(
        rf'^{name}="\$.*$',
        lambda m: f"{m[0]}\n{name}=${{{name}/'{cut}'/}}",
        _changes_step(),
        flags=re.M,
    )
    assert count == 1, f"expected one line building {name} in the `changes` step, found {count}"
    legs = _tooling_legs(bash_path, tmp_path, script, event="push")
    gone = {leg, ("windows-2025", shard, of)}
    whole = _UBUNTU_LEGS + _WINDOWS_LEGS
    assert legs == [kept for kept in whole if kept not in gone], "the cut did not take as planted"
    with pytest.raises(AssertionError, match="is not the legs the tier needs"):
        _assert_legs(legs, whole)


# ---------------------------------------------------------------------------------------------------
# ONE READER (BACKLOG #1434). The manifest used to be parsed three times -- in tests/conftest.py (the
# copy that applies the marker), in this file, and in tests/test_ci_tooling_gate.py -- and nothing
# pinned the copies against each other. They now all import tests/_tooling_manifest.py. The tests
# below keep it that way. One reds on a second Python reader, in at least the shapes a copy has
# taken. The others pin the shared parser's refusal of the lines found so far that ci.yml's shell
# reader, which cannot import it, would read differently. No test runs that grep pipeline itself.
# ---------------------------------------------------------------------------------------------------

_PARSER_HOME = Path(tooling_manifest.__file__).resolve()

#: Where a second reader would plausibly land. At least these; a reader outside them is not seen.
_READER_ROOTS = ("tests", "scripts", ".github")

#: A string that is nothing but a path ending in the manifest's name. Prose that merely mentions
#: the file carries spaces and does not match, so an error message naming it is not a read.
_PATH_TO_MANIFEST = re.compile(r"[\w./\\-]*" + re.escape(_MANIFEST.name))

_READ_METHODS = frozenset({"read_text", "read_bytes", "open"})


def _names_manifest(node: ast.expr) -> bool:
    """True for a name ending in ``MANIFEST``, a ``.MANIFEST`` attribute, or ``Path()`` of either.

    Not an alias under another name (``m = MANIFEST; m.read_text()``): the scan is at least these
    shapes, not every way to reach the file.
    """
    if isinstance(node, ast.Name):
        return node.id.endswith("MANIFEST")
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Path":
        return any(_names_manifest(arg) for arg in node.args)
    return isinstance(node, ast.Attribute) and node.attr == "MANIFEST"


def _manifest_read_sites(source: str) -> list[int]:
    """The lines where ``source`` spells a path to the manifest, or reads ``MANIFEST`` itself.

    Three arms. A string that is a bare path ending in the manifest's name, wherever it sits: a
    ``/`` join, a call argument, an assignment or an f-string part. A ``read_text``, ``read_bytes``
    or ``open`` method on anything ``_names_manifest`` accepts. And the builtin ``open()`` called on
    one. The last two are how a copy would read the file without ever spelling its name.

    SOME PLACES ARE DATA AND NOT A READ, and the detector skips them. A string inside a list, tuple,
    set or dict value is how tests/test_ci_tooling_gate.py spells the manifest as a CHANGED PATH fed
    to its gate. A bare string statement is a docstring. Anything else that spells the path is
    reported, including a write of a fake manifest into ``tmp_path``. A test that needs the name as
    a value should take it from ``tooling_manifest.MANIFEST``.
    """
    tree = ast.parse(source)
    data: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            data.update(id(element) for element in node.elts)
        elif isinstance(node, ast.Dict):
            data.update(id(value) for value in node.values)
        elif isinstance(node, ast.Expr):
            data.add(id(node.value))
    spells_the_path = (
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in data
        and _PATH_TO_MANIFEST.fullmatch(node.value)
    )
    reads_manifest = (
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr in _READ_METHODS
        and _names_manifest(node.value)
    )
    opens_manifest = (
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "open"
        and any(_names_manifest(arg) for arg in node.args)
    )
    return sorted({*spells_the_path, *reads_manifest, *opens_manifest})


@pytest.mark.parametrize(
    ("source", "fires"),
    [
        ('_TESTS_DIR / "tooling_manifest.txt"', True),  # the shape all three retired copies used
        ('open("tests/tooling_manifest.txt")', True),
        ('REL = "tests/tooling_manifest.txt"', True),
        ('p = Path(f"{root}/tests/tooling_manifest.txt")', True),
        ("text = tooling_manifest.MANIFEST.read_text()", True),
        ("raw = _MANIFEST.read_bytes()", True),
        ('handle = open(tooling_manifest.MANIFEST, encoding="utf-8")', True),
        ("text = Path(_MANIFEST).read_text()", True),
        ('CASES = [(["tests/tooling_manifest.txt"], True, "why")]', False),
        ('ROW = {"changed": "tests/tooling_manifest.txt"}', False),
        # path-shaped, so only the docstring rule holds it
        ('"""tests/tooling_manifest.txt"""', False),
        ('msg = "check tests/tooling_manifest.txt and the hook"', False),
        ("where = _MANIFEST.relative_to(_ROOT)", False),
        ("names = tooling_manifest.names()", False),
    ],
)
def test_the_reader_detector_on_planted_sources(source: str, fires: bool) -> None:
    """Every arm of the detector, fired and held, so a regression in one cannot hide behind another."""
    assert bool(_manifest_read_sites(source)) is fires, source


def test_the_manifest_has_one_reader() -> None:
    """A second parser of the manifest is the defect #1434 removed. This reds if one comes back.

    The instrument must be able to fire on the real tree, or its zero means nothing. So the walk
    must reach the one reader that is allowed, and the detector must see that reader read the file.
    """
    readers: list[str] = []
    reached_the_parser = False
    scanned = 0
    for top in _READER_ROOTS:
        root = _ROOT / top
        assert root.is_dir(), f"{root} is gone, so this scan covers less than it says"
        for path in sorted(root.rglob("*.py")):
            scanned += 1
            raw = path.read_bytes()
            if b"tooling_manifest" not in raw:
                continue
            source = raw.decode("utf-8", errors="replace")
            if path.resolve() == _PARSER_HOME:
                reached_the_parser = True
                assert _manifest_read_sites(source), (
                    "the detector does not see the shared parser read the manifest, so it cannot "
                    "see a copy either and this test would pass on anything"
                )
                continue
            rel = path.relative_to(_ROOT).as_posix()
            try:
                sites = _manifest_read_sites(source)
            except SyntaxError:
                readers.append(f"{rel} (does not parse, so it could not be checked)")
                continue
            if sites:
                readers.append(f"{rel} lines {sites}")
    assert reached_the_parser, (
        f"the walk over {_READER_ROOTS} never reached {_PARSER_HOME}, so it is not scanning the "
        f"tree this test thinks it is ({scanned} files)"
    )
    assert not readers, (
        f"these files read {_MANIFEST.name} themselves: {readers}. Read it through "
        "tests/_tooling_manifest.py instead (`from tests import _tooling_manifest`), which is the "
        "parser the conftest hook applies the `tooling` marker with. A second parser can drift from "
        "it silently, and the tests that pin the partition would then be checking a different list "
        "from the one that moves tests between CI legs (BACKLOG #1434)."
    )


@pytest.mark.parametrize(
    "line",
    [
        "tests/test_a.py ",
        " tests/test_a.py",
        "tests/test_a.py\t",
        "tests/test_a\x00.py",
        "tests/test_a.py\x0ctests/test_b.py",
        "tests/test_a.py\rtests/test_b.py",
        "tests/tést_a.py",
        "tests\\test_a.py",
        "﻿tests/test_a.py",
        "# a comment carrying a NUL \x00",
    ],
    ids=[
        "trailing-space",
        "leading-space",
        "tab",
        "nul",
        "form-feed",
        "lone-cr",
        "non-ascii",
        "backslash",
        "bom",
        "nul-in-comment",
    ],
)
def test_the_parser_refuses_a_line_ci_yml_would_read_differently(line: str) -> None:
    """ci.yml's `grep -qxFf` matches each entry line whole, so the parser must not tidy one up.

    Stripping would mark the test and take it off the engine legs, while the shell kept the stray
    character and never matched an edit to that test. Deselected everywhere, green. A NUL is
    refused even in a comment, because it turns grep's whole read of the file into binary mode.
    """
    with pytest.raises(ValueError, match="line 2 "):
        tooling_manifest.entries_from(f"# header\n{line}\n")


def test_a_bom_in_front_of_a_first_line_entry_is_refused() -> None:
    """The BOM is tolerated only in front of a first-line comment; in front of an entry, grep keeps
    it as part of the pattern, so the entry would match no changed path."""
    with pytest.raises(ValueError, match="line 1 "):
        tooling_manifest.entries_from("﻿tests/test_a.py\n")


def test_the_parser_still_drops_what_the_shell_drops() -> None:
    """The control for the refusals above. An indented comment, a whitespace-only line, a BOM in
    front of a first-line comment and a CRLF line ending are not entries, or are harmless, to both
    readers. Refusing them would break a manifest ci.yml reads correctly, including a Windows
    checkout under ``core.autocrlf``."""
    text = "﻿# header\r\n  # indented comment\r\n \t\r\ntests/test_a.py\r\n\r\n# tail\r\n"
    assert tooling_manifest.entries_from(text) == ["tests/test_a.py"]
