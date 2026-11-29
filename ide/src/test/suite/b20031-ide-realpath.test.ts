// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
// Batch 20031 (BACKLOG #5404, #8339 item 1): on Windows a path setting spelled outside the workspace
// folder, but reaching it by another spelling (a Win32 alias), skipped the writer's link check, so a
// junction inside the folder that leads out of it was followed. The check now places such a value by
// real location (reachesWorkspace, by real path and file id) on top of the spelling checks, which
// are unchanged, so it may only add refusals. The differential suite below asserts that over a
// generated set of spellings: every value origin/main's escapesByLink refuses, the shipped one
// refuses too. origin/main's function is a frozen copy (../baseline).
import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import { containedPathSetting, escapesByLink } from "../../workspaceContainment";
import {
  containedPathSetting as originMainContained,
  escapesByLink as originMainEscapesByLink,
} from "../baseline/workspaceContainment.origin-main";
import { unlinkLinks } from "../unlinkLinks";

const onWindows = process.platform === "win32";

type Check = (ws: string, value: string) => boolean;

/** The values `base` refuses for `ws` that `head` accepts: empty when `head` keeps every refusal. */
function lostRefusals(head: Check, base: Check, ws: string, values: readonly string[]): string[] {
  return values.filter((v) => base(ws, v) && !head(ws, v));
}

/** The device and NT prefixes, in each separator, that the generator puts before a path. */
const PREFIXES = ["", "\\\\?\\", "\\??\\", "\\\\.\\", "//?/", "//./", "\\\\?/", "/??/"];

/** Trailing endings Win32 may drop from a name, and the NTFS stream suffixes it may read. */
const ENDINGS = ["", ".", " ", "..", ". .", "::$INDEX_ALLOCATION", ":$I30:$INDEX_ALLOCATION", ":s"];

/**
 * A generated set of spellings of paths at, inside and beside `ws` (whose parent is `tmp`): at least
 * every prefix of {@link PREFIXES} before a drive spelling, a UNC spelling through the `X$` admin
 * share on localhost and 127.0.0.1, and `UNC\`; each with the workspace folder's name carrying each
 * ending of {@link ENDINGS}; relative spellings; and a bare `X:`, with and without a separator, under
 * each prefix.
 */
function spellings(tmp: string, ws: string): string[] {
  const letter = ws[0];
  const drive = ws.slice(0, 2);
  const rest = ws.slice(3); // below the drive root
  const below = ["", "out", "plain", "plain\\new.toml", "cfg", "out\\new.toml", "plain.", "plain ", "nul", "out:s"];
  const wsNames = ENDINGS.map((e) => path.basename(ws) + e);
  const parentRest = path.dirname(rest);
  const out = new Set<string>();
  const add = (v: string): void => {
    out.add(v);
    out.add(v.replace(/\\/g, "/"));
  };
  for (const name of wsNames) {
    for (const tail of below) {
      const drivePath = [`${drive}\\${parentRest}`, name, tail].filter((x) => x !== "").join("\\");
      for (const prefix of PREFIXES) {
        add(prefix + drivePath);
      }
      for (const server of ["localhost", "127.0.0.1", "localhost."]) {
        for (const share of [`${letter}$`, `${letter}$.`, `${letter}$ `]) {
          const unc = [`${server}\\${share}\\${parentRest}`, name, tail].filter((x) => x !== "").join("\\");
          add(`\\\\${unc}`);
          for (const prefix of ["\\\\?\\", "\\??\\", "\\\\.\\"]) {
            add(`${prefix}UNC\\${unc}`);
          }
        }
      }
    }
  }
  for (const tail of below) {
    add(tail === "" ? "." : tail);
    add(`..\\${path.basename(ws)}\\${tail}`);
    add(path.join(tmp, "outside", tail));
  }
  for (const prefix of PREFIXES) {
    for (const d of [drive, `${drive}\\`, `${drive}/`, `${drive}cfg`, `${drive}\\cfg`, `${drive}.\\cfg`]) {
      add(prefix + d);
    }
    for (const odd of ["Volume{00000000-0000-0000-0000-000000000000}\\cfg", "GLOBALROOT\\Device\\HarddiskVolume1\\cfg"]) {
      add(prefix + odd);
    }
  }
  return [...out];
}

suite("b20031: a Win32 alias of the workspace folder is placed by real location (BACKLOG #5404, #8339 item 1)", () => {
  let tmp = "";
  let ws = "";

  setup(function () {
    if (!onWindows) {
      this.skip();
    }
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mf-b20031r-"));
    ws = path.join(tmp, "ws");
    const outside = path.join(tmp, "outside");
    fs.mkdirSync(path.join(ws, "plain"), { recursive: true });
    fs.mkdirSync(outside);
    fs.symlinkSync(outside, path.join(ws, "out"), "junction");
    // An alias of the folder from outside it, and a dangling link beside it.
    fs.symlinkSync(ws, path.join(tmp, "alias"), "junction");
    fs.symlinkSync(path.join(tmp, "gone"), path.join(tmp, "dangle"), "junction");
  });

  teardown(() => {
    if (tmp !== "") {
      unlinkLinks(tmp);
      fs.rmSync(tmp, { recursive: true, force: true });
      tmp = "";
    }
  });

  test("the harness finds a lost refusal: an accept-all check loses origin/main's, origin/main's own loses none", () => {
    const values = spellings(tmp, ws);
    assert.deepStrictEqual(lostRefusals(originMainEscapesByLink, originMainEscapesByLink, ws, values), []);
    const lost = lostRefusals(() => false, originMainEscapesByLink, ws, values);
    assert.ok(lost.length > 0, "origin/main refuses nothing in the generated set, so the differential proves nothing");
  });

  test("differential: the head refuses every generated spelling origin/main refuses", () => {
    const values = spellings(tmp, ws);
    assert.ok(values.length > 1000, `only ${values.length} spellings`);
    assert.deepStrictEqual(lostRefusals(escapesByLink, originMainEscapesByLink, ws, values), []);
    // The floor holds by construction (escapesByLink runs origin/main's checks first), so this only
    // guards against a later edit; the new refusals show the real-location step ran on the set.
    assert.ok(values.some((v) => escapesByLink(ws, v) && !originMainEscapesByLink(ws, v)));
  });

  test("differential: the same, for a workspace folder at a drive root", () => {
    // The drive root of the temp folder: read-only real-path and file-id reads on it.
    const root = ws.slice(0, 3);
    const values = [...spellings(tmp, ws), "\\??\\C:\\cfg", "\\??\\UNC\\srv\\share\\cfg", "\\??\\Volume{x}\\cfg"];
    assert.deepStrictEqual(lostRefusals(escapesByLink, originMainEscapesByLink, root, values), []);
  });

  test("control: a plain folder, a path elsewhere and a new path elsewhere are accepted", () => {
    for (const v of [
      path.join(ws, "plain"),
      path.join(ws, "plain", "new.toml"),
      "plain",
      path.join(tmp, "outside"),
      path.join(tmp, "outside", "new", "new.toml"),
      path.join(tmp, "alias", "plain"),
    ]) {
      assert.strictEqual(escapesByLink(ws, v), false, v);
    }
  });

  test("a junction onto the folder from outside it reaches the folder's links", () => {
    const value = path.join(tmp, "alias", "out", "new.toml");
    assert.strictEqual(originMainEscapesByLink(ws, value), false, "origin/main accepted it (the red)");
    assert.strictEqual(escapesByLink(ws, value), true);
  });

  test("a dangling link on a path spelled outside the folder is refused", () => {
    const value = path.join(tmp, "dangle", "cfg");
    assert.strictEqual(originMainEscapesByLink(ws, value), false, "origin/main accepted it (the red)");
    assert.strictEqual(escapesByLink(ws, value), true);
  });

  test("a value spelled outside a workspace folder that does not exist is refused", () => {
    const missingWs = path.join(tmp, "missing-ws");
    assert.strictEqual(escapesByLink(missingWs, path.join(tmp, "outside")), true);
  });

  test("the round-3 bypasses of the spelling model, and its other alias classes, are refused", () => {
    const rest = ws.slice(3);
    const letter = ws[0];
    const shareWs = `\\\\localhost\\${letter}$\\${rest}`;
    const bypasses: [string, string][] = [
      // Round 3 bypass 1: a dotted server or share name.
      [ws, `\\\\.\\UNC\\localhost\\${letter}$.\\${rest}\\out`],
      [ws, `\\\\localhost.\\${letter}$\\${rest}\\out`],
      [ws, `\\\\localhost\\${letter}$.\\${rest}\\out`],
      // Round 3 bypass 2: a folder opened through an X$ share and an alias of it.
      [shareWs, `${shareWs}.\\out`],
      [shareWs, `${shareWs}::$INDEX_ALLOCATION\\out`],
      [shareWs, `\\\\.\\${ws}\\out`],
      [shareWs, `${tmp}\\ws.\\out`],
      // A device UNC prefix, with a doubled separator too, which Node's fs collapses.
      [ws, `\\\\?\\UNC\\localhost\\${letter}$\\${rest}\\out`],
      [ws, `\\\\?\\UNC\\\\localhost\\${letter}$\\${rest}\\out`],
      [ws, "\\??\\UNC\\"],
      [ws, "\\??\\UNC\\srv"],
      // A trailing dot or space, and a stream suffix, on the folder's name.
      [ws, `${ws}.\\out`],
      [ws, `${ws} \\out`],
      [ws, `${ws}::$INDEX_ALLOCATION\\out`],
      // Device prefixes before the folder.
      [ws, `\\\\?\\${ws}\\out`],
      [ws, `\\\\?\\${ws}\\plain`],
      [ws, `\\??\\${ws}\\out`],
      [ws, `\\\\.\\${ws}\\out`],
      [ws, `//?/${ws.replace(/\\/g, "/")}/out`],
      [ws, `\\\\?\\${ws}\\..\\ws\\plain`],
      // A device path naming no drive and separator or share.
      [ws, "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\ws"],
      [ws, "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\ws"],
    ];
    for (const [folder, value] of bypasses) {
      assert.strictEqual(escapesByLink(folder, value), true, JSON.stringify([folder, value]));
    }
    // The red: origin/main accepted at least one of them.
    assert.ok(bypasses.some(([folder, value]) => !originMainEscapesByLink(folder, value)));
  });

  test("the loopback admin share of the folder's drive reaches the folder's links", function () {
    // Needs the X$ share on localhost, which a host may disable; the read can also be slow.
    this.timeout(20000);
    const letter = ws[0];
    const share = `\\\\localhost\\${letter}$\\`;
    try {
      fs.statSync(share);
    } catch {
      this.skip();
    }
    const value = `${share}${ws.slice(3)}\\out`;
    assert.strictEqual(originMainEscapesByLink(ws, value), false, "origin/main accepted it (the red)");
    assert.strictEqual(escapesByLink(ws, value), true);
    assert.strictEqual(escapesByLink(ws, `${share}${ws.slice(3)}\\plain`), false);
  });

  test("for a workspace folder at a drive root, device and bare-drive spellings are refused", () => {
    const root = ws.slice(0, 3);
    const drive = ws.slice(0, 2);
    for (const value of [
      `\\??\\${drive}\\cfg`, // origin/main refused it by its colon; still refused
      `\\??\\${drive}`,
      `\\\\?\\${drive}`,
      `\\\\.\\${drive}`,
      "\\??\\UNC\\srv\\share\\cfg",
      "\\??\\Volume{00000000-0000-0000-0000-000000000000}\\cfg",
      "\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\cfg",
    ]) {
      assert.strictEqual(escapesByLink(root, value), true, value);
    }
  });

  test("a device value path.resolve reads as inside is refused without opening the share", () => {
    // path.resolve reads it as a local path inside a drive-root folder, which the spelling checks
    // read; the real-location step refuses it with no read of the share itself.
    const root = ws.slice(0, 3);
    const mod: Record<string, unknown> = require("node:fs");
    const names = ["realpathSync", "lstatSync", "statSync"];
    type Fn = (...a: unknown[]) => unknown;
    const originals = names.map((n) => mod[n] as Fn & { native?: Fn });
    const calls: string[] = [];
    names.forEach((n, i) => {
      const orig = originals[i];
      const spy = (...a: unknown[]): unknown => (calls.push(String(a[0])), orig(...a));
      const native = orig.native;
      mod[n] =
        native === undefined
          ? spy
          : Object.assign(spy, { native: (...a: unknown[]): unknown => (calls.push(String(a[0])), native(...a)) });
    });
    let answer: boolean | undefined;
    try {
      answer = escapesByLink(root, "\\??\\UNC\\srv\\share\\cfg");
    } finally {
      names.forEach((n, i) => (mod[n] = originals[i]));
    }
    assert.strictEqual(answer, true);
    assert.ok(calls.length > 0, "the spy saw no read, so it proves nothing");
    // The spelling checks read the local `X:\??\UNC\srv\...`; any other read naming the server, in
    // whatever spelling, would be the share.
    assert.ok(!calls.some((c) => /srv/i.test(c) && !/^[A-Za-z]:[\\/]/.test(c)), calls.join("\n"));
  });

  test("a bare device prefix is refused, for a nested and a drive-root folder", () => {
    for (const folder of [ws, ws.slice(0, 3)]) {
      for (const value of ["\\\\.", "\\\\?", "//.", "\\??"]) {
        assert.strictEqual(escapesByLink(folder, value), true, JSON.stringify([folder, value]));
      }
    }
  });

  test("a workspace value with a device prefix is dropped by the reader containment too", () => {
    // Read as inside a drive-root folder by path.resolve, while a Win32 open takes it to the share.
    const root = ws.slice(0, 3);
    const seen = { workspaceValue: "\\??\\UNC\\srv\\share\\cfg.toml", defaultValue: "messagefoundry.toml" };
    assert.strictEqual(originMainContained(seen, root, "fb").source, "workspace", "origin/main kept it (the red)");
    assert.deepStrictEqual(containedPathSetting(seen, root, "fb"), {
      value: "messagefoundry.toml",
      source: "default",
      dropped: "workspace",
    });
    // Control: a plain value inside the folder is still kept.
    assert.strictEqual(containedPathSetting({ workspaceValue: "cfg.toml" }, root, "fb").source, "workspace");
  });

  test("a device name is checked in folder and file names, not in a UNC server name", () => {
    // Stubbed reads: every path is its own real path, a plain entry with its own file id, so the
    // placement finds the workspace nowhere and the spelling checks alone decide.
    const mod: Record<string, unknown> = require("node:fs");
    const names = ["realpathSync", "lstatSync", "statSync"];
    const originals = names.map((n) => mod[n]);
    const ids = new Map<string, bigint>();
    const answer = {
      realpathSync: (p: unknown): string => path.resolve(String(p)),
      lstatSync: (): { isSymbolicLink(): boolean } => ({ isSymbolicLink: () => false }),
      statSync: (p: unknown): { dev: bigint; ino: bigint } => {
        const k = path.resolve(String(p)).toLowerCase();
        if (!ids.has(k)) {
          ids.set(k, BigInt(ids.size + 1));
        }
        return { dev: 1n, ino: ids.get(k) ?? 0n };
      },
    };
    mod.realpathSync = Object.assign(answer.realpathSync, { native: answer.realpathSync });
    mod.lstatSync = answer.lstatSync;
    mod.statSync = answer.statSync;
    let server: boolean | undefined;
    let file: boolean | undefined;
    try {
      server = escapesByLink(ws, "\\\\aux.example.invalid\\share\\cfg.toml");
      file = escapesByLink(ws, "\\\\host.example.invalid\\share\\aux.toml");
    } finally {
      names.forEach((n, i) => (mod[n] = originals[i]));
    }
    assert.strictEqual(server, false);
    assert.strictEqual(file, true);
  });
});
