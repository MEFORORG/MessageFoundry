// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
// Batch 20031 (BACKLOG #5404, #8339 item 1, its trailing-dot and `\\?\` halves): on Windows a value
// spelled outside the workspace folder only as a Win32 alias of a path inside it skipped the
// writer's link check, so a junction inside the folder that leads out of it was followed. A
// `\\?\` or `\??\` prefix opens the same path as written, and is checked as that path. A spelling
// Win32 normalization may map into the folder, through another device prefix or a name ending in
// a dot or a space, is refused, since which entry that normalization reaches is not modelled.
import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import { escapesByLink } from "../../workspaceContainment";
import { unlinkLinks } from "../unlinkLinks";

const onWindows = process.platform === "win32";

suite("b20031: a Win32 alias of the workspace folder is checked by link (BACKLOG #5404, #8339 item 1)", () => {
  let tmp = "";
  let ws = "";

  setup(function () {
    if (!onWindows) {
      this.skip();
    }
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mf-b20031-"));
    ws = path.join(tmp, "ws");
    const outside = path.join(tmp, "outside");
    fs.mkdirSync(path.join(ws, "plain"), { recursive: true });
    fs.mkdirSync(outside);
    fs.symlinkSync(outside, path.join(ws, "out"), "junction");
  });

  teardown(() => {
    if (tmp !== "") {
      unlinkLinks(tmp);
      fs.rmSync(tmp, { recursive: true, force: true });
      tmp = "";
    }
  });

  test("control: the junction spelled inside the folder is refused, a plain folder is not", () => {
    assert.strictEqual(escapesByLink(ws, path.join(ws, "out")), true);
    assert.strictEqual(escapesByLink(ws, path.join(ws, "plain")), false);
  });

  test("a \\\\?\\ or \\??\\ prefix is checked as the path after it", () => {
    for (const prefix of ["\\\\?\\", "\\??\\"]) {
      assert.strictEqual(escapesByLink(ws, prefix + path.join(ws, "out")), true, prefix);
      assert.strictEqual(escapesByLink(ws, prefix + path.join(ws, "plain")), false, `${prefix} plain`);
    }
  });

  test("a normalizing device prefix into the folder is refused, the junction or not", () => {
    for (const prefix of ["\\\\.\\", "//?/", "\\\\?/", "//./"]) {
      assert.strictEqual(escapesByLink(ws, prefix + path.join(ws, "out")), true, prefix);
      assert.strictEqual(escapesByLink(ws, prefix + path.join(ws, "plain")), true, `${prefix} plain`);
    }
    // A name below the folder ending in a space, which Win32 keeps: refused, not read as `plain`.
    assert.strictEqual(escapesByLink(ws, `\\\\.\\${path.join(ws, "plain ", "f.txt")}`), true);
  });

  test("the workspace folder's name with a trailing dot or space is refused", () => {
    for (const ending of [".", " ", ". .", ".."]) {
      for (const below of ["out", "plain", "plain "]) {
        const alias = path.join(tmp, `ws${ending}`, below);
        assert.strictEqual(escapesByLink(ws, alias), true, JSON.stringify([ending, below]));
      }
    }
    assert.strictEqual(escapesByLink(ws, `//?/${tmp.replace(/\\/g, "/")}/ws./out`), true);
  });

  test("a device prefix that leads elsewhere, a '..' included, is the operator's own and not checked", () => {
    // Spelled in a template literal, since path.join would collapse the '..' before the check.
    assert.strictEqual(escapesByLink(ws, `\\\\.\\${tmp}\\outside\\..\\elsewhere`), false);
    assert.strictEqual(escapesByLink(ws, `\\\\.\\${path.join(tmp, "outside.")}`), false);
  });

  test("a \\\\?\\ path with a trailing dot on the folder's name is refused, since an abspath drops it", () => {
    assert.strictEqual(escapesByLink(ws, `\\\\?\\${path.join(tmp, "ws.", "out")}`), true);
  });

  test("a device path whose '..' climbs past its drive back into the folder is refused", () => {
    const drive = ws.slice(0, 2);
    const other = drive.toUpperCase() === "C:" ? "D:" : "C:";
    for (const prefix of ["\\\\.\\", "//./", "\\\\?\\"]) {
      assert.strictEqual(escapesByLink(ws, `${prefix}${other}\\..\\${path.join(ws, "plain")}`), true, prefix);
    }
    assert.strictEqual(escapesByLink(ws, `\\\\.\\UNC\\srv\\share\\..\\..\\..\\${path.join(ws, "out")}`), true);
  });

  test("an NTFS stream suffix on the folder's name is refused", () => {
    for (const suffix of ["::$INDEX_ALLOCATION", ":$I30:$INDEX_ALLOCATION"]) {
      assert.strictEqual(escapesByLink(ws, `${ws}${suffix}\\out`), true, suffix);
    }
  });

  test("an admin share of the folder's drive is refused", () => {
    const rest = ws.slice(3);
    const letter = ws[0];
    for (const server of ["localhost", "127.0.0.1", os.hostname()]) {
      assert.strictEqual(escapesByLink(ws, `\\\\${server}\\${letter}$\\${rest}\\plain`), true, server);
    }
    assert.strictEqual(escapesByLink(ws, `\\\\?\\UNC\\localhost\\${letter}$\\${rest}\\out`), true);
  });

  test("a dotted server or share name is read without its dots, under a device UNC prefix or not", () => {
    // Round 3 bypass 1: Win32 normalization drops a trailing dot from a UNC server and share name
    // under `\\.\UNC\`, so `C$.` opens the `C$` share, which is the folder's drive.
    const rest = ws.slice(3);
    const letter = ws[0];
    for (const [server, share] of [
      ["localhost", `${letter}$.`],
      ["localhost.", `${letter}$`],
      ["localhost. ", `${letter}$. `],
    ]) {
      for (const prefix of ["\\\\.\\UNC\\", "//./UNC/"]) {
        const value = `${prefix}${server}\\${share}\\${rest}\\out`;
        assert.strictEqual(escapesByLink(ws, value), true, value);
      }
      const plain = `\\\\${server}\\${share}\\${rest}\\out`;
      assert.strictEqual(escapesByLink(ws, plain), true, plain);
    }
  });

  test("a dotted server or share name of a UNC workspace folder is refused", () => {
    const uncWs = "\\\\srv\\share\\ws";
    for (const value of [
      "\\\\.\\UNC\\srv\\share.\\ws\\out",
      "\\\\.\\UNC\\srv.\\share\\ws\\out",
      "\\\\srv\\share.\\ws\\out",
    ]) {
      assert.strictEqual(escapesByLink(uncWs, value), true, value);
    }
  });

  test("a workspace folder opened through an X$ share is matched by an alias of it", () => {
    // Round 3 bypass 2: the X$ share was read as its drive on the value only, so with the folder
    // itself spelled through the share, a trailing-dot alias of it was placed outside and passed.
    const rest = ws.slice(3);
    const letter = ws[0];
    const shareWs = `\\\\localhost\\${letter}$\\${rest}`;
    for (const value of [`${shareWs}.\\out`, `${shareWs}::$INDEX_ALLOCATION\\out`, `\\\\.\\${ws}\\out`, `${tmp}\\ws.\\out`]) {
      assert.strictEqual(escapesByLink(shareWs, value), true, value);
    }
    // Control: a sibling folder elsewhere is still the operator's own.
    assert.strictEqual(escapesByLink(shareWs, `${tmp}\\other.\\out`), false);
  });

  test("a drive-spelled case variant of a folder opened through an X$ share is refused", () => {
    // The file-system probe compares with the folder as spelled, so the share-spelled folder's
    // drive spelling with an e-acute folded by NTFS was never checked. Spelling only, no I/O.
    assert.strictEqual(escapesByLink("\\\\localhost\\C$\\p\\w\u00e9", "C:\\p\\w\u00c9\\out"), true);
    assert.strictEqual(escapesByLink("\\\\localhost\\C$\\p\\w\u00e9", "C:\\p\\w\u00e9\\out"), true);
  });

  test("a \\??\\ path read as inside a drive-root folder is refused unless it maps inside", () => {
    // path.resolve roots `\??\...` on the folder's drive, so for a folder at a drive root it read as
    // inside and skipped the alias step, while a Win32 open goes where the prefix says.
    const root = ws.slice(0, 3);
    for (const value of [
      "\\??\\UNC\\srv\\share\\cfg",
      "\\??\\Volume{00000000-0000-0000-0000-000000000000}\\cfg",
      "\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\cfg",
    ]) {
      assert.strictEqual(escapesByLink(root, value), true, value);
    }
    // Control: the same prefix before a plain folder on the root's own drive is checked as that folder.
    assert.strictEqual(escapesByLink(root, `\\??\\${path.join(ws, "plain")}`), false);
  });

  test("a bare drive after a device prefix is refused for a drive-root folder", () => {
    // Win32 opens `\\?\C:` and `\??\C:` as the raw volume device, not the drive's root folder.
    // A device-prefixed value must not be read as `C:\`. Measured: origin/main refused `\??\C:` by
    // its colon (path.resolve reads it as inside a drive-root folder) and read the other two as
    // outside; 46c9d328393 mapped the first two to `C:\` and accepted them.
    const root = ws.slice(0, 3);
    const drive = ws.slice(0, 2);
    for (const value of [`\\??\\${drive}`, `\\\\?\\${drive}`, `\\\\.\\${drive}`]) {
      assert.strictEqual(escapesByLink(root, value), true, value);
    }
    // Control at the boundary moved: with a separator after the drive, `\\?\C:\` names the root
    // folder and is still checked as it, and accepted, as on origin/main.
    assert.strictEqual(escapesByLink(root, `\\\\?\\${root}`), false);
  });

  test("a \\\\?\\ path that climbs with '..' is refused", () => {
    assert.strictEqual(escapesByLink(ws, `\\\\?\\${ws}\\..\\ws\\plain`), true);
  });

  test("a device path naming no drive or share is refused", () => {
    assert.strictEqual(escapesByLink(ws, "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\ws"), true);
    assert.strictEqual(escapesByLink(ws, "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\ws"), true);
  });

  test("a path elsewhere with no alias is still the operator's own and not checked", () => {
    assert.strictEqual(escapesByLink(ws, path.join(tmp, "outside")), false);
    assert.strictEqual(escapesByLink(ws, path.join(tmp, "other.", "out")), false);
  });
});
