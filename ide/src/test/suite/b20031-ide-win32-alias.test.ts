// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
// Batch 20031 (BACKLOG #5404, #8339 item 1, its trailing-dot and `\\?\` halves): on Windows a value
// spelled outside the workspace folder only as a Win32 alias of a path inside it skipped the
// writer's link check, so a junction inside the folder that leads out of it was followed. A
// `\\?\` prefix opens the same path, and a folder name ending in a dot or a space opens the name
// without it. Each alias is now checked as the path a Win32 open reaches.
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

  test("a \\\\?\\ or \\\\.\\ prefix on the junction's path is refused", () => {
    for (const prefix of ["\\\\?\\", "\\\\.\\", "//?/"]) {
      assert.strictEqual(escapesByLink(ws, prefix + path.join(ws, "out")), true, prefix);
      assert.strictEqual(escapesByLink(ws, prefix + path.join(ws, "plain")), false, `${prefix} plain`);
    }
  });

  test("the workspace folder's name with a trailing dot or space, then the junction, is refused", () => {
    for (const ending of [".", " ", ". .", ".."]) {
      const alias = path.join(tmp, `ws${ending}`, "out");
      assert.strictEqual(escapesByLink(ws, alias), true, JSON.stringify(ending));
      const plain = path.join(tmp, `ws${ending}`, "plain");
      assert.strictEqual(escapesByLink(ws, plain), false, `${JSON.stringify(ending)} plain`);
    }
  });

  test("a \\\\?\\ path keeps a trailing dot as written, so it names another folder and is not checked", () => {
    assert.strictEqual(escapesByLink(ws, `\\\\?\\${path.join(tmp, "ws.", "out")}`), false);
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
