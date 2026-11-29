// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
// Resolve a workspace-relative setting to a directory that is provably inside the workspace folder.
//
// `messagefoundry.configDir` and its siblings are window-scoped, so a checked-in
// `.vscode/settings.json` can set them. A command that WRITES under such a setting must not follow it
// out of the folder (BACKLOG #5410): an absolute path, a `..` climb, or a symlink or junction inside
// the folder that points elsewhere, dangling ones included. The check compares real paths, so the
// link cases are caught too. It is vscode-free so the node-side unit suite can drive it.
import * as fs from "node:fs";
import * as path from "node:path";
// ASCII-only case fold on Windows, not path.relative's toLowerCase() (pathFold.ts, BACKLOG #5832).
import { isPathWithin as isWithin, isSamePath, nonAsciiCaseVariant, segmentsBelow } from "./pathFold";

function realpath(p: string): string {
  try {
    return fs.realpathSync.native(p);
  } catch (e) {
    // The native call fails with EISDIR on some Windows volumes (RAM disks, some virtual drives),
    // where the JS implementation still answers; an ENOENT is the caller's to handle.
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      throw e;
    }
    return fs.realpathSync(p);
  }
}

/**
 * The case rule a refusal states when a path is not spelled inside the workspace folder (BACKLOG
 * #5832): on Windows only A-Z case is ignored, elsewhere none. It names the workspace folder's
 * spelling as VS Code holds it, which can differ from the case on disk.
 */
export const CASE_RULE =
  "(letter case must match the workspace folder's spelling, except that Windows ignores the case of A-Z)";

/** Whether `a` and `b` are one file by identity (device and file id): true, false when either does
 *  not exist, or undefined when either cannot be read for another reason. */
function sameFileIdentity(a: string, b: string): boolean | undefined {
  try {
    const x = fs.statSync(a, { bigint: true });
    const y = fs.statSync(b, { bigint: true });
    return x.dev === y.dev && x.ino === y.ino;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === "ENOENT" || code === "ENOTDIR" ? false : undefined;
  }
}

/**
 * `p`'s real path: the real path of its nearest existing ancestor, with the missing components
 * appended. `undefined` when that cannot be read, or when a "missing" component is really a dangling
 * link, which a later write could follow out of the folder.
 */
function realpathOfNearestExisting(p: string): string | undefined {
  const tail: string[] = [];
  let cur = p;
  for (;;) {
    try {
      return path.join(realpath(cur), ...tail);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
        return undefined;
      }
    }
    try {
      fs.lstatSync(cur);
      return undefined; // the entry exists but its target does not: a dangling link
    } catch {
      // truly absent: keep walking up
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      return undefined;
    }
    tail.unshift(path.basename(cur));
    cur = parent;
  }
}

/**
 * `dir` (relative to `ws`, or absolute) resolved against `ws`, when both its spelling and its real
 * path are the workspace folder or inside it, else `undefined`. The path returned keeps the workspace's own
 * spelling (a junction, a mapped drive), so editors keyed on the workspace path still match it.
 */
export function resolveInsideWorkspace(ws: string, dir: string): string | undefined {
  const logical = path.resolve(ws, dir);
  // Spelling first, with no I/O: a path that is outside by its spelling (absolute elsewhere, a UNC
  // share, a `..` climb) is refused before the filesystem is touched, so a crafted setting cannot
  // make the extension host open a remote share.
  if (!isWithin(path.resolve(ws), logical)) {
    return undefined;
  }
  const root = realpathOfNearestExisting(path.resolve(ws));
  const target = realpathOfNearestExisting(logical);
  if (root === undefined || target === undefined) {
    return undefined;
  }
  return isWithin(root, target) ? logical : undefined;
}

/**
 * `value` as a workspace-relative path with forward slashes, for a file committed to the repository
 * such as the pre-commit hook, or undefined when its spelling does not lie inside `ws`. A user-scope
 * absolute path is the operator's own and names a file on this machine only, so a hook committed
 * with it would point every other clone at that machine's layout. Spelling only, with no I/O.
 */
export function committedRelativePath(ws: string, value: string): string | undefined {
  const root = path.resolve(ws);
  // The segments the ASCII-fold containment found, not path.relative's toLowerCase() reading.
  const below = segmentsBelow(root, path.resolve(root, value));
  if (below === undefined) {
    return undefined;
  }
  return below.length === 0 ? "." : below.join("/");
}

/** `name` without its trailing spaces, and without its trailing dots too when `dots`, in linear
 *  time. A `/ +$/` replace backtracks quadratically on a long run of spaces followed by another
 *  character, and a path setting is workspace-supplied. */
function dropTrailingSpacesOrDots(name: string, dots: boolean = false): string {
  let end = name.length;
  while (end > 0 && (name.charCodeAt(end - 1) === 0x20 || (dots && name.charCodeAt(end - 1) === 0x2e))) {
    end--;
  }
  return name.slice(0, end);
}

/** Whether, on Windows (`win32`), any folder or file name in `rel` meets `bad`. Either separator
 *  splits `rel`, since Windows takes both. Spelling only, with no I/O. */
function someWin32Name(rel: string, win32: boolean, bad: (name: string) => boolean): boolean {
  return win32 && rel.split(/[\\/]/).some(bad);
}

/**
 * Whether `rel`, a path relative to a folder with its `..` components already collapsed, has a folder
 * or file name ending in a dot or a space, when `win32` (by default, on Windows). A `.` component,
 * the folder itself, is not such a name. Node reads the name as written and, finding no such entry,
 * reports a missing path, while the CLI's open goes through Windows path normalization, which can
 * drop the ending: it opens `cfg` for `cfg.`. A check Node makes on the name then says nothing of
 * what the CLI opens, a link out of the folder included. Either separator splits `rel`, since Windows
 * takes both. Spelling only, with no I/O. Shared by {@link escapesByLink} and securityConfigTarget.
 *
 * A name holding a colon is refused by {@link hasColonInName}, and a reserved device name by
 * {@link hasReservedDeviceName}.
 */
export function hasTrailingDotOrSpaceName(rel: string, win32: boolean = path.sep === "\\"): boolean {
  return someWin32Name(rel, win32, (part) => part !== "." && (part.endsWith(".") || part.endsWith(" ")));
}

/**
 * Whether `rel`, a path relative to a folder, has a folder or file name holding a colon, when `win32`
 * (by default, on Windows). Both callers pass the part below the workspace folder, so the drive is
 * not in it. Pass no absolute path: its drive colon would count, and a leading `x:` in `rel` is a
 * one-letter name, not a drive, so it is not skipped. A Win32 open reads
 * `name:stream` as an NTFS alternate data stream on the entry `name`. With `cfg` a junction out of
 * the folder, Python's open of `cfg:x` wrote a stream on the folder outside (measured in review, 2026-11-19),
 * while Node's real-path read finds no such entry and the real-path check passes the name. Behind a
 * file symbolic link Node can resolve the stream, so the real-path check may refuse that case
 * itself; this refuses either before any read. Either separator splits `rel`. Spelling only, with no
 * I/O. Shared by {@link escapesByLink} and securityConfigTarget (BACKLOG #5404 item 1).
 */
export function hasColonInName(rel: string, win32: boolean = path.sep === "\\"): boolean {
  return someWin32Name(rel, win32, (part) => part.includes(":"));
}

/** The DOS device names Windows reserves: CPython's `ntpath.isreserved` list, where the superscript
 *  digits one to three are device digits too, and COM0 and LPT0, which Microsoft's file-naming
 *  guidance also lists. Upper case. */
const RESERVED_DEVICE_NAMES: ReadonlySet<string> = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "CONIN$",
  "CONOUT$",
  ...["COM", "LPT"].flatMap((p) => [..."0123456789\u00b9\u00b2\u00b3"].map((d) => p + d)),
]);

/**
 * Whether `rel`, a path relative to a folder, has a folder or file name that is a reserved DOS
 * device name ({@link RESERVED_DEVICE_NAMES}, in any case), when `win32` (by default, on Windows).
 * The name is read as CPython's `ntpath.isreserved` reads it: the part before its first dot, with trailing
 * spaces dropped, so `nul.txt`, `con .toml` and `Com1.x` count too. A Win32 open of a bare device
 * name opens the device, not a file in the folder: Python 3.14.7 on Windows 11 resolves `nul` to
 * `\\.\nul` (measured 2026-11-20). There a stem with an extension is a plain file, but Windows 10
 * and earlier map it to the device as well, so it is refused on every Windows version. That is
 * how `ntpath.isreserved` reads a device name; this check covers device names only, not the
 * reserved characters `isreserved` also refuses, and its list adds COM0 and LPT0. A device
 * opened in a file's place is a read or write the real-path check cannot see: Node finds no entry
 * by that name and reports a missing path. Either separator splits `rel`. Spelling only, with no
 * I/O. Shared by {@link escapesByLink} and securityConfigTarget (BACKLOG #5404 item 3).
 */
export function hasReservedDeviceName(rel: string, win32: boolean = path.sep === "\\"): boolean {
  return someWin32Name(rel, win32, (part) =>
    RESERVED_DEVICE_NAMES.has(dropTrailingSpacesOrDots(part.split(".")[0]).toUpperCase()),
  );
}

/** The workspace-relative path settings a writer checks. */
export type PathSettingKey = "configDir" | "serviceConfig" | "messageSetsDir";

/**
 * Whether a writer must refuse `value`, a path setting's value, because though its spelling lies
 * inside the workspace folder `ws`, the file the CLI or the writer would open may not (BACKLOG #5404
 * item 1). {@link containedPathSetting} compares spellings only, so without this a writer would follow
 * a symlink or junction inside the folder out of it, a dangling one included, or act on a path whose
 * real path cannot be read. The repository supplies the link whichever scope named the path, so the
 * manifest default and a relative user value are checked too. A value spelled outside the folder can
 * only be the operator's own user value, theirs to point anywhere, so it is not checked, and the
 * spelling test runs first, with no I/O. A value spelled outside only by a case outside A-Z that a
 * file system may fold is the exception: the file system is asked whether it names the workspace
 * folder, and if so it is checked (escapesUnderCaseVariant, BACKLOG #5832). On a Windows host, so is
 * a value spelled outside only as a Win32 alias that may reach the folder, for the alias classes
 * win32Alias names (#8339 item 1). A `\\?\` or `\??\` path spelled inside the folder after its
 * prefix is checked as that path. Any other value is refused when win32Alias's over-reading of it
 * lands inside the folder, the folder taken both as spelled and over-read the same way; the
 * over-reading is spelling only, and win32Alias says what it drops and maps. A device path naming no
 * drive or share is refused. A device-prefixed value takes this step even when path.resolve reads
 * it as inside the folder, as it does `\??\...` for a folder at a drive root, and is refused unless
 * win32Alias places it inside. A Win32 alias the over-reading does not reach, at least one of the
 * classes win32Alias names as unmapped, is not checked.
 *
 * For a value spelled inside the folder, at least these spellings are refused outright, before any
 * I/O; for a variant value the real-path and file-id reads that place it as the workspace come
 * first, and a value placed as another folder is not checked. A `..` component: the real-path check collapses
 * `..` by spelling, but on POSIX the CLI's kernel follows a link before it applies the `..` after it,
 * so `link/../x` could land outside the folder although its spelling is `x`. And, on Windows, a name
 * {@link hasTrailingDotOrSpaceName}, {@link hasColonInName} or {@link hasReservedDeviceName} names,
 * which the real-path check can pass although the CLI's Win32 open reaches another entry or a device.
 *
 * Open limits. The check reads the named path only: a link BELOW it, such as a linked `codesets`
 * folder under `configDir`, is not caught here. The real-path reads are synchronous, because cli.ts
 * `writerPathSetting` answers synchronously to its many callers, so a workspace on a slow share stalls
 * the extension host for each writer command, and a link inside the folder is followed wherever it
 * leads while its real path is read. At least the alert list, engine trust's `cert inventory` and
 * the offline AI policy run it too, so they stall the same way. Only a trusted window runs the check
 * (cli.ts `pathSettingLinkEscape` and `readerPathEscapesByLink`), where the repository's own code
 * already runs.
 */
export function escapesByLink(ws: string | undefined, value: string, win32: boolean = path.sep === "\\"): boolean {
  if (ws === undefined) {
    return false;
  }
  const rel = committedRelativePath(ws, value);
  // The alias is placed with the host's path module, so the step runs on a Windows host only: on
  // POSIX a Win32 spelling reads as one name inside the folder. A device-prefixed value takes the
  // step even when its spelling reads as inside: path.resolve roots `\??\...` on the folder's own
  // drive, so for a folder at a drive root it reads as inside, while a Win32 open of it goes where
  // the prefix says. Such a value that win32Alias does not place inside the folder is refused.
  if (win32 && path.sep === "\\" && (rel === undefined || WIN32_DEVICE_PREFIX.test(value))) {
    const alias = win32Alias(ws, value);
    if (alias === null || (alias === undefined && rel !== undefined)) {
      return true;
    }
    if (alias !== undefined) {
      return escapesAsSpelled(ws, alias, win32, committedRelativePath(ws, alias));
    }
  }
  return escapesAsSpelled(ws, value, win32, rel);
}

/** {@link escapesByLink} for `value` read as spelled, with no Win32 alias mapping. `rel` is
 *  `committedRelativePath(ws, value)`. */
function escapesAsSpelled(ws: string, value: string, win32: boolean, rel: string | undefined): boolean {
  if (rel === undefined) {
    return escapesUnderCaseVariant(ws, value, win32);
  }
  if (climbs(value, win32)) {
    return true;
  }
  if (hasTrailingDotOrSpaceName(rel, win32) || hasColonInName(rel, win32) || hasReservedDeviceName(rel, win32)) {
    return true;
  }
  return resolveInsideWorkspace(ws, value) === undefined;
}

/** Whether `value` has a `..` component. A backslash separates components on Windows only; on
 *  POSIX it is part of a name. */
function climbs(value: string, win32: boolean): boolean {
  return value.split(win32 ? /[\\/]/ : /[/]/).includes("..");
}

/** A Win32 device or NT path prefix: `\\?\` or `\??\` (group 1, which keep the path after them as
 *  written), or any other `\\.\`, `//?/` or mixed-separator form. */
const WIN32_DEVICE_PREFIX = /^(\\\\\?\\|\\\?\?\\)|^[\\/][\\/][?.][\\/]/;

/**
 * For a value spelled outside `ws`, or a device-prefixed value whatever its spelling, how a Win32
 * open may reach the folder another way (BACKLOG #5404, #8339 item 1): undefined when no alias into
 * the folder is found, a path to check as spelled, or null to refuse. Read on the value as written,
 * since resolving it first turns `/` into `\`. A `\\?\` or `\??\` prefix before a drive and a
 * separator, or `UNC\`, whose path after it is spelled inside the folder gives that path, kept as written, for the
 * caller's checks, a `..` in it included. Every other value is read the way Win32 path
 * normalization, or a caller's abspath, may read it, and which entry that reaches is not modelled;
 * if this over-reading lands inside the folder, taken both as spelled and over-read the same way
 * ({@link win32OverRead}), it gives null. If it differs from the folder only by a case outside A-Z,
 * it gives undefined, for the caller's file-system probe, when the value is not changed by the
 * over-reading and the difference is from the folder as spelled; otherwise null. The over-reading: a device prefix, `\\.\`,
 * `//?/` and `\\?\` included, roots the path, so a `..` may climb past the drive or share; every
 * name, a UNC server and share name included, loses an NTFS stream suffix from its first colon, as
 * `ws::$INDEX_ALLOCATION`, and then every trailing dot and space, though Win32 is measured to drop
 * only one dot from a folder name and to keep its spaces; and a share named as a drive letter and
 * `$`, on any server, such as `C$.` once its dot is dropped, is read as that drive. A device path
 * naming anything but a drive or share, such as `\\?\Volume{...}`, gives null,
 * since where it leads cannot be told by spelling. Spelling only, with no I/O; it reads the host's
 * path module, so the caller runs it on a Windows host only. Open limits: at least an 8.3 short
 * name, a subst or mapped drive, and a server alias of a share other than `X$` are not mapped.
 */
function win32Alias(ws: string, value: string): string | null | undefined {
  const device = WIN32_DEVICE_PREFIX.exec(value);
  let normalized: string;
  let resolved: string | undefined;
  if (device !== null) {
    const tail = value.slice(device[0].length);
    if (device[1] !== undefined) {
      let asWritten: string | undefined;
      // A bare `X:` tail is not read as the drive's root: Win32 opens `\\?\X:` and `\??\X:` as the
      // raw volume device, so it falls to the over-reading below, which refuses it for a folder on
      // that drive's root.
      if (/^[A-Za-z]:[\\/]/.test(tail)) {
        asWritten = tail;
      } else if (/^UNC[\\/]/i.test(tail)) {
        asWritten = `\\\\${tail.slice(4)}`;
      }
      if (asWritten !== undefined && committedRelativePath(ws, asWritten) !== undefined) {
        return asWritten;
      }
    }
    const kept: string[] = [];
    for (const name of tail.split(/[\\/]/)) {
      if (name === "..") {
        kept.pop();
      } else if (name !== "." && name !== "") {
        kept.push(name);
      }
    }
    const head = dropTrailingSpacesOrDots(kept[0] ?? "", true);
    if (/^[A-Za-z]:$/.test(head)) {
      normalized = win32OverRead(`${head}\\`, kept.slice(1));
    } else if (/^UNC$/i.test(head) && kept.length >= 3) {
      normalized = win32OverRead(`\\\\${kept[1]}\\${kept[2]}\\`, kept.slice(3));
    } else {
      return null;
    }
  } else {
    resolved = path.win32.resolve(ws, value);
    normalized = win32OverReadResolved(resolved);
  }
  // The folder is compared both as spelled and over-read the same way, so a folder opened through
  // an `X$` share or with a dotted server or share name meets the value's over-read on equal terms.
  const folder = path.win32.resolve(ws);
  const folders = [folder, win32OverReadResolved(folder)];
  if (folders.some((f) => committedRelativePath(f, normalized) !== undefined)) {
    return null;
  }
  // A value Win32 reads as spelled and that differs from the folder as spelled only by a case
  // outside A-Z is left to the caller's file-system probe (escapesUnderCaseVariant), which compares
  // with the folder as spelled only; a case variant of the over-read folder alone is refused.
  if (normalized === resolved && nonAsciiCaseVariant(folder, normalized, true) !== undefined) {
    return undefined;
  }
  return folders.some((f) => nonAsciiCaseVariant(f, normalized, true) !== undefined) ? null : undefined;
}

/** `root` and `names`, a Win32 path split at its root, read as {@link win32Alias} over-reads it: a
 *  UNC root's server and share names and every name lose an NTFS stream suffix and their trailing
 *  dots and spaces, and a share named as a drive letter and `$`, on any server, is read as that
 *  drive. Spelling only, with no I/O. */
function win32OverRead(root: string, names: string[]): string {
  let head = root;
  const unc = /^\\\\([^\\]+)\\([^\\]+)\\$/.exec(root);
  if (unc !== null) {
    const share = withoutWin32Ending(unc[2]);
    head = /^[A-Za-z]\$$/.test(share) ? `${share[0]}:\\` : `\\\\${withoutWin32Ending(unc[1])}\\${share}\\`;
  }
  return head + names.map(withoutWin32Ending).join("\\");
}

/** {@link win32OverRead} of `resolved`, an absolute Win32 path from `path.win32.resolve`. */
function win32OverReadResolved(resolved: string): string {
  const root = path.win32.parse(resolved).root;
  return win32OverRead(root, resolved.slice(root.length).split("\\"));
}

/** `name` without an NTFS stream suffix from its first colon, then without its trailing dots and
 *  spaces, or `name` itself where that leaves nothing. In linear time. */
function withoutWin32Ending(name: string): string {
  const colon = name.indexOf(":");
  return dropTrailingSpacesOrDots(colon < 0 ? name : name.slice(0, colon), true) || name;
}

/**
 * {@link escapesByLink} for a value spelled outside `ws` only because a folder name on it differs
 * from the workspace's by a case outside A-Z (BACKLOG #5832). NTFS folds some such differences and
 * not others, so the file system is asked: the real path of the folder the value names at the
 * workspace's depth. When that is the workspace folder, by real path or, where the real path keeps
 * the spelling's case (the fallback realpath() takes on some volumes), by device and file id, the
 * value is the workspace spelled another way, and it is checked as the same path spelled from the
 * workspace, links included; before this, the ASCII fold read it as outside and skipped the check.
 * When it is another folder, the value is the operator's own and is not checked, a `..` in it
 * included. A path that cannot be read refuses. A value outside under every case fold makes no
 * file-system call; nor does one when `win32` is false, which reads paths exactly. Open limit:
 * `win32` selects the variant probe and the name checks only; the real-path compares and the
 * recursive containment read the host's path module, so the flag pins no Windows reading on a
 * POSIX host.
 */
function escapesUnderCaseVariant(ws: string, value: string, win32: boolean): boolean {
  const root = path.resolve(ws);
  const variant = nonAsciiCaseVariant(root, path.resolve(root, value), win32);
  if (variant === undefined) {
    return false;
  }
  const realRoot = realpathOfNearestExisting(root);
  const realHead = realpathOfNearestExisting(variant.head);
  if (realRoot === undefined || realHead === undefined) {
    return true;
  }
  if (!isSamePath(realRoot, realHead)) {
    const same = sameFileIdentity(root, variant.head);
    if (same === undefined) {
      return true;
    }
    if (!same) {
      return false;
    }
  }
  // The workspace, spelled another way. A `..` is checked on the value as written, since the path
  // rebuilt below has it collapsed.
  const rebuilt = path.join(root, ...variant.rest);
  return climbs(value, win32) || escapesAsSpelled(ws, rebuilt, win32, committedRelativePath(ws, rebuilt));
}

/**
 * The refusal a writer shows when {@link escapesByLink} holds. It names the setting, never the value
 * or the link's target (docs/REVIEW-STANDARDS.md R12). Its first remedy works for every writer. The
 * second, an absolute path in user settings, which {@link escapesByLink} does not check except for
 * the Windows device paths and aliases of the workspace folder it names, is named
 * with the two writers that decline one: the New Route wizard writes only inside the workspace
 * folder, and version-control setup commits no hook for a folder outside it. It also says to remove
 * the workspace value, since a value the workspace sets inside the folder wins over the user's. `fallback` names the
 * file checked in place of a blank value, which the CLI opens then (cli.ts `pathSettingLinkEscape`).
 */
export function linkEscapeRefusal(key: PathSettingKey, fallback?: string): string {
  const subject =
    fallback === undefined
      ? `messagefoundry.${key} names a path`
      : `messagefoundry.${key} is blank, so the CLI opens ${fallback}, a path`;
  return `MessageFoundry: nothing was written or started. ${linkEscapeCause(subject)}`;
}

/** What {@link linkEscapeRefusal} and {@link readerLinkEscapeNotice} share: the cause and the remedy. */
function linkEscapeCause(subject: string): string {
  return (
    `${subject} inside the workspace folder, or a Windows device path or alias of it, that may ` +
    "lead out of it, or that Windows may open as another name or a device. At least one of these holds: " +
    "a symbolic link or junction on the path leads out, the path climbs with '..', a folder or file name " +
    "on it is a Windows device name such as nul or com1, a folder or file name on it " +
    "ends in a dot or a space or holds a colon, or its real path cannot be read. A Windows device path, " +
    "or a spelling Windows may open as the workspace folder, is refused too: spell such a path with its " +
    "drive letter or share and the folder's own name. Remove the link, the " +
    "'..' or the colon, rename the folder or file, correct the setting value, or make the workspace " +
    "folder readable, so the path is a plain " +
    "folder or file inside the workspace folder. Commands other than New Route and the commit hook " +
    "also take the target of a link, named with an absolute path in user settings, once any value " +
    "for the setting in workspace settings is removed, since a workspace value wins over a user value."
  );
}

/** The notice a READER that hands the setting to the CLI gives when cli.ts `readerPathEscapesByLink`
 *  refuses it: the cause {@link linkEscapeRefusal} names, and `skipped`, what the reader did not do. */
export function readerLinkEscapeNotice(key: PathSettingKey, skipped: string): string {
  return `${skipped} ${linkEscapeCause(`messagefoundry.${key} names a path`)}`;
}

/** The scopes of a setting that {@link containedPathSetting} reads: VS Code's `inspect()` answer.
 *  A folder value is not read: these settings are read with no resource, so `get` ignores it too. */
export interface PathSettingScopes {
  readonly defaultValue?: unknown;
  readonly globalValue?: unknown;
  readonly workspaceValue?: unknown;
}

/**
 * The value a workspace-relative path setting (`messagefoundry.configDir`, `serviceConfig`,
 * `messageSetsDir`) takes, contained to the workspace folder (BACKLOG #5404).
 *
 * A value the workspace's own settings set, which a repository's `.vscode/settings.json` or
 * `.code-workspace` file can, counts only when, as spelled, it is the workspace folder `ws` or lies
 * inside it. One that is absolute elsewhere, climbs out by `..`, is not text, or is set with no
 * folder open, is dropped for the next scope down, as VS Code drops a restricted setting in
 * Restricted Mode: the user's own value, else the manifest default, else `fallback`. That holds in a
 * trusted window too, because trust is granted to run the folder's code, not to let its settings
 * point the extension at files outside it. A file elsewhere is named in user settings. `ws` is the
 * first workspace folder, the one every CLI call runs in, so in a multi-root workspace a value
 * naming another of its folders is dropped too: the fail-closed reading.
 *
 * A user-set value is the operator's own choice and is returned as written when it is text. One that
 * is not text is dropped too, for the default, so no caller hands a number or an object to
 * `node:path`, which throws on one. No answer at all (`seen` undefined) gives `fallback`, so an
 * unread scope is never taken as permission. The answer also names the scope the value came from
 * and which scope's value, if any, was dropped, so a caller never re-derives either from the raw
 * scopes. A command that writes or launches under the setting refuses a dropped value rather than
 * act on the one used in its place, and shows {@link writerRefusal} (cli.ts `writerPathSetting`).
 *
 * Open limit: this compares spellings only, with no file-system call, because every CLI call reads
 * these settings. It does not catch at least a link or junction inside the folder that leads out of
 * it, a Windows name ending in a dot or a space, a Windows name holding a colon, or a Windows
 * device name. A writer that needs those checks makes them itself
 * ({@link escapesByLink}, {@link resolveInsideWorkspace}, securityConfigTarget).
 */
export function containedPathSetting(
  seen: PathSettingScopes | undefined,
  ws: string | undefined,
  fallback: string,
): ContainedPathSetting {
  if (seen === undefined) {
    return { value: fallback, source: "default", dropped: false };
  }
  const v = seen.workspaceValue;
  if (typeof v === "string" && ws && isWithin(path.resolve(ws), path.resolve(ws, v))) {
    return { value: v, source: "workspace", dropped: false };
  }
  const u = seen.globalValue;
  if (typeof u === "string") {
    return { value: u, source: "user", dropped: v !== undefined ? "workspace" : false };
  }
  // A workspace drop is named first: it is the value the operator is most likely to be reading.
  const dropped = v !== undefined ? "workspace" : u !== undefined ? "user" : false;
  const value = typeof seen.defaultValue === "string" ? seen.defaultValue : fallback;
  return { value, source: "default", dropped };
}

/** The scope whose value {@link containedPathSetting} dropped: a workspace value that is not inside
 *  the folder (or set with no folder open), or a user value that is not text. */
export type DroppedScope = "workspace" | "user";

/** {@link containedPathSetting}'s answer: the value, the scope it came from, and which scope's value
 *  was dropped on the way, if any. */
export interface ContainedPathSetting {
  readonly value: string;
  readonly source: "workspace" | "user" | "default";
  readonly dropped: DroppedScope | false;
}

/** Why `messagefoundry.<key>` was dropped, as both notices below say it. It names the setting and
 *  the scope it was written in, never the value (docs/REVIEW-STANDARDS.md R12). */
function droppedWhy(key: string, dropped: DroppedScope): string {
  return dropped === "workspace"
    ? `messagefoundry.${key}, set in workspace settings, is not a path inside the workspace folder as ` +
        `spelled ${CASE_RULE}, is not text, or no folder is open`
    : `messagefoundry.${key}, set in user settings, is not text`;
}

/** The warning a READER shows once per dropped value: it goes on with the value used in its place,
 *  and so do the other readers, Test Bench Run and Debug, Live Debug and validate-on-save among them.
 *  Writers, and Start and Restart, refuse instead (writerRefusal), for a workspace or a user value. */
export function droppedNotice(key: string, dropped: DroppedScope): string {
  const fix =
    dropped === "workspace"
      ? "until it is removed; a path elsewhere goes in user settings."
      : "until it is corrected.";
  return (
    `${droppedWhy(key, dropped)}, so it is not used. Commands that read settings, at least Test Bench ` +
    "Run and Debug, Live Debug and validate-on-save, go on with the value used in its place. Commands " +
    `that write, and Start and Restart, refuse ${fix}`
  );
}

/**
 * The refusal a command that WRITES or LAUNCHES under a path setting shows instead of acting, when a
 * value the operator wrote was dropped (BACKLOG #5404). A reader may go on with the value used in
 * the dropped one's place; a writer must not, because the operator named a different file or folder,
 * and an alert rule, code set, connection, generated message, reload or engine Start aimed at the
 * substitute lands where nobody chose. A user value does not lift a workspace refusal, so the fix
 * names the workspace value; a path elsewhere goes in user settings once that value is gone.
 */
export function writerRefusal(key: string, dropped: DroppedScope): string {
  const fix =
    dropped === "workspace"
      ? "Correct or remove the workspace value; to use a path elsewhere, remove it and set the path in user settings."
      : "Correct the user value.";
  return `MessageFoundry: ${droppedWhy(key, dropped)}, so nothing was written or started. ${fix}`;
}

/** The log line a background reader writes when it refuses a dropped value rather than act on the
 *  one used in its place (BACKLOG #5404). `skipped` says what did not happen. */
export function droppedSkipped(key: string, dropped: DroppedScope, skipped: string): string {
  return `${droppedWhy(key, dropped)}, so ${skipped}`;
}

