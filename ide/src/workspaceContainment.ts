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

/** The file-system reads the link checks make, as fs.lstatSync and a real-path read make them (the
 *  Security Settings editor passes fs.realpathSync.native; escapesByLink passes this module's
 *  realpath, which falls back to the JS one where the native one fails for a reason other than
 *  absence): each throws an error carrying `code` for a path it cannot read. `fileId`, a file's device
 *  and file id as text, as fs.statSync reads them, places a case-variant spelling of the workspace
 *  where its real path keeps the spelling's case, and a user-set path spelled outside the workspace
 *  that reaches it by another spelling; without it both are refused. It throws, as statSync does,
 *  for a path it cannot read, and with code {@link NO_FILE_ID} for an entry that has no file id. */
export interface LinkFs {
  lstat(p: string): { isSymbolicLink(): boolean };
  realpath(p: string): string;
  fileId?(p: string): string;
}

/** The error code {@link LinkFs.fileId} throws for an entry whose file system reports no file id. */
export const NO_FILE_ID = "ENOFILEID";

/** {@link LinkFs.fileId} as the editor and escapesByLink read it: `p`'s device and file id from fs.statSync, which
 *  follows links. A file id of 0, which a file system that keeps none can report for every entry,
 *  throws {@link NO_FILE_ID} rather than match another entry's. */
export function securityFileId(p: string): string {
  const st = fs.statSync(p, { bigint: true });
  if (st.ino === 0n) {
    throw Object.assign(new Error("no file id"), { code: NO_FILE_ID });
  }
  return `${st.dev}:${st.ino}`;
}

/** Whether `e` says only that the path does not exist, the one lstat error the check passes over. */
export function missing(e: unknown): boolean {
  const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : undefined;
  return code === "ENOENT" || code === "ENOTDIR";
}

/** `p`'s root (drive, UNC share or `/`) and the segments below it, as `p` spells them, or undefined
 *  for a spelling the root does not split, at least a `\\?\` or `\\.\` prefix before a drive. A
 *  one-component prefixed spelling (`\\.\x.toml`) is parsed whole as the root, with no segments. */
export function rootAndSegments(p: string): { readonly head: string; readonly segments: readonly string[] } | undefined {
  const head = path.parse(p).root;
  const segments = segmentsBelow(head, p);
  return segments === undefined ? undefined : { head, segments };
}

/** The path `head` and the first `n` of `segments` spell. */
function prefixOf(head: string, segments: readonly string[], n: number): string {
  return path.join(head, ...segments.slice(0, n));
}

/**
 * Where `target`, spelled outside the workspace folder `root`, reaches that folder by another
 * spelling (BACKLOG #5411, #8237 item 16): the segments below the workspace folder of the first
 * folder on `target`, shallowest first and the drive or share root included, that is inside it,
 * followed by the segments of `target` below that folder; and whether it was placed by file id
 * (`byId`) rather than by real path. A folder is inside when its real path is inside the folder's,
 * which was measured to place a junction and a directory symbolic link onto the folder or one below
 * it (a subst drive is UNMEASURED), or when a folder on its real path has the workspace folder's
 * {@link LinkFs.fileId}, which was measured to place a UNC loopback admin share: Node keeps a UNC spelling's server and share, so the real path
 * of `\\localhost\C$\ws` is that spelling and not `C:\ws`, while the device and file id are the same
 * (measured 2026-11-27 on Windows 11 with standalone Node v24.20.0, not the editor's Electron
 * runtime, through `\\localhost\D$` and `\\127.0.0.1\D$`). An entry with no file id ({@link NO_FILE_ID}), the workspace folder's own
 * included, is placed by real path only, so where the workspace folder, or a folder on an alias's
 * real path, has none, a UNC alias of it is not placed (an open limit below). False when no folder on `target` is inside, the walk
 * stopping at the first that does not exist; undefined when the workspace folder cannot be read,
 * a folder on `target` is a dangling link, any other read fails, a spelling cannot be split into
 * its folders ({@link rootAndSegments}), or there is no `fileId`.
 *
 * Open limit: a real path follows every link at once, so an alias whose target passes through a
 * link the repository holds, at any depth, is placed where that link leads, not in the workspace
 * folder, and the repository's link is not checked: an alias onto `ws\linked` or onto
 * `ws\linked\deeper`, where `ws\linked` is the repository's link (measured). Only a walk that
 * follows each link one hop at a time would see it pass through the folder.
 */
export function reachesWorkspace(
  root: string,
  target: string,
  fsx: LinkFs,
): { readonly rest: string[]; readonly byId: boolean } | false | undefined {
  if (fsx.fileId === undefined) {
    return undefined;
  }
  // Each id read once: consecutive folders on a path share their real path's ancestors.
  const ids = new Map<string, string | undefined>();
  const idOf = (p: string): string | undefined => {
    if (!ids.has(p)) {
      try {
        ids.set(p, fsx.fileId?.(p));
      } catch (e) {
        if (typeof e !== "object" || e === null || (e as { code?: unknown }).code !== NO_FILE_ID) {
          throw e;
        }
        ids.set(p, undefined);
      }
    }
    return ids.get(p);
  };
  let realRoot: string;
  let rootId: string | undefined;
  try {
    realRoot = fsx.realpath(root);
    rootId = idOf(root);
  } catch {
    return undefined;
  }
  const spelled = rootAndSegments(target);
  if (spelled === undefined) {
    return undefined;
  }
  for (let i = 0; i <= spelled.segments.length; i++) {
    const prefix = prefixOf(spelled.head, spelled.segments, i);
    const tail = spelled.segments.slice(i);
    let real: string;
    try {
      real = fsx.realpath(prefix);
    } catch (e) {
      if (!missing(e)) {
        return undefined;
      }
      try {
        fsx.lstat(prefix);
        return undefined; // the entry exists but its target does not: a dangling link
      } catch (e2) {
        return missing(e2) ? false : undefined;
      }
    }
    const below = segmentsBelow(realRoot, real);
    if (below !== undefined) {
      return { rest: [...below, ...tail], byId: false };
    }
    if (rootId === undefined) {
      continue;
    }
    const onReal = rootAndSegments(real);
    if (onReal === undefined) {
      return undefined;
    }
    for (let j = 0; j <= onReal.segments.length; j++) {
      try {
        if (idOf(prefixOf(onReal.head, onReal.segments, j)) === rootId) {
          return { rest: [...onReal.segments.slice(j), ...tail], byId: true };
        }
      } catch {
        return undefined; // the folders on an existing real path exist, so any error refuses
      }
    }
  }
  return false;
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

/** `name` without its trailing spaces, in linear time. A `/ +$/` replace backtracks quadratically on
 *  a long run of spaces followed by another character, and a path setting is workspace-supplied. */
function dropTrailingSpaces(name: string): string {
  let end = name.length;
  while (end > 0 && name.charCodeAt(end - 1) === 0x20) {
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
    RESERVED_DEVICE_NAMES.has(dropTrailingSpaces(part.split(".")[0]).toUpperCase()),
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
 * manifest default and a relative user value are checked too. Off Windows, a value spelled outside
 * the folder is the operator's own user value, theirs to point anywhere, so it is not checked, and the
 * spelling test runs first, with no I/O, except that a value spelled outside only by a case outside
 * A-Z that a file system may fold is asked whether it names the workspace folder, and if so it is
 * checked (escapesUnderCaseVariant, BACKLOG #5832). On a Windows host, a value spelled outside may
 * still be the workspace folder by another spelling (a Win32 alias), so after those spelling checks
 * it is placed by real location, and a value with a Win32 device prefix is refused
 * (escapesByRealLocation, #8339 item 1). That step only adds refusals: every value the spelling
 * checks refuse is still refused.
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
  // The spelling checks first, unchanged, so every value they refuse is still refused; the real-
  // location check only adds refusals. It reads the host's path module, so it runs on a Windows
  // host only.
  return escapesAsSpelled(ws, value, win32) || (win32 && path.sep === "\\" && escapesByRealLocation(ws, value));
}

/** {@link escapesByLink}'s checks of `value` as spelled: the link check for a value spelled inside
 *  `ws`, and the case-variant probe for one spelled outside it. */
function escapesAsSpelled(ws: string, value: string, win32: boolean): boolean {
  const rel = committedRelativePath(ws, value);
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

/** A Win32 device or NT path prefix, in either separator: `\\?\`, `\\.\` or `\??\`, or one of them
 *  alone with no separator after it (`\\.`, which Node reads as the drive root). */
const WIN32_DEVICE_PREFIX = /^(?:[\\/][\\/][?.]|[\\/]\?\?)(?:[\\/]|$)/;

/** The live file-system reads {@link reachesWorkspace} makes for {@link escapesByLink}. Each reads
 *  `node:fs` when called, not when this module loads. */
const NODE_LINK_FS: LinkFs = {
  lstat: (p) => fs.lstatSync(p),
  realpath: (p) => realpath(p),
  fileId: (p) => securityFileId(p),
};

/**
 * {@link escapesByLink}'s check, on a Windows host, of where `value` really is, for a value the
 * spelling checks passed (BACKLOG #5404, #8339 item 1). True refuses.
 *
 * A value with a device prefix ({@link WIN32_DEVICE_PREFIX}) is refused outright, with no read by
 * this step: where Win32 and Node take such a path is not modelled from its spelling, and
 * path.resolve can read one as inside the folder (`\??\UNC\srv\share\cfg`, for a folder at a drive
 * root) that a Win32 open takes elsewhere. Spelled with its drive letter or share instead, the same
 * path is placed as below.
 *
 * Any other value spelled inside the folder was placed by real path already, by the spelling checks.
 * One spelled outside it is placed by real location: it is first refused, before this step reads
 * anything, when a server, share, folder or file name on it ends in a dot or a space or holds a
 * colon, or a folder or file name on it is a Windows device name, since Node reads such a name as written while a Win32 open may reach
 * another entry. Then {@link reachesWorkspace} reads each folder on it, shallowest first, by real
 * path and by device and file id. When one is the workspace folder or inside it, the value is
 * checked as the same path spelled from the workspace folder, so a link inside the folder that leads
 * out is refused as it is for the plain spelling. When none is, the value names a place outside the
 * folder and is not checked further. When the placement cannot be read, at least for a dangling link
 * on the path, a folder that cannot be read for a reason other than its absence, or a spelling whose
 * folders cannot be split, it is refused.
 *
 * Open limits, at least these. The placement is reachesWorkspace's, with its open limits: an alias
 * whose real path passes through a link the repository holds is placed where that link leads, and
 * where the workspace folder reports no file id, an alias only a file id would place is not placed.
 * Only a junction, a directory symbolic link and a UNC loopback admin share were measured to be
 * placed (reachesWorkspace says where); other aliases, at least an 8.3 short name and a subst or
 * mapped drive, are unmeasured. A non-ASCII case variant of the folder is read twice, by the
 * spelling checks' probe and by this walk. The reads are synchronous, and for a value on a share
 * they reach that share, so an unreachable one holds the extension host while they wait.
 */
function escapesByRealLocation(ws: string, value: string): boolean {
  if (WIN32_DEVICE_PREFIX.test(value)) {
    return true;
  }
  if (committedRelativePath(ws, value) !== undefined) {
    return false;
  }
  const root = path.resolve(ws);
  const target = path.resolve(root, value);
  const spelled = rootAndSegments(target);
  if (spelled === undefined) {
    return true;
  }
  // A UNC root's server and share names may lose a trailing dot or space in a Win32 open too, so
  // they get those checks and the colon check; a device name is mapped in folder and file names only.
  const share = /^[\\/]{2}([^\\/]+)[\\/]([^\\/]+)[\\/]?$/.exec(spelled.head);
  const names = [...(share === null ? [] : [share[1], share[2]]), ...spelled.segments].join("\\");
  const below = spelled.segments.join("\\");
  if (hasTrailingDotOrSpaceName(names, true) || hasColonInName(names, true) || hasReservedDeviceName(below, true)) {
    return true;
  }
  const reached = reachesWorkspace(root, target, NODE_LINK_FS);
  if (reached === undefined) {
    return true;
  }
  return reached !== false && escapesByLink(ws, path.join(root, ...reached.rest), true);
}

/** Whether `value` has a `..` component. A backslash separates components on Windows only; on
 *  POSIX it is part of a name. */
function climbs(value: string, win32: boolean): boolean {
  return value.split(win32 ? /[\\/]/ : /[/]/).includes("..");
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
  return climbs(value, win32) || escapesByLink(ws, path.join(root, ...variant.rest), win32);
}

/**
 * The refusal a writer shows when {@link escapesByLink} holds. It names the setting, never the value
 * or the link's target (docs/REVIEW-STANDARDS.md R12). Its first remedy works for every writer. The
 * second, an absolute path in user settings, which {@link escapesByLink} checks only for where it
 * really is on Windows, is named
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
    `${subject} inside the workspace folder, or on Windows a path that may reach it by another ` +
    "spelling, that may lead out of it, or that Windows may open as another name or a device. At least " +
    "one of these holds: a symbolic link or junction on the path leads out, the path climbs with '..', a " +
    "folder or file name on it is a Windows device name such as nul or com1, it starts with a Windows " +
    "device prefix such as \\\\?\\, \\\\.\\ or \\??\\, a server, share, folder or file name on it " +
    "ends in a dot or a space or holds a colon, or its real path cannot be read. Remove the link, the " +
    "'..' or the colon, rename the folder or file, correct the setting value, or make the workspace " +
    "folder readable, so the path is a plain " +
    "folder or file inside the workspace folder. On Windows, a path elsewhere is refused unless it is " +
    "spelled with no such name or prefix and its real location can be read: spell it with its drive letter " +
    "or share, and make its folders readable. Commands other than New Route and the commit hook " +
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
 * inside it, and, on a Windows host, has no Win32 device prefix ({@link deviceSpelled}). One that is
 * absolute elsewhere, climbs out by `..`, has such a prefix, is not text, or is set with no folder
 * open, is dropped for the next scope down, as VS Code drops a restricted setting in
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
  if (typeof v === "string" && ws && isWithin(path.resolve(ws), path.resolve(ws, v)) && !deviceSpelled(v)) {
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

/** Whether, on a Windows host, `value` starts with a Win32 device prefix ({@link WIN32_DEVICE_PREFIX}).
 *  path.resolve reads `\??\UNC\srv\share\cfg` as inside a folder at a drive root, while a Win32 open
 *  takes it to the share, so {@link containedPathSetting} drops such a workspace value for every
 *  reader, not only the writers' {@link escapesByLink} (#8339 item 1). Spelling only, with no I/O. */
function deviceSpelled(value: string): boolean {
  return path.sep === "\\" && WIN32_DEVICE_PREFIX.test(value);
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
        `spelled ${CASE_RULE}, starts with a Windows device prefix, is not text, or no folder is open`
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

