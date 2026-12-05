// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
// Minimal HTTP client for the local MessageFoundry engine API. The IDE otherwise only shells out to
// the Python CLI; Stage → Promote is the one action that drives the *running* engine over HTTP. Uses
// the Node built-ins (no global `fetch` dependency, no npm deps) — same zero-dep style as cli.ts.
import * as http from "node:http";
import * as https from "node:https";
import type * as tls from "node:tls";

import { serveCommandHint } from "./engineControlModel";
import {
  CAFILE_REFUSED_CODE,
  CAFILE_UNREAD_CODE,
  engineHostKey,
  isRecord,
  isPinRefusalCode,
  isTlsTrustError,
  trustRemedy,
} from "./engineTrustModel";
import type { HostPin } from "./engineTrustModel";
import { SIGN_IN_TIMEOUT_MS } from "./signInSession";

/**
 * What a step-up refusal asked for (403 + `X-Step-Up-Required`). `action` is the
 * `X-Step-Up-Action` the engine named for an action-bound route (ADR 0077, vault BACKLOG #2625),
 * which a re-authentication sends back as `purpose`; `undefined` for a plain session-window
 * step-up. `viaIdp` is `X-Step-Up-Via: idp`: that session steps up at the identity provider, in a
 * browser, so no password re-proof here can satisfy it. The same three headers
 * `messagefoundry/apiclient/client.py` reads.
 */
export interface StepUpSignal {
  action: string | undefined;
  viaIdp: boolean;
}

/** A non-2xx engine response. `status` lets callers branch (a 401 means sign in again). `stepUp`
 *  is set only on a step-up refusal, so a caller can re-prove and retry (see stepUp.ts). */
export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly stepUp?: StepUpSignal,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

/** An action id as the engine names one (`message_export`, `config_reload`). Server text headed for
 *  a request body, so anything else is dropped rather than echoed back. */
const STEP_UP_ACTION_RE = /^[a-z][a-z0-9_]{0,63}$/;

/** Read the step-up signal off a non-2xx response's headers, or `undefined` when it is not one. */
export function stepUpSignalOf(
  status: number,
  headers: http.IncomingHttpHeaders,
): StepUpSignal | undefined {
  const one = (name: string): string | undefined => {
    const value = headers[name];
    return Array.isArray(value) ? value[0] : value;
  };
  const required = one("x-step-up-required") !== undefined;
  const viaIdp = one("x-step-up-via") === "idp";
  if (status !== 403 || (!required && !viaIdp)) {
    return undefined;
  }
  const action = one("x-step-up-action");
  return {
    action: action !== undefined && STEP_UP_ACTION_RE.test(action) ? action : undefined,
    viaIdp,
  };
}

/** Our own code for a request the engine accepted but never answered (see {@link GET_TIMEOUT_MS}).
 *  Distinct from Node's `ETIMEDOUT` (the TCP connect itself timing out) — "hung" and "unroutable" are
 *  different faults with different fixes, and the status bar names them differently. */
export const TIMEOUT_CODE = "MF_TIMEOUT";

/**
 * A transport-layer failure: no HTTP response at all. `code` carries Node's `ErrnoException.code`
 * (`ECONNREFUSED` / `ENOTFOUND` / `ECONNRESET` / `EPROTO` / `ETIMEDOUT` / a TLS `ERR_TLS_*`), or
 * {@link TIMEOUT_CODE} when our own read timeout fired.
 *
 * It exists so a caller can tell "nothing is listening" from "the name doesn't resolve" from "the
 * engine is hung" from "you spoke http to an https port" — every one of which used to arrive as the
 * same bare Error and rendered as one undifferentiated "unreachable". The message text is unchanged
 * from what the plain Error carried, so existing callers that only show `e.message` are unaffected.
 */
export class NetworkError extends Error {
  constructor(
    message: string,
    readonly code?: string,
  ) {
    super(message);
    this.name = "NetworkError";
  }
}

/**
 * A request that failed verification after which the trust anchor for its engine changed, and that
 * was not resent (a POST; see {@link withRenewalRetry}). The anchor changes because the engine renewed
 * its certificate or because a refresh registered a different `caFile`; in the second case the new
 * anchor is not known to verify, so the message promises nothing beyond "worth one retry". Whether
 * the engine received the failed request is not known, so it asks the user to check before repeating
 * an action. It keeps the TLS `code`, so a caller classifying by code still reads a trust failure.
 */
export class CertificateChangedError extends NetworkError {
  constructor(baseUrl: string, code?: string) {
    super(
      `the trusted certificate for the engine at ${baseUrl} changed while this request was in ` +
        `flight, and the request was not sent again. Retry it; for an action, first check whether ` +
        `it took effect. If the retry fails the same way, its error names what to fix.`,
      code,
    );
    this.name = "CertificateChangedError";
  }
}

/**
 * The negotiated TLS floor for every https request this client makes.
 *
 * State the defect precisely, because the overstated version is wrong: Node has defaulted
 * `tls.DEFAULT_MIN_VERSION` to TLSv1.2 since Node 12, so this client was NOT negotiating TLS 1.0. What
 * it was doing is INHERITING a process-wide mutable default. `NODE_OPTIONS=--tls-min-v1.0` in the
 * environment VS Code is launched from lowers that default for the whole process, and every request
 * here silently followed it down — a security property of a credential-bearing client should not be
 * settable by an environment variable it never reads. Pinning it per-request costs nothing (it names
 * the value that was already in force) and removes the override.
 */
export const TLS_MIN_VERSION = "TLSv1.2";

/**
 * The TLS 1.2 suites every https request here offers, in preference order (BACKLOG #300).
 *
 * A COPY of `APPROVED_TLS12_SUITES` in the engine's `messagefoundry/config/tls_policy.py`, which is
 * the source of record. The engine's API listener offers exactly these as its TLS 1.2 suites, which
 * it negotiates only at `[api].tls_min_version = "1.2"` (the default is 1.3, BACKLOG #8725), so this
 * client and the engine it talks to agree by construction. `tests/test_tls_default_suites.py` in the Python
 * suite reads this array and pins it to the engine's tuple, order included, so the two cannot drift.
 *
 * Owner ruling R4 of 2026-09-26 (BACKLOG #2042) took the three AES-128-GCM suites out, here and in
 * the engine. Measured with this list: a TLS 1.2 server offering only
 * `ECDHE-ECDSA-AES128-GCM-SHA256` is refused, and the unpinned control completed against it. That
 * held on Node 22.17.1 / OpenSSL 3.0.16 and on VS Code's own runtime, Electron 42.10.0.
 *
 * Whether the runtime offers all five is its own property: this pins names, and a TLS library that
 * lacks a suite drops it. None of the five is AES-128.
 */
export const TLS_12_SUITES: readonly string[] = [
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-CHACHA20-POLY1305",
  "ECDHE-RSA-CHACHA20-POLY1305",
  "DHE-RSA-AES256-GCM-SHA384",
];

/**
 * The TLS 1.3 suites named in the same `ciphers` string (ruling R4). A COPY of `APPROVED_TLS13_SUITES`
 * in `messagefoundry/config/tls_policy.py`, pinned to it by the same Python test.
 *
 * **Whether they take effect depends on where the extension host runs.** Measured with this list
 * against a TLS 1.3 server offering only `TLS_AES_128_GCM_SHA256`:
 *
 * - plain Node 22.17.1 / OpenSSL 3.0.16 REFUSES it, where the TLS 1.2 names alone completed. A
 *   remote extension host (Remote-SSH, WSL, dev containers) runs on plain Node.
 * - VS Code's desktop runtime, Electron 42.10.0 (BoringSSL), still COMPLETES on it. BoringSSL ignores
 *   TLS 1.3 names in `ciphers`, so on the desktop the IDE keeps offering that suite. It is a gap of
 *   the same kind as the engine's on CPython 3.14 (`narrow_tls13_suites` in `tls_policy.py`). R4
 *   named only that one. An owner ruling of 2026-10-08 (BACKLOG #2108) extends R4 to this one. So
 *   it too is a recorded gap, not an override, and no code here changes for it. ADR 0188's amendment
 *   of 2026-10-10 records it.
 *
 * Against a stock TLS 1.3 server, which is what a 3.14 engine is, the handshake completes with
 * these names present on both runtimes, so naming them refuses nothing a stock engine speaks.
 */
export const TLS_13_SUITES: readonly string[] = [
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
];

/** Both suite lists as the one OpenSSL cipher string Node's `ciphers` option takes. */
export const TLS_CIPHERS = TLS_12_SUITES.concat(TLS_13_SUITES).join(":");

/**
 * What {@link tlsOptions} returns. `https.request` hands its options to `tls.connect`, which reads
 * `minDHSize`, but `@types/node` does not list that field on `https.RequestOptions`.
 */
export type EngineTlsOptions = https.RequestOptions & Pick<tls.ConnectionOptions, "minDHSize">;

/**
 * Extra trust anchors, keyed by `host:port` (see {@link engineHostKey}) — BACKLOG #1695.
 *
 * Module-level because a trust anchor is a property of a SERVER, not of one request: every caller
 * in this extension reaching a given engine needs the same one, and threading a `ca` argument
 * through `postJson`/`getJson` and their eight call sites would let one of them be forgotten.
 * Populated by `engineTrust.ts` from what the engine itself reports and from `caFile` pins. A host
 * with no anchor verifies against Node's default CA set alone, unless an https `caFile` claims it:
 * then the request is refused until the file is read, or for good while the value is refused
 * ({@link pinRefusal}).
 */
const trustAnchors = new Map<string, string>();

/** Register (or, with `undefined`, drop) the PEM to verify `url`'s engine with. */
export function setEngineTrustAnchor(url: string, pem: string | undefined): void {
  const key = engineHostKey(url);
  if (key === undefined) {
    return;
  }
  if (pem === undefined) {
    trustAnchors.delete(key);
  } else {
    trustAnchors.set(key, pem);
  }
}

/** Drop every registered anchor. `engineTrust.ts` calls this before each refresh, so a target the user
 *  edits away from does not leave its certificate registered for the life of the window. */
export function clearEngineTrustAnchors(): void {
  trustAnchors.clear();
}

/**
 * Every `host:port` an https `caFile` claims in the settings as they are NOW, accepted or refused,
 * whether or not its file has been read. Such a host must never be verified against Node's default
 * roots: a request to one with no anchor registered is refused before it is sent ({@link pinRefusal}).
 * The value says whether an accepted pin names the host or only a refused value claims it.
 *
 * Kept apart from {@link trustAnchors} because the two change at different times. This map follows the
 * setting the moment it changes (`engineTrust.ts` publishes it synchronously, at activation and on
 * every settings change), while an anchor arrives only once its file is read, which on a slow share
 * may take a whole refresh or longer. Only `engineTrust.ts` writes either.
 */
let pinnedHosts: ReadonlyMap<string, HostPin> = new Map();

/** Replace the pinned `host:port` keys and what pins each ({@link pinnedHosts}). */
export function setPinnedEngineHosts(hosts: Iterable<readonly [string, HostPin]>): void {
  pinnedHosts = new Map(hosts);
}

/**
 * Capture the registered anchors and the pinned hosts, and return a function that puts exactly that
 * state back. For a test that registers its own: in the Extension Host leg `engineTrust.ts` keeps its
 * own record of what it registered, and clearing the client's state behind its back would leave the
 * two out of step.
 */
export function snapshotEngineTrustAnchors(): () => void {
  const saved = new Map(trustAnchors);
  const savedPins = pinnedHosts;
  return () => {
    trustAnchors.clear();
    for (const [key, pem] of saved) {
      trustAnchors.set(key, pem);
    }
    pinnedHosts = savedPins;
  };
}

/**
 * The error a request to `url` fails with WITHOUT being sent, or `undefined` when it may be sent.
 *
 * Refused: an https URL whose `host:port` an https `caFile` claims ({@link pinnedHosts}) and that has
 * no anchor registered. With no `ca`, Node verifies against its default roots, so a publicly signed
 * certificate for that host would pass, which is what pinning it excludes.
 *   * An accepted pin whose file is not read yet fails with {@link CAFILE_UNREAD_CODE}, a trust
 *     failure, so {@link withRenewalRetry} hands it to the failure handler, which reads the file; the
 *     request, a POST included since it was never sent, then runs once more with the anchor.
 *   * A host only a refused `caFile` claims fails with {@link CAFILE_REFUSED_CODE}, whose text names
 *     the reason. There is no file to read, so the handler registers nothing and the request fails,
 *     unless the caFile was corrected since: then the handler reads the corrected file and the
 *     request runs once more with it, as above.
 * Every other URL is unaffected: an unpinned host keeps the default roots, and the loopback engine
 * keeps the certificate `messagefoundry.serviceConfig` names.
 */
export function pinRefusal(url: URL): NetworkError | undefined {
  if (url.protocol !== "https:") {
    return undefined;
  }
  const key = engineHostKey(url.href);
  const host = key === undefined ? undefined : pinnedHosts.get(key);
  if (key === undefined || host === undefined || trustAnchors.has(key)) {
    return undefined;
  }
  const [code, reason] =
    host.kind === "refused" ? [CAFILE_REFUSED_CODE, host.reason] : [CAFILE_UNREAD_CODE, undefined];
  return new NetworkError(trustRemedy(code, url.origin, reason) ?? "", code);
}

/** The anchor registered for `url`'s engine, if any. The ONE lookup: {@link tlsOptions} and
 *  {@link withRenewalRetry} must agree on which anchor a request carried. */
function anchorFor(url: string): string | undefined {
  const key = engineHostKey(url);
  return key === undefined ? undefined : trustAnchors.get(key);
}

/**
 * Called when a request to `url` failed certificate verification while `usedCa` (the anchor that
 * request carried, or `undefined`) was registered. Resolves true when a DIFFERENT anchor is now
 * registered for that engine, so the request is worth one more attempt.
 */
export type TrustFailureHandler = (url: string, usedCa: string | undefined) => Promise<boolean>;

let trustFailureHandler: TrustFailureHandler | undefined;

/**
 * Install (or, with `undefined`, remove) the handler {@link withRenewalRetry} consults, and return
 * the one it replaces so a caller (a test) can put it back.
 *
 * A hook rather than an import because `engineTrust.ts` already imports this module, and re-reading
 * a certificate is file and subprocess work that does not belong in the HTTP client.
 */
export function setTrustFailureHandler(
  handler: TrustFailureHandler | undefined,
): TrustFailureHandler | undefined {
  const previous = trustFailureHandler;
  trustFailureHandler = handler;
  return previous;
}

/**
 * Run `attempt`. If it failed verification, tell the trust handler, and when `retry` is set and the
 * handler registered a new anchor for that engine, run it ONCE more (BACKLOG #1695, residual c).
 *
 * The engine renews its generated certificate at startup, into the same file. The anchor this client
 * holds was read earlier, so after an engine restart every request failed verification until the
 * window was reloaded or a setting changed. The engine's own Python client follows a renewal the
 * same way: re-read the pin on the first verification failure, retry only if it changed.
 *
 * ONLY A GET RETRIES, apart from a request {@link pinRefusal} refused, which was never sent. Whether
 * Node can flush a request's bytes before its JS-side verification destroys the socket has not been
 * measured, and a POST here can be a reload or a dual-control approval, where a duplicate is costly. A POST still reports the failure, so the anchor is
 * followed and the NEXT request succeeds; when it was followed, the POST rejects with a
 * {@link CertificateChangedError} saying a retry will work, not the trust error's remedy, which would
 * send the user to a configuration that is not at fault. Verification is never relaxed for the retry.
 *
 * The handler may also answer false while starting background work (a refresh for a loopback engine
 * with no anchor yet, or the rest of a `caFile` read this request could not wait for); then the
 * request fails with the ordinary trust error and a later one picks the certificate up.
 * `engineTrust.ts`'s `followCertificateChange` says when.
 */
async function withRenewalRetry<T>(
  baseUrl: string,
  attempt: () => Promise<T>,
  retry: boolean,
): Promise<T> {
  const usedCa = anchorFor(baseUrl);
  try {
    return await attempt();
  } catch (err) {
    const handler = trustFailureHandler;
    if (!(err instanceof NetworkError) || !isTlsTrustError(err.code) || handler === undefined) {
      throw err;
    }
    let followed = false;
    try {
      followed = await handler(baseUrl, usedCa);
    } catch {
      // Best-effort: the request's own trust error is the useful outcome to report.
    }
    if (!followed) {
      throw err;
    }
    // A request pinRefusal refused was never sent, so resending it cannot duplicate it, POST or not.
    // That includes a refused caFile corrected since: the handler reads the corrected file.
    if (!retry && !isPinRefusalCode(err.code)) {
      // The trust error's own text sends the user to fix `serviceConfig` or a `caFile`, which is wrong
      // here: the configuration is fine, the engine's certificate moved, and it is already followed.
      throw new CertificateChangedError(baseUrl, err.code);
    }
    return attempt();
  }
}

/**
 * TLS options for `url`, empty for plain http (the loopback cleartext flow, where there is no
 * handshake to constrain and `assertTargetAllowed` separately refuses cleartext off-box).
 *
 * `ca`, when this engine has a registered anchor, is what lets the client verify the self-signed
 * certificate the engine mints on first run. It REPLACES Node's default bundle for that request,
 * which is safe here precisely because the anchor is the certificate that engine presents — and it
 * is why `rejectUnauthorized` is never touched. Verification stays on in every posture; the only
 * thing that changes is which anchors it may succeed against.
 *
 * The TLS 1.2 suites are pinned to {@link TLS_CIPHERS} (BACKLOG #300). This comment used to record
 * the opposite decision: no cipher list, so the client could track Node's upstream default and never
 * refuse a handshake a correctly configured proxy would complete. Two things changed. The engine now
 * serves exactly these suites by default, so pinning them refuses nothing a stock engine speaks. And
 * Node's default still offers the CBC-SHA2 suites the engine's allow-list excludes, so an unpinned
 * client kept offering them to the engine. The cost that argument named is real
 * and now paid on purpose: a TLS terminator in front of the engine that speaks only CBC suites will
 * fail the handshake, and the fix is on that terminator. The list names TLS 1.3 suites too, which
 * take effect on plain Node and not under the desktop's Electron; {@link TLS_13_SUITES} says more.
 *
 * `minDHSize` is 2048 (BACKLOG #300), where Node's default is 1024. It bounds the group the one DHE
 * suite in {@link TLS_12_SUITES} may run over, rather than dropping that suite (owner ruling of
 * 2026-10-27). What it guards against is a server that negotiates that suite, such as a TLS
 * terminator in front of the engine. OpenSSL 3.2 and later already refuse a group under 2048 bits
 * at their default security level. The option holds the floor where that level is lower: by
 * default before 3.2, or where a system OpenSSL configuration lowers it.
 * `test/suite/engine-client-dh.test.ts` lowers the level and shows the option refusing.
 *
 * Node checks it on each full handshake. Its https agent does not key its socket pool or session
 * cache on it, so a socket another caller opened to the same engine without it could be reused;
 * every request this client builds carries it. VS Code's desktop runtime, Electron with BoringSSL,
 * is taken to negotiate no DHE suite, so there the option has nothing to act on. The value is a
 * literal so the crypto inventory's token carries it.
 */
export function tlsOptions(url: URL): EngineTlsOptions {
  if (url.protocol !== "https:") {
    return {};
  }
  // engineHostKey on BOTH sides of the Map (via anchorFor). Spelling the normalization inline here
  // would let a later change to one side make every lookup silently miss.
  const ca = anchorFor(url.href);
  const base: EngineTlsOptions = {
    minVersion: TLS_MIN_VERSION,
    ciphers: TLS_CIPHERS,
    minDHSize: 2048,
  };
  return ca === undefined ? base : { ...base, ca };
}

/** Fold a Node request error into a {@link NetworkError}, preserving its errno. Shared by GET/POST so
 *  the two paths cannot drift (they had duplicate, subtly different branches before). */
function networkError(err: NodeJS.ErrnoException, baseUrl: string): NetworkError {
  // A certificate we cannot verify is NOT "not reachable": something answered, and telling the user
  // to start an engine that is already running is the failure BACKLOG #1695 records. Tested first
  // because it must never fall into the bucket below.
  const remedy = trustRemedy(err.code, baseUrl);
  if (remedy !== undefined) {
    return new NetworkError(remedy, err.code);
  }
  if (err.code === "ECONNREFUSED" || err.code === "ECONNRESET" || err.code === "ENOTFOUND") {
    return new NetworkError(
      `engine not reachable at ${baseUrl} — if it runs on this machine, start it (the status pill, or ${serveCommandHint()}).`,
      err.code,
    );
  }
  return new NetworkError(`engine request failed: ${err.message}`, err.code);
}

/**
 * POST `body` as JSON to `<baseUrl><path>` and parse the JSON response.
 *
 * Pass `token` to send `Authorization: Bearer <token>` (the engine requires authentication). Throws
 * an {@link HttpError} (carrying the status) on any non-2xx response — surfacing FastAPI's
 * `{"detail": ...}` when present — and a plain Error when the engine is unreachable, so a caller's
 * try/catch shows a useful message and can special-case 401/403.
 *
 * A route dual control can hold answers 202 instead of running the action, so call such a route
 * through {@link postApprovable}. Here a 202 rejects with a {@link HeldError} rather than decoding as
 * `T`: a caller that does not handle a hold must not read one as success (BACKLOG #1981).
 *
 * `timeoutMs` (default {@link POST_TIMEOUT_MS}) is a wall-clock deadline on the whole request: one
 * not finished by then fails with a {@link NetworkError} carrying {@link TIMEOUT_CODE}, however
 * slowly the engine or a proxy trickles its reply (BACKLOG #5938).
 */
export function postJson<T>(
  baseUrl: string,
  route: string,
  body: unknown,
  token?: string,
  timeoutMs: number = POST_TIMEOUT_MS,
): Promise<T> {
  const attempt = (): Promise<PostReply> => postReply(baseUrl, route, body, token, timeoutMs);
  return withRenewalRetry(baseUrl, attempt, false).then((reply) => {
    const outcome = classifyApprovable<T>(reply.status, reply.body);
    if (outcome.kind === "held") {
      throw new HeldError(outcome.hold.approvalId);
    }
    return outcome.body;
  });
}

/**
 * The status the engine answers when dual control holds an action instead of running it (ADR 0041
 * D2, ASVS 2.3.5). The engine answers it for nothing else, so the status alone marks a hold, as it
 * does in the Python client (`_HTTP_PENDING_APPROVAL` in `messagefoundry/apiclient/client.py`).
 */
export const HTTP_PENDING_APPROVAL = 202;

/**
 * What the IDE keeps from a hold. The engine's body is `models.py:PendingApprovalResponse`; only its
 * id is ever shown, and it is `undefined` when the body did not carry a usable one.
 */
export interface Hold {
  approvalId: string | undefined;
}

/**
 * The outcome of a route dual control may hold: the finished result, or the hold. A tagged union,
 * so a caller has to check `kind` before it can read a result, and a hold can never be read as one.
 */
export type Approvable<T> = { kind: "done"; body: T } | { kind: "held"; hold: Hold };

/** A hold reached a caller that only handles a finished result. The action has not run. */
export class HeldError extends Error {
  constructor(readonly approvalId: string | undefined) {
    super(`engine held this action for a second approver (${approvalText(approvalId)}); it has not run`);
    this.name = "HeldError";
  }
}

/**
 * Sort a decoded 2xx reply into done or held (BACKLOG #1981).
 *
 * The status decides, not the body, because the status is what the engine varies. So a 202 is a
 * hold even when its body is odd: calling it a failure would invite a retry, and each retry leaves
 * another pending approval whose release runs the action for real.
 */
export function classifyApprovable<T>(status: number, body: unknown): Approvable<T> {
  if (status !== HTTP_PENDING_APPROVAL) {
    return { kind: "done", body: body as T };
  }
  return { kind: "held", hold: { approvalId: approvalIdOf(body) } };
}

/**
 * An approval id as the engine issues it (a uuid4 hex): a short token with nothing to hide in. An
 * id that does not match is dropped rather than cut short, because a cut id matches nothing in the
 * approvals queue, and this server text is headed for a notification.
 */
const APPROVAL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

function approvalIdOf(body: unknown): string | undefined {
  if (!isRecord(body)) {
    return undefined;
  }
  const id = body.approval_id;
  return typeof id === "string" && APPROVAL_ID_RE.test(id) ? id : undefined;
}

/** How a message names a hold's approval: by id, or by saying the engine did not report one. */
export function approvalText(approvalId: string | undefined): string {
  return approvalId === undefined
    ? "the engine did not report an approval id"
    : `approval ${approvalId}`;
}

/**
 * POST to a route dual control may hold, and report whether it ran or was held.
 *
 * Same transport, errors, auth and deadline as {@link postJson}; only the 2xx handling differs. The
 * engine's holdable routes are `/config/reload`, `/dead-letters/replay` and `/connections/{name}/purge`.
 */
export function postApprovable<T>(
  baseUrl: string,
  route: string,
  body: unknown,
  token?: string,
  timeoutMs: number = POST_TIMEOUT_MS,
): Promise<Approvable<T>> {
  return withRenewalRetry(baseUrl, () => postReply(baseUrl, route, body, token, timeoutMs), false).then(
    (reply) => classifyApprovable<T>(reply.status, reply.body),
  );
}

/**
 * Default POST deadline (ms), wall-clock from the request's start (BACKLOG #5938). It is
 * {@link SIGN_IN_TIMEOUT_MS}, which outlasts the engine's default request deadline by the margin
 * that constant states, so the engine's own 503 at that deadline still has time to arrive.
 */
export const POST_TIMEOUT_MS = SIGN_IN_TIMEOUT_MS;

/** A decoded 2xx POST reply. The status is kept so {@link postApprovable} can tell a hold apart. */
interface PostReply {
  status: number;
  body: unknown;
}

function postReply(
  baseUrl: string,
  route: string,
  body: unknown,
  token: string | undefined,
  timeoutMs: number,
): Promise<PostReply> {
  return new Promise<PostReply>((settle, fail) => {
    // The deadline below runs until the promise settles, whatever settles it.
    let deadline: ReturnType<typeof setTimeout> | undefined;
    const resolve = (reply: PostReply): void => {
      clearTimeout(deadline);
      settle(reply);
    };
    const reject = (err: unknown): void => {
      clearTimeout(deadline);
      fail(err);
    };
    let url: URL;
    try {
      // Concatenate (not URL-resolve) so a base URL with a path prefix (e.g. a reverse-proxy
      // mount like https://gw/mf) is preserved — a leading-slash route would otherwise replace it.
      url = new URL(baseUrl.replace(/\/+$/, "") + route);
    } catch {
      reject(new Error(`invalid engine URL: ${baseUrl}`));
      return;
    }
    const refused = pinRefusal(url);
    if (refused !== undefined) {
      reject(refused);
      return;
    }
    const payload = Buffer.from(JSON.stringify(body), "utf8");
    const headers: Record<string, string | number> = {
      "Content-Type": "application/json",
      "Content-Length": payload.byteLength,
    };
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    const transport = url.protocol === "https:" ? https : http;
    const options: EngineTlsOptions = { method: "POST", headers, ...tlsOptions(url) };
    const req = transport.request(url, options, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8").trim();
        const status = res.statusCode ?? 0;
        if (status >= 200 && status < 300) {
          try {
            resolve({ status, body: text ? (JSON.parse(text) as unknown) : {} });
          } catch {
            reject(new Error(`engine returned a non-JSON response (HTTP ${status})`));
          }
          return;
        }
        reject(
          new HttpError(status, httpErrorMessage(status, text), stepUpSignalOf(status, res.headers)),
        );
      });
    });
    // A wall-clock deadline, not `req.setTimeout`: that is an idle timeout, so a reply trickled a
    // byte at a time never tripped it and the request could pend forever (BACKLOG #5938). It also
    // times the connect, which the idle timeout did not. Rejecting here as well as destroying keeps
    // the rejection certain once a response has begun, when the destroy need not reach 'error'.
    deadline = setTimeout(() => {
      const err = new NetworkError(`engine request timed out after ${timeoutMs}ms`, TIMEOUT_CODE);
      reject(err);
      req.destroy(err);
    }, timeoutMs);
    req.on("error", (err: NodeJS.ErrnoException) =>
      reject(err instanceof NetworkError ? err : networkError(err, baseUrl)),
    );
    req.write(payload);
    req.end();
  });
}

/** Default GET timeout (ms). A hung engine (accepts the socket but never answers) must not leave the
 *  caller pending forever — the status-bar probe would then stick on "checking…" and leak the socket. */
export const GET_TIMEOUT_MS = 5000;

/**
 * GET `<baseUrl><route>` and parse the JSON response. Mirrors {@link postJson} (same unreachable /
 * non-2xx handling and FastAPI `{"detail": ...}` extraction) but sends no body — used for read-only
 * engine endpoints such as `/ai/policy` and the status-bar `/health` probe.
 *
 * A `timeoutMs` cap (default {@link GET_TIMEOUT_MS}) destroys a request that produces no response in
 * time, rejecting with a plain (non-{@link HttpError}) Error — so a hung engine classifies as a
 * transport failure (→ unreachable), exactly like a refused connection. `timeoutMs` is injectable so a
 * test can force the path fast; production callers omit it.
 */
export function getJson<T>(
  baseUrl: string,
  route: string,
  token?: string,
  timeoutMs: number = GET_TIMEOUT_MS,
): Promise<T> {
  return withRenewalRetry(baseUrl, () => getOnce<T>(baseUrl, route, token, timeoutMs), true);
}

/** One GET attempt; {@link getJson} adds the renewal retry. */
function getOnce<T>(
  baseUrl: string,
  route: string,
  token: string | undefined,
  timeoutMs: number,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let url: URL;
    try {
      // Concatenate (not URL-resolve) so a base URL with a path prefix (e.g. a reverse-proxy
      // mount like https://gw/mf) is preserved — a leading-slash route would otherwise replace it.
      url = new URL(baseUrl.replace(/\/+$/, "") + route);
    } catch {
      reject(new Error(`invalid engine URL: ${baseUrl}`));
      return;
    }
    const refused = pinRefusal(url);
    if (refused !== undefined) {
      reject(refused);
      return;
    }
    const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
    const transport = url.protocol === "https:" ? https : http;
    const options: EngineTlsOptions = { method: "GET", headers, ...tlsOptions(url) };
    const req = transport.request(url, options, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8").trim();
        const status = res.statusCode ?? 0;
        if (status >= 200 && status < 300) {
          try {
            resolve((text ? JSON.parse(text) : {}) as T);
          } catch {
            reject(new Error(`engine returned a non-JSON response (HTTP ${status})`));
          }
          return;
        }
        reject(
          new HttpError(status, httpErrorMessage(status, text), stepUpSignalOf(status, res.headers)),
        );
      });
    });
    // Fail an unanswered request (hung engine) after the cap: destroy it with a NetworkError carrying
    // TIMEOUT_CODE → the 'error' handler below passes it straight through, so "hung" stays
    // distinguishable from "refused" instead of collapsing into the same unreachable bucket.
    req.setTimeout(timeoutMs, () =>
      req.destroy(new NetworkError(`engine request timed out after ${timeoutMs}ms`, TIMEOUT_CODE)),
    );
    req.on("error", (err: NodeJS.ErrnoException) =>
      reject(err instanceof NetworkError ? err : networkError(err, baseUrl)),
    );
    req.end();
  });
}

/** How much server-supplied error text may ride along in an Error message. Whatever is listening on that
 *  port is not necessarily our engine, and this text reaches a status-bar hover and a menu — so it is
 *  bounded here rather than trusted to be short. (It is never logged; see engineLog.) */
const MAX_DETAIL_CHARS = 200;

/** Pull FastAPI's `{"detail": "..."}` out of an error body, else fall back to status + raw text. */
function httpErrorMessage(status: number, text: string): string {
  if (text) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (
        parsed !== null &&
        typeof parsed === "object" &&
        typeof (parsed as { detail?: unknown }).detail === "string"
      ) {
        return clamp((parsed as { detail: string }).detail);
      }
    } catch {
      // not JSON — fall through to the raw text
    }
  }
  return `engine returned HTTP ${status}${text ? `: ${clamp(text)}` : ""}`;
}

function clamp(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > MAX_DETAIL_CHARS ? `${flat.slice(0, MAX_DETAIL_CHARS)}…` : flat;
}
