// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";

import {
  EditLoopGuard,
  QueuedEditRebaser,
  drainEdits,
  drainHeldEdits,
  physicalLines,
  readEditMessage,
  readPickPartMessage,
  type AppliedRewrite,
  type EditMessage,
  type RowSourceAck,
} from "../../stepsModel";
import { CHANNEL_FIELD } from "../../webviewMessaging";
import { StepsPanelProjection } from "../../stepsPanel";
import { stepsReceiverBody, stepsReceiverScripts } from "./steps-receiver-page";

// BACKLOG #5943, the remainder: a typed edit queued behind a field pick was sent with its projected
// source, and the rebaser's pruning, which ordered buffers by last use, could drop the buffer of the
// projection the page shows. Both fell back to the engine's stale refusal. And the host could not tell
// which writes a page had shown, so it could not carry an edit over them without guessing: the page
// now receives a row-source acknowledgement after each typed write it already shows, and stamps its
// edits with the version it applied.
//
// The fake engine keeps the F7 guard: it refuses an edit whose expectSrc is not the live row. The row
// has two params, so an edit of one can be told from an edit of the other.

const ROW = (p: string, v: string): string => `    msg.set("${p}", "${v}")`;

function source(p = "PID-5", v = "OLD"): string {
  return ["@handler", "def h(msg):", ROW(p, v), "    return msg"].join("\n");
}

class FakeEditor {
  text: string;
  readonly refused: string[] = [];
  readonly applied: string[] = [];
  readonly acks: RowSourceAck[] = [];
  readonly rebaser = new QueuedEditRebaser();
  private gate: Promise<void> | undefined;
  private open: (() => void) | undefined;

  constructor(text: string) {
    this.text = text;
    this.rebaser.project(1, text);
  }

  hold(): void {
    this.gate = new Promise<void>((resolve) => {
      this.open = resolve;
    });
  }

  release(): void {
    this.open?.();
  }

  private landedGate: Promise<void> | undefined;
  private openLanded: (() => void) | undefined;
  private signalLanded: (() => void) | undefined;

  /**
   * Hold the next apply open AFTER its write has changed the text and before it returns, the window
   * between the document change and the drain's record(). Resolves once the text has changed.
   */
  holdLanded(): Promise<void> {
    this.landedGate = new Promise<void>((resolve) => {
      this.openLanded = resolve;
    });
    return new Promise<void>((resolve) => {
      this.signalLanded = resolve;
    });
  }

  releaseLanded(): void {
    this.openLanded?.();
  }

  get rebase(): { rebaser: QueuedEditRebaser; readSource: () => string; onAck: (a: RowSourceAck) => void } {
    return { rebaser: this.rebaser, readSource: () => this.text, onAck: (a) => void this.acks.push(a) };
  }

  apply = async (msg: EditMessage, pend?: (write: AppliedRewrite) => void): Promise<AppliedRewrite | void> => {
    const before = this.text;
    const gate = this.gate;
    this.gate = undefined;
    if (gate) {
      await gate;
    }
    const landed = this.landedGate;
    this.landedGate = undefined;
    const lines = physicalLines(before);
    const row = lines.slice(msg.lineStart - 1, msg.lineEnd).join("\n");
    if (msg.expectSrc !== undefined && msg.expectSrc !== row) {
      this.refused.push(String(msg.value));
      if (landed) {
        this.signalLanded?.(); // a held edit that is refused never lands: let the test go on and fail
      }
      return undefined;
    }
    const m = /msg\.set\("([^"]*)", "([^"]*)"\)/.exec(row);
    assert.ok(m, `the fake row is not a set call: ${row}`);
    lines[msg.lineStart - 1] = msg.name === "path" ? ROW(String(msg.value), m[2]) : ROW(m[1], String(msg.value));
    const after = lines.join("\n");
    // As applyOne does: the write is registered before the document changes.
    pend?.({ before, after });
    this.text = after;
    this.applied.push(String(msg.value));
    if (landed) {
      this.signalLanded?.();
      await landed;
    }
    return { before, after };
  };
}

function edit(value: string, name = "value", expectSrc = ROW("PID-5", "OLD"), projection = 1): EditMessage {
  return { command: "edit", handler: "h", lineStart: 3, lineEnd: 3, name, value, expectSrc, projection };
}

/** Run `msg` through the field-picker drain, with the slot claimed the way applyPickedEdit claims it. */
async function pick(guard: EditLoopGuard, ed: FakeEditor, msg: EditMessage): Promise<void> {
  assert.ok(guard.beginEdit(), "the pick claims the slot");
  await drainHeldEdits(guard, msg, "pick", ed.apply, undefined, undefined, ed.rebase);
}

suite("Steps edit -- the field-picker drain carries a queued typed edit over the pick (BACKLOG #5943)", () => {
  test("a typed edit of another param, queued behind a pick, is sent with the pick's row", async () => {
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    ed.hold();
    const picking = pick(guard, ed, edit("PID-7", "path"));
    // Typed on the same page while the pick's lens rewrite was in flight.
    await drainEdits(guard, edit("NEW"), ed.apply, undefined, undefined, ed.rebase);
    ed.release();
    await picking;
    assert.deepStrictEqual(ed.refused, [], "the queued typed edit is not refused as stale");
    assert.deepStrictEqual(ed.applied, ["PID-7", "NEW"]);
    assert.strictEqual(ed.text, source("PID-7", "NEW"), "both the picked path and the typed value stand");
    assert.strictEqual(guard.isEditing, false);
  });

  test("a typed edit of the picked param is sent as posted: the page never showed the pick", async () => {
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    ed.hold();
    const picking = pick(guard, ed, edit("PID-7", "path"));
    await drainEdits(guard, edit("PID-9", "path"), ed.apply, undefined, undefined, ed.rebase);
    ed.release();
    await picking;
    assert.deepStrictEqual(ed.refused, ["PID-9"], "rebasing it would write a value typed over the pre-pick path");
    assert.strictEqual(ed.text, source("PID-7", "OLD"));
  });

  test("a pick is carried over the same page's typed write of either param, never another page's", async () => {
    // Review round 1 finding 3: a pick replaces the param with a value the page's own field seeded, so
    // a typed write of that param from the same page is one the pick already saw.
    for (const name of ["value", "path"]) {
      const ed = new FakeEditor(source());
      const guard = new EditLoopGuard();
      await drainEdits(guard, edit("TYPED", name), ed.apply, undefined, undefined, ed.rebase);
      // The pick was requested on the same page after that write, before it was re-projected.
      await pick(guard, ed, { ...edit("PID-7", "path"), arrival: ed.rebaser.arrive() });
      assert.deepStrictEqual(ed.refused, [], `a pick after a typed ${name} write`);
      assert.deepStrictEqual(ed.applied, ["TYPED", "PID-7"]);
    }
    // The control: the typed write came from projection 1, and the pick from projection 2, whose page
    // was projected before that write landed, so it never showed it.
    const ed = new FakeEditor(source());
    const at = ed.rebaser.mark(source());
    ed.rebaser.project(2, source(), at);
    const guard = new EditLoopGuard();
    await drainEdits(guard, edit("TYPED", "path"), ed.apply, undefined, undefined, ed.rebase);
    await pick(guard, ed, { ...edit("PID-7", "path", ROW("PID-5", "OLD"), 2), arrival: ed.rebaser.arrive() });
    assert.deepStrictEqual(ed.refused, ["PID-7"]);
  });

  test("a pick is not carried over a typed write of its param that arrived after the pick request", async () => {
    // Review round 2 finding 1: the user types into the field while the picker is open. The pick's
    // value was built from what the page held at the request, so carrying it would revert the typing.
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    const request = ed.rebaser.arrive(); // the pick request arrives, and the picker opens
    await drainEdits(guard, edit("TYPED", "path"), ed.apply, undefined, undefined, ed.rebase);
    await pick(guard, ed, { ...edit("PID-7", "path"), arrival: request });
    assert.deepStrictEqual(ed.refused, ["PID-7"], "refused as stale, as on main, never written over the typing");
    assert.strictEqual(ed.text, source("TYPED"));
  });

  test("a typed edit is checked against a pick even when the pick's output repeats an earlier buffer", async () => {
    // c2 round 2 finding 4: positions, not buffer text, decide which writes an edit is carried over.
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    await drainEdits(guard, edit("A"), ed.apply, undefined, undefined, ed.rebase);
    await drainEdits(guard, edit("OLD", "value", ROW("PID-5", "A")), ed.apply, undefined, undefined, ed.rebase);
    assert.strictEqual(ed.text, source(), "the value was typed back: the buffer repeats the projected one");
    await pick(guard, ed, edit("P", "value", ROW("PID-5", "OLD")));
    assert.strictEqual(ed.text, source("PID-5", "P"));
    // Typed on the page before the pick landed: it shows OLD for the value, never P.
    await drainEdits(guard, edit("B"), ed.apply, undefined, undefined, ed.rebase);
    assert.deepStrictEqual(ed.refused, ["B"], "not carried over the pick of its own param");
    assert.strictEqual(ed.text, source("PID-5", "P"));
  });
});

suite("Steps edit -- the rebaser keeps the shown projection's buffer by position (BACKLOG #5943)", () => {
  // Two renders that finish out of order: R2 reads the buffer after write A, R3 reads it after write B
  // and finishes first. The page left showing is R2's, which shows A but not B.
  function outOfOrder(): { r: QueuedEditRebaser; b1: string; b2: string } {
    const r = new QueuedEditRebaser();
    const b0 = source();
    const b1 = source("PID-5", "A");
    const b2 = source("PID-5", "B");
    r.project(1, b0);
    r.record(edit("A"), { before: b0, after: b1 }, "typed");
    const r2 = r.mark(b1); // render R2 reads the buffer, then awaits its parse
    r.record(edit("B", "value", ROW("PID-5", "A")), { before: b1, after: b2 }, "typed");
    r.project(2, b2, r.mark(b2)); // render R3 finishes first
    r.project(3, b1, r2); // R2 finishes last: the page shows projection 3, projected from b1
    return { r, b1, b2 };
  }

  test("an edit of another param from the page the late render left is carried, not refused", () => {
    // On main the pruning ordered buffers by last use and deleted b1 here, so this was refused.
    const { r, b2 } = outOfOrder();
    const msg = edit("PID-7", "path", ROW("PID-5", "A"), 3);
    assert.strictEqual(r.rebase(msg, () => b2).expectSrc, ROW("PID-5", "B"));
  });

  test("an edit of the param that page does not show the latest value of is sent as posted", () => {
    // c2 round 2 finding 3: write B came from projection 1, and projection 3 still shows A.
    const { r, b2 } = outOfOrder();
    const msg = edit("C", "value", ROW("PID-5", "A"), 3);
    assert.strictEqual(r.rebase(msg, () => b2), msg);
  });

  test("the projection before keeps its base, and one projection further back is dropped", () => {
    const { r, b2 } = outOfOrder();
    const fromTwo = edit("C", "value", ROW("PID-5", "B"), 2);
    assert.strictEqual(r.rebase(fromTwo, () => b2), fromTwo, "nothing written since its base: as posted");
    const fromOne = edit("C");
    assert.strictEqual(r.rebase(fromOne, () => b2), fromOne, "projection 1 is no longer kept");
  });

  // A row with three params, so an edit of one can be told from writes of the other two.
  const row = (a: string, b: string, c: string): string => `    op(a=${a}, b=${b}, c=${c})`;
  const src = (a: string, b: string, c: string): string => ["@handler", "def h(msg):", row(a, b, c), "    return msg"].join("\n");
  const e = (name: string, value: string, expectSrc: string, projection: number): EditMessage => ({
    command: "edit",
    handler: "h",
    lineStart: 3,
    lineEnd: 3,
    name,
    value,
    expectSrc,
    projection,
  });

  test("a render that read a typed write's buffer before the write was recorded keeps the chain", () => {
    // BACKLOG #5943, the Lander's hold N1 on e91cdde225b. The render read b1 between W1's document
    // change and record(W1), so b1 was not yet the chain's end; by the time it completes, page 1 has
    // also typed W2. Restarting the chain at b1 dropped projection 1's writes, and page 2's edit of a
    // third param was refused as stale.
    const r = new QueuedEditRebaser();
    const b0 = src("0", "0", "0");
    const b1 = src("1", "0", "0");
    const b2 = src("1", "1", "0");
    r.project(1, b0);
    r.pend({ before: b0, after: b1 }, 1); // applyOne registers W1 before it changes the document
    const at = r.mark(b1); // the debounced render reads b1 before W1 is recorded
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b0, after: b1 }, "typed");
    const w2 = r.rebase(e("b", "1", row("0", "0", "0"), 1), () => b1);
    assert.strictEqual(w2.expectSrc, row("1", "0", "0"));
    r.record(w2, { before: b1, after: b2 }, "typed");
    r.project(2, b1, at); // the render completes: page 2 shows b1
    const c = e("c", "5", row("1", "0", "0"), 2);
    assert.strictEqual(r.rebase(c, () => b2).expectSrc, row("1", "1", "0"), "written over W2, as on main");
    // The owner's ruling of 2026-11-28 on finding 1 of the e91cdde225b review stands: page 2 never
    // showed page 1's typed b, so its own edit of b is sent as posted and refused.
    const b = e("b", "2", row("1", "0", "0"), 2);
    assert.strictEqual(r.rebase(b, () => b2), b, "a same-param edit over the previous page's typed write");
  });

  test("such a render is placed at the write it read, never at an earlier buffer with the same text", () => {
    // Page 1 types a=1, a=0, a=1: W3's output repeats W1's. The render reads it before record(W3).
    const r = new QueuedEditRebaser();
    const b0 = src("0", "0", "0");
    const b1 = src("1", "0", "0");
    r.project(1, b0);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b0, after: b1 }, "typed");
    r.record(e("a", "0", row("1", "0", "0"), 1), { before: b1, after: b0 }, "typed");
    r.pend({ before: b0, after: b1 }, 1);
    const at = r.mark(b1);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b0, after: b1 }, "typed");
    const b2 = src("1", "1", "0");
    r.record(e("b", "1", row("1", "0", "0"), 1), { before: b1, after: b2 }, "typed");
    r.project(2, b1, at);
    // Page 2 shows W3's a=1, so its own edit of a is carried over W4, which wrote b.
    assert.strictEqual(r.rebase(e("a", "5", row("1", "0", "0"), 2), () => b2).expectSrc, row("1", "1", "0"));
  });

  test("a render of a buffer the chain did not write, such as after an undo, still restarts the chain", () => {
    const r = new QueuedEditRebaser();
    const b0 = src("0", "0", "0");
    const b1 = src("1", "0", "0");
    r.project(1, b0);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b0, after: b1 }, "typed");
    r.project(2, b1, r.mark(b1));
    r.project(3, b0, r.mark(b0)); // an undo, unrecorded, renders b0
    // A redo, also unrecorded, puts b1 back before page 3 is projected again.
    const c = e("c", "5", row("0", "0", "0"), 3);
    assert.strictEqual(r.rebase(c, () => b1), c, "a change between recorded writes leaves the edit as posted");
  });

  test("a mark taken before the chain was replaced does not name a position in the new chain", () => {
    const r = new QueuedEditRebaser();
    const b0 = source();
    const b1 = source("PID-5", "A");
    r.project(1, b0);
    const stale = r.mark(b0);
    r.latch();
    r.project(2, b1, stale); // b1 is not the end of any chain: a new chain starts there
    r.record(edit("X", "value", ROW("PID-5", "A"), 2), { before: b1, after: source("PID-5", "X") }, "typed");
    const msg = edit("Y", "path", ROW("PID-5", "A"), 2);
    assert.strictEqual(r.rebase(msg, () => source("PID-5", "X")).expectSrc, ROW("PID-5", "X"));
  });

  // Review round-5692585a6a8b of f18c819: a render that read an in-flight write's output was placed by
  // guessing "the mark's position plus one", which fails on each of the four paths below. The write is
  // now registered (pend) before it changes the document, and the render names it. pend(), begin() and
  // a mark's `kind` do not exist at f18c819, so "fails at f18c819" below means: run against f18c819's
  // stepsModel with no-op pend() and begin() methods added, the assertion named fails. Each comment
  // also says what main does on the same sequence:
  // "main" is origin/main at 8cf537f6a500, run in a scratch probe, not whatever main is when you read it.
  const b000 = src("0", "0", "0");
  const b100 = src("1", "0", "0");
  const b110 = src("1", "1", "0");

  test("path 1: a projection that trims the chain to start at the in-flight write still places a late render", () => {
    // f18c819 required the mark's own position to be in the chain, so the trim made the late render
    // restart it and page 4's edit was refused. main carries it.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.pend({ before: b000, after: b100 }, 1);
    const late = r.mark(b100); // render R2 reads W1's output before W1 is recorded
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    r.project(2, b100, r.mark(b100)); // R3
    r.project(3, b100, r.mark(b100)); // R4: both kept bases are W1, so the chain now starts at W1
    r.pend({ before: b100, after: b110 }, 3);
    r.record(e("b", "1", row("1", "0", "0"), 3), { before: b100, after: b110 }, "typed");
    r.project(4, b100, late); // R2 finishes last: page 4 shows W1's output
    const c = e("c", "5", row("1", "0", "0"), 4);
    assert.strictEqual(r.rebase(c, () => b110).expectSrc, row("1", "1", "0"));
  });

  test("path 2: an in-flight write that record() places by restarting the chain", () => {
    // After an unrecorded undo, W2 read its own projection's buffer, so record() restarts the chain
    // and W2 lands two positions after the render's mark. f18c819 looked one position on, missed it,
    // and page 2's edit was refused. main carries it.
    const r = new QueuedEditRebaser();
    const b010 = src("0", "1", "0");
    const b011 = src("0", "1", "1");
    r.project(1, b000);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    // An undo puts b000 back, unrecorded; page 1 then types b, sent as posted.
    r.pend({ before: b000, after: b010 }, 1);
    const at = r.mark(b010);
    r.record(e("b", "1", row("0", "0", "0"), 1), { before: b000, after: b010 }, "typed");
    const w3 = r.rebase(e("c", "1", row("0", "0", "0"), 1), () => b010);
    assert.strictEqual(w3.expectSrc, row("0", "1", "0"));
    r.pend({ before: b010, after: b011 }, 1);
    r.record(w3, { before: b010, after: b011 }, "typed");
    r.project(2, b010, at);
    assert.strictEqual(r.rebase(e("a", "5", row("0", "1", "0"), 2), () => b011).expectSrc, row("0", "1", "1"));
  });

  test("path 3: a render that read an in-flight write's output while the chain was latched", () => {
    // f18c819's mark() returned nothing while latched, so the render restarted the chain and page 2's
    // edit was refused. main carries it.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.latch();
    r.pend({ before: b000, after: b100 }, 1);
    const at = r.mark(b100);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    const w2 = r.rebase(e("b", "1", row("0", "0", "0"), 1), () => b100);
    assert.strictEqual(w2.expectSrc, row("1", "0", "0"));
    r.pend({ before: b100, after: b110 }, 1);
    r.record(w2, { before: b100, after: b110 }, "typed");
    r.project(2, b100, at);
    assert.strictEqual(r.rebase(e("c", "5", row("1", "0", "0"), 2), () => b110).expectSrc, row("1", "1", "0"));
  });

  test("path 3b: a render projected before the in-flight write is recorded awaits that write", () => {
    // f18c819 restarted the chain at the render's buffer and dropped projection 1, so record(W1)
    // latched and page 1's W2, queued behind W1, was refused. main refuses W2 too.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.pend({ before: b000, after: b100 }, 1);
    r.project(2, b100, r.mark(b100));
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    const w2 = r.rebase(e("b", "1", row("0", "0", "0"), 1), () => b100);
    assert.strictEqual(w2.expectSrc, row("1", "0", "0"), "page 1's queued edit is carried over W1");
    r.pend({ before: b100, after: b110 }, 1);
    r.record(w2, { before: b100, after: b110 }, "typed");
    assert.strictEqual(r.rebase(e("c", "5", row("1", "0", "0"), 2), () => b110).expectSrc, row("1", "1", "0"));
    // The owner's ruling on finding 1 stands here too: page 2 never showed page 1's typed b.
    const b = e("b", "2", row("1", "0", "0"), 2);
    assert.strictEqual(r.rebase(b, () => b110), b);
  });

  test("a discarded pending write leaves the chain as it was, and a render of its output restarts it", () => {
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    r.pend({ before: b100, after: b110 }, 1);
    const at = r.mark(b110);
    r.record(e("b", "1", row("1", "0", "0"), 1), undefined, "typed"); // applyEdit refused it
    // The chain still ends at W1: projection 1's edit of c is carried over it.
    assert.strictEqual(r.rebase(e("c", "5", row("0", "0", "0"), 1), () => b100).expectSrc, row("1", "0", "0"));
    // A render that read the discarded write's output names no position in the chain.
    r.project(2, b110, at);
    const c = e("c", "5", row("1", "1", "0"), 2);
    assert.strictEqual(r.rebase(c, () => b110), c, "a new chain at b110: nothing written since");
    const old = e("c", "5", row("0", "0", "0"), 1);
    assert.strictEqual(r.rebase(old, () => b110), old, "projection 1 is dropped with the restart");
  });

  // Review round-b48c24c3cf99: record() needs the projection of the page that posted the pending
  // write, so project() keeps it while the write is pending, whichever projections come between.
  test("the pending write's page is kept when it is not the projection just before the waiting render", () => {
    // f18c819 latched and page 2's c, queued behind page 1's b, was refused. main refuses it too.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    r.project(2, b100, r.mark(b100));
    const wb = r.rebase(e("b", "1", row("0", "0", "0"), 1), () => b100);
    r.pend({ before: b100, after: b110 }, 1);
    r.project(3, b110, r.mark(b110)); // renders 2 and 3 are kept, and page 1's b is in flight
    r.record(wb, { before: b100, after: b110 }, "typed");
    assert.strictEqual(r.rebase(e("c", "5", row("1", "0", "0"), 2), () => b110).expectSrc, row("1", "1", "0"));
    const fromThree = e("a", "7", row("1", "1", "0"), 3);
    assert.strictEqual(r.rebase(fromThree, () => b110), fromThree, "page 3 awaited b: nothing written since");
  });

  test("while latched, a render that read the pending write's input keeps the writer's page", () => {
    // f18c819 restarted the chain at b000 and dropped projection 1, so record() latched, and page 1's
    // queued b and page 2's c were both refused. main refuses both too.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.latch();
    r.pend({ before: b000, after: b100 }, 1);
    r.project(2, b000, r.mark(b000)); // the document has not changed yet
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    const w2 = r.rebase(e("b", "1", row("0", "0", "0"), 1), () => b100);
    assert.strictEqual(w2.expectSrc, row("1", "0", "0"));
    r.pend({ before: b100, after: b110 }, 1);
    r.record(w2, { before: b100, after: b110 }, "typed");
    assert.strictEqual(r.rebase(e("c", "5", row("0", "0", "0"), 2), () => b110).expectSrc, row("1", "1", "0"));
  });

  test("a projection awaiting a write that is then discarded has no base, and the chain is unchanged", () => {
    // f18c819 restarted the chain at the render's buffer, so page 1's c was refused. main refuses it too.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    r.pend({ before: b100, after: b110 }, 1);
    r.project(2, b110, r.mark(b110)); // awaits page 1's b
    r.record(e("b", "1", row("1", "0", "0"), 1), undefined, "typed"); // applyEdit refused it
    const fromTwo = e("a", "5", row("1", "1", "0"), 2);
    assert.strictEqual(r.rebase(fromTwo, () => b100), fromTwo, "page 2 shows a buffer the chain never held");
    assert.strictEqual(r.rebase(e("c", "5", row("0", "0", "0"), 1), () => b100).expectSrc, row("1", "0", "0"));
    // The next render of the chain's end is placed there, and its own typed write is acknowledged.
    r.project(3, b100, r.mark(b100));
    const ack = r.record(e("b", "2", row("1", "0", "0"), 3), { before: b100, after: src("1", "2", "0") }, "typed");
    assert.ok(ack);
    assert.strictEqual(ack.from, row("1", "0", "0"));
  });

  test("a render whose mark names a position the chain no longer holds is placed at an equal end", () => {
    // Review round-2f94878235c3 finding 3. f18c819 carries it; main carries it.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    const r1 = r.mark(b000); // render R1 reads b000 at the chain's end
    r.latch();
    r.project(2, b000, r.mark(b000)); // R2 starts a new chain at b000
    r.project(3, b000, r1); // R1 finishes last: its position is gone, but b000 is exactly the end
    r.record(e("a", "1", row("0", "0", "0"), 3), { before: b000, after: b100 }, "typed");
    assert.strictEqual(r.rebase(e("c", "5", row("0", "0", "0"), 2), () => b100).expectSrc, row("1", "0", "0"));
  });

  test("the previous projection is kept with no base, so a restart from its buffer gives it one", () => {
    // Review round-2f94878235c3 finding 2. f18c819 refuses page 2's edit; main carries it.
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.project(2, b000, r.mark(b000));
    r.latch(); // for example an undelivered acknowledgement
    r.pend({ before: b000, after: b100 }, 1);
    r.project(3, b100, r.mark(b100)); // awaits page 1's a
    r.record(e("a", "1", row("0", "0", "0"), 1), { before: b000, after: b100 }, "typed");
    assert.strictEqual(r.rebase(e("b", "5", row("0", "0", "0"), 2), () => b100).expectSrc, row("1", "0", "0"));
  });

  test("a write still pending when another is registered is discarded", () => {
    const r = new QueuedEditRebaser();
    r.project(1, b000);
    r.pend({ before: b000, after: b100 }, 1);
    const stale = r.mark(b100);
    r.pend({ before: b000, after: src("0", "1", "0") }, 1);
    r.project(2, b100, stale); // b100 was never recorded: a new chain starts there
    const c = e("c", "5", row("1", "0", "0"), 2);
    assert.strictEqual(r.rebase(c, () => b100), c);
    assert.strictEqual(r.mark(src("0", "1", "0")).kind, "pending", "the second write is the pending one");
  });
});

suite("Steps edit -- a render in the window between a write's document change and its record (BACKLOG #5943)", () => {
  test("drainEdits: a render projected in the window keeps the chain for a typed write", async () => {
    // Path 3b through the drain. f18c819 refused page 1's queued path edit; main refuses it too.
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    const landed = ed.holdLanded();
    const first = drainEdits(guard, edit("A"), ed.apply, undefined, undefined, ed.rebase);
    await landed;
    ed.rebaser.project(2, ed.text, ed.rebaser.mark(ed.text)); // the debounced render, in the window
    await drainEdits(guard, edit("PID-7", "path"), ed.apply, undefined, undefined, ed.rebase); // queued
    ed.releaseLanded();
    await first;
    // Page 2 shows A, not page 1's path; its edit of the value is carried over the path write.
    await drainEdits(guard, edit("B", "value", ROW("PID-5", "A"), 2), ed.apply, undefined, undefined, ed.rebase);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.text, source("PID-7", "B"));
    assert.strictEqual(guard.isEditing, false);
  });

  test("drainEdits: a render that finishes while the in-flight edit's rewrite runs keeps that edit's page", async () => {
    // Review round-2f94878235c3 finding 1: before pend(), during the lens rewrite. f18c819 dropped
    // page 1 and refused page 2's edit; main refuses it too.
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    await drainEdits(guard, edit("A"), ed.apply, undefined, undefined, ed.rebase);
    ed.rebaser.project(2, ed.text, ed.rebaser.mark(ed.text)); // page 2 shows A
    ed.hold(); // page 1's path edit is held in its rewrite, before it registers its write
    const running = drainEdits(guard, edit("PID-7", "path"), ed.apply, undefined, undefined, ed.rebase);
    ed.rebaser.project(3, ed.text, ed.rebaser.mark(ed.text)); // keeps page 2 as the one before it
    ed.release();
    await running;
    await drainEdits(guard, edit("B", "value", ROW("PID-5", "A"), 2), ed.apply, undefined, undefined, ed.rebase);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.text, source("PID-7", "B"));
  });

  test("drainHeldEdits: a pick as the in-flight write, with a render projected in the window", async () => {
    // f18c819 refused page 1's typed value, queued behind the pick. main records no pick and
    // refuses it too.
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    const landed = ed.holdLanded();
    const picking = pick(guard, ed, { ...edit("PID-7", "path"), arrival: ed.rebaser.arrive() });
    await landed;
    ed.rebaser.project(2, ed.text, ed.rebaser.mark(ed.text));
    await drainEdits(guard, edit("NEW"), ed.apply, undefined, undefined, ed.rebase); // queued
    ed.releaseLanded();
    await picking;
    assert.deepStrictEqual(ed.refused, [], "the queued typed edit is carried over the pick");
    // Page 2 shows the picked path; its edit of the path is carried over page 1's value write.
    await drainEdits(guard, edit("PID-9", "path", ROW("PID-7", "OLD"), 2), ed.apply, undefined, undefined, ed.rebase);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.text, source("PID-9", "NEW"));
    assert.strictEqual(guard.isEditing, false);
  });
});

suite("Steps edit -- the row-source acknowledgement (BACKLOG #5943)", () => {
  test("a typed write from the page shown is acknowledged with the row as the page holds it and after", () => {
    const ed = new FakeEditor(source());
    const r = ed.rebaser;
    const a1 = r.record(edit("A"), { before: source(), after: source("PID-5", "A") }, "typed");
    assert.ok(a1);
    assert.deepStrictEqual(
      { from: a1.from, to: a1.to, projection: a1.projection, line: a1.lineStart, command: a1.command },
      { from: ROW("PID-5", "OLD"), to: ROW("PID-5", "A"), projection: 1, line: 3, command: "rowSource" },
    );
    const a2 = r.record(edit("B", "value", ROW("PID-5", "A")), {
      before: source("PID-5", "A"),
      after: source("PID-5", "B"),
    }, "typed");
    assert.ok(a2);
    assert.strictEqual(a2.from, ROW("PID-5", "A"), "the next one starts from the row the first one gave the page");
    assert.ok(a2.version > a1.version);
    // An edit stamped with a version the page applied, carrying that version's row.
    const stamped: EditMessage = { ...edit("C", "path", ROW("PID-5", "A")), rowVer: a1.version };
    assert.strictEqual(r.rebase(stamped, () => source("PID-5", "B")).expectSrc, ROW("PID-5", "B"));
  });

  test("a version the host never sent that page, for that row, is not trusted", () => {
    const r = new QueuedEditRebaser();
    r.project(1, source());
    const a1 = r.record(edit("A"), { before: source(), after: source("PID-5", "A") }, "typed");
    assert.ok(a1);
    const live = (): string => source("PID-5", "A");
    for (const forged of [
      { ...edit("C", "path", ROW("PID-5", "A")), rowVer: a1.version + 7 },
      { ...edit("C", "path", ROW("PID-5", "A"), 2), rowVer: a1.version },
      { ...edit("C", "path", ROW("PID-5", "A")), lineStart: 4, lineEnd: 4, rowVer: a1.version },
    ]) {
      assert.strictEqual(r.rebase(forged, live), forged);
    }
  });

  test("no acknowledgement for a pick, for an older page's write, or over a write the page did not show", () => {
    const r = new QueuedEditRebaser();
    r.project(1, source());
    assert.strictEqual(r.record(edit("PID-7", "path"), { before: source(), after: source("PID-7") }, "pick"), undefined);
    // A typed write of another param after the pick: the page still does not show the picked path.
    const after = source("PID-7", "A");
    assert.strictEqual(
      r.record(edit("A", "value", ROW("PID-7", "OLD")), { before: source("PID-7"), after }, "typed"),
      undefined,
    );
    // A write from projection 1 after projection 2 is shown is not acknowledged to either.
    r.project(2, after);
    const after2 = source("PID-7", "B");
    assert.strictEqual(r.record(edit("B", "value", ROW("PID-7", "A")), { before: after, after: after2 }, "typed"), undefined);
    // Nor is projection 2's own write after it: page 2 never showed projection 1's value B.
    const after3 = source("PID-7", "C");
    assert.strictEqual(r.record(edit("C", "value", ROW("PID-7", "B"), 2), { before: after2, after: after3 }, "typed"), undefined);
    // Once a page is projected from that buffer, its own typed write is acknowledged from its base.
    r.project(3, after3);
    const own = r.record(edit("D", "value", ROW("PID-7", "C"), 3), { before: after3, after: source("PID-7", "D") }, "typed");
    assert.ok(own, "projection 3's own typed write is acknowledged");
    assert.strictEqual(own.from, ROW("PID-7", "C"), "from the row projection 3 was projected with");
  });

  test("drainEdits posts the acknowledgement, and a throwing poster latches the rebase off", async () => {
    const ed = new FakeEditor(source());
    const guard = new EditLoopGuard();
    await drainEdits(guard, edit("A"), ed.apply, undefined, undefined, ed.rebase);
    assert.strictEqual(ed.acks.length, 1);
    const logged: string[] = [];
    const throwing = {
      rebaser: ed.rebaser,
      readSource: () => ed.text,
      log: (t: string) => void logged.push(t),
      onAck: (): void => {
        throw new Error("panel gone");
      },
    };
    await drainEdits(guard, edit("B", "value", ROW("PID-5", "A")), ed.apply, undefined, undefined, throwing);
    assert.ok(logged.some((t) => t.includes("panel gone")));
    const next = edit("C", "path", ROW("PID-5", "A"));
    assert.strictEqual(ed.rebaser.rebase(next, () => ed.text), next, "latched: sent as posted");
    assert.strictEqual(guard.isEditing, false);
  });

  test("the page's stamp is read from an edit and a pick request, and a malformed one is dropped", () => {
    const base = { command: "edit", handler: "h", lineStart: 3, lineEnd: 3, name: "value", value: "A", expectSrc: "x" };
    const read = readEditMessage({ ...base, projection: 2, rowVer: 5, arrival: 1 });
    assert.ok(read && "edit" in read);
    assert.strictEqual(read.edit.rowVer, 5);
    assert.strictEqual(read.edit.projection, 2);
    assert.strictEqual(read.edit.arrival, undefined, "the arrival order is the provider's, never the page's");
    for (const bad of ["5", 1.5, Number.NaN, null]) {
      const r = readEditMessage({ ...base, rowVer: bad });
      assert.ok(r && "edit" in r);
      assert.strictEqual(r.edit.rowVer, undefined, `rowVer ${String(bad)}`);
    }
    const pickPart = readPickPartMessage({
      ...base,
      command: "pickPart",
      parts: [{ path: "PID-3" }],
      index: 0,
      projection: 4,
      rowVer: 9,
    });
    assert.ok(pickPart);
    assert.strictEqual(pickPart.projection, 4);
    assert.strictEqual(pickPart.rowVer, 9);
  });
});

suite("Steps edit -- sequences that refused a different-param edit main carries (BACKLOG #5943)", () => {
  // The Lander's hold on 9df2d4ea0fb, H1 to H3. Each sequence ran in a scratch harness through the real
  // drainEdits and QueuedEditRebaser of origin/main at befef4d819f and of 9df2d4ea0fb, against a fake
  // engine with the F7 stale check; "main" below means that run, not whatever main is when you read
  // this. 9df2d4ea0fb refuses the last edit of each, as stale; main writes it.
  //
  // Two rows of three params, on lines 3 and 4, so a write on one row can be told from the other.
  const row = (a: string, b: string, c: string): string => `    op(a=${a}, b=${b}, c=${c})`;
  const r000 = row("0", "0", "0");

  class RowsEditor {
    text = ["@handler", "def h(msg):", r000, r000, "    return msg"].join("\n");
    readonly rebaser = new QueuedEditRebaser();
    readonly refused: string[] = [];
    readonly acks: RowSourceAck[] = [];
    readonly guard = new EditLoopGuard();
    rejectNext = false;
    private readonly undos: string[] = [];
    private landedGate: Promise<void> | undefined;
    private openLanded: (() => void) | undefined;
    private signalLanded: (() => void) | undefined;

    constructor() {
      this.rebaser.project(1, this.text);
    }

    row(line: number): string {
      return physicalLines(this.text)[line - 1];
    }

    /** An undo of the last applied write, which the rebaser never records. */
    undo(): void {
      const previous = this.undos.pop();
      assert.ok(previous !== undefined, "nothing to undo");
      this.text = previous;
    }

    /** A render reads the buffer here and takes its mark; `finish` projects it as page `id`. */
    read(): { finish: (id: number) => void } {
      const source = this.text;
      const at = this.rebaser.mark(source);
      return { finish: (id) => this.rebaser.project(id, source, at) };
    }

    /** Hold the next apply open after its write has changed the text and before it returns. */
    holdLanded(): Promise<void> {
      this.landedGate = new Promise<void>((resolve) => {
        this.openLanded = resolve;
      });
      return new Promise<void>((resolve) => {
        this.signalLanded = resolve;
      });
    }

    releaseLanded(): void {
      this.openLanded?.();
    }

    type(line: number, name: string, value: string, expectSrc: string, projection: number, rowVer?: number): Promise<void> {
      const msg: EditMessage = { command: "edit", handler: "h", lineStart: line, lineEnd: line, name, value, expectSrc, projection, rowVer };
      const rebase = { rebaser: this.rebaser, readSource: () => this.text, onAck: (a: RowSourceAck) => void this.acks.push(a) };
      return drainEdits(this.guard, msg, this.apply, () => undefined, undefined, rebase);
    }

    private readonly apply = async (msg: EditMessage, pend?: (write: AppliedRewrite) => void): Promise<AppliedRewrite | void> => {
      const before = this.text;
      const landed = this.landedGate;
      this.landedGate = undefined;
      const lines = physicalLines(before);
      const live = lines[msg.lineStart - 1];
      if (msg.expectSrc !== live) {
        this.refused.push(`${msg.name}=${String(msg.value)}`);
        if (landed) {
          this.signalLanded?.(); // a held edit that is refused never lands: let the test go on and fail
        }
        return undefined;
      }
      const m = /op\(a=([^,]*), b=([^,]*), c=([^)]*)\)/.exec(live);
      assert.ok(m, `the fake row is not an op call: ${live}`);
      const v: Record<string, string> = { a: m[1], b: m[2], c: m[3] };
      v[msg.name] = String(msg.value);
      lines[msg.lineStart - 1] = row(v.a, v.b, v.c);
      const after = lines.join("\n");
      pend?.({ before, after }); // as applyOne does, before the document changes
      if (this.rejectNext) {
        this.rejectNext = false;
        throw new Error("applyEdit rejected"); // the drain latches the rebase off
      }
      this.undos.push(before);
      this.text = after;
      if (landed) {
        this.signalLanded?.();
        await landed;
      }
      return { before, after };
    };
  }

  test("H1: an edit stamped with an acknowledged version, after an undo of that write, is sent as main sends it", async () => {
    // 9df2d4ea0fb sends the acknowledged row a=1, which the undo took away. main writes b=1 against row000.
    const ed = new RowsEditor();
    await ed.type(3, "a", "1", r000, 1);
    assert.strictEqual(ed.acks.length, 1);
    const ack = ed.acks[0];
    assert.strictEqual(ack.to, row("1", "0", "0"), "the page applies it: expect-src row100 at that version");
    ed.undo(); // back to row000, unrecorded; the post-write render has not landed
    await ed.type(3, "b", "1", ack.to, 1, ack.version);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(3), row("0", "1", "0"));
  });

  test("H1's projected row is not sent when a row elsewhere changed unrecorded", async () => {
    // Review round-bb3911015d finding 1: a row elsewhere changed too, unrecorded, so the line numbers
    // the page holds are not proven. 9df2d4ea0fb sends it as posted and so does this head; main sends
    // row000 and writes it.
    const ed = new RowsEditor();
    await ed.type(3, "a", "1", r000, 1);
    const ack = ed.acks[0];
    const lines = physicalLines(ed.text);
    lines[2] = r000; // the undo of row 3
    lines[3] = row("9", "9", "9"); // and a split-view change to row 4
    ed.text = lines.join("\n");
    await ed.type(3, "b", "1", ack.to, 1, ack.version);
    assert.deepStrictEqual(ed.refused, ["b=1"], "sent as posted");
    assert.strictEqual(ed.row(3), r000);
  });

  test("H1: a version a later restart dropped is carried from the page's base with the projected row", async () => {
    // After the undo, page 1's write on row 4 restarts the chain, which drops the acknowledged version.
    // 9df2d4ea0fb no longer trusts it and sends row100; main writes b=1 against row000.
    const ed = new RowsEditor();
    await ed.type(3, "a", "1", r000, 1);
    const ack = ed.acks[0];
    ed.undo();
    await ed.type(4, "a", "1", r000, 1);
    await ed.type(3, "b", "1", ack.to, 1, ack.version);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(3), row("0", "1", "0"));
  });

  test("H1: after an undo to a buffer the chain holds, the projected row is sent", async () => {
    // Page 2 is placed at the chain's start (H3), its own write on row 4 is acknowledged, and an undo
    // takes that write back to page 1's buffer, which the chain holds. main writes a=7 against row000.
    const ed = new RowsEditor();
    ed.rebaser.latch();
    const render = ed.read();
    await ed.type(3, "a", "1", r000, 1);
    render.finish(2);
    await ed.type(4, "a", "1", r000, 2);
    const ack = ed.acks[ed.acks.length - 1];
    assert.strictEqual(ack.projection, 2);
    ed.undo();
    await ed.type(4, "a", "7", ack.to, 2, ack.version);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(4), row("7", "0", "0"));
  });

  // H2: page 1 types a=1 on row 3, an undo reverts it, a render reads that buffer, page 1 types b=1 on
  // row 4, which record() records by restarting the chain there, and the render then finishes.
  test("H2: a late render of the buffer a write restarted the chain at keeps that write", async () => {
    // 9df2d4ea0fb restarts the chain at the render and drops page 1's b, so page 2's c is refused.
    const ed = new RowsEditor();
    await ed.type(3, "a", "1", r000, 1);
    ed.undo();
    const render = ed.read(); // a rows-only re-render: no position, the chain's end is row100
    await ed.type(4, "b", "1", r000, 1);
    render.finish(2);
    await ed.type(4, "c", "5", r000, 2);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(4), row("0", "1", "5"), "main writes 015");
  });

  test("H2: the render placed at the chain's start is not carried over page 1's write of its own param", async () => {
    // The owner's same-param ruling: page 2 never showed page 1's typed b.
    const ed = new RowsEditor();
    await ed.type(3, "a", "1", r000, 1);
    ed.undo();
    const render = ed.read();
    await ed.type(4, "b", "1", r000, 1);
    render.finish(2);
    await ed.type(4, "b", "7", r000, 2);
    assert.deepStrictEqual(ed.refused, ["b=7"]);
    assert.strictEqual(ed.row(4), row("0", "1", "0"));
  });

  test("H2, the undo between pend and record: the late render keeps the write too", async () => {
    const ed = new RowsEditor();
    const landed = ed.holdLanded();
    const first = ed.type(3, "a", "1", r000, 1);
    await landed; // the write has changed the document; record() has not run
    ed.undo();
    const render = ed.read();
    ed.releaseLanded();
    await first;
    await ed.type(4, "b", "1", r000, 1);
    render.finish(2);
    await ed.type(4, "c", "5", r000, 2);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(4), row("0", "1", "5"), "main writes 015");
  });

  // H3: a render reads the chain's start, the rebase latches, page 1 types a=1, which record()
  // records by restarting the chain at that buffer, and the render then finishes.
  test("H3: a render of the chain start, then a latch on an applyEdit rejection, keeps the write after it", async () => {
    // 9df2d4ea0fb restarts the chain at the render and drops page 1's a, so page 2's b is refused.
    const ed = new RowsEditor();
    const render = ed.read();
    ed.rejectNext = true;
    await ed.type(4, "a", "9", r000, 1); // an unexpected rejection: the drain latches the rebase off
    await ed.type(3, "a", "1", r000, 1);
    render.finish(2);
    await ed.type(3, "b", "1", r000, 2);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(3), row("1", "1", "0"), "main writes 110");
  });

  test("H3, a bare latch, the call made for an undelivered acknowledgement: the render keeps the write too", async () => {
    const ed = new RowsEditor();
    const render = ed.read();
    ed.rebaser.latch(); // the call the provider makes when an acknowledgement is not delivered
    await ed.type(3, "a", "1", r000, 1);
    render.finish(2);
    await ed.type(3, "b", "1", r000, 2);
    assert.deepStrictEqual(ed.refused, []);
    assert.strictEqual(ed.row(3), row("1", "1", "0"), "main writes 110");
  });

  test("H3: the render placed at the chain's start is not carried over page 1's write of its own param", async () => {
    const ed = new RowsEditor();
    const render = ed.read();
    ed.rebaser.latch();
    await ed.type(3, "a", "1", r000, 1);
    render.finish(2);
    await ed.type(3, "a", "7", r000, 2);
    assert.deepStrictEqual(ed.refused, ["a=7"]);
    assert.strictEqual(ed.row(3), row("1", "0", "0"));
  });
});

// ---- the page: its one receiver, under jsdom -------------------------------------------------------

interface DomNode {
  // Deliberately `any`: the base tsconfig has no DOM lib (see steps-mirror.test.ts).
  [key: string]: any;
}
interface JsdomWindow {
  document: DomNode;
  origin: string;
  MessageEvent: new (type: string, init?: Record<string, unknown>) => unknown;
  Event: new (type: string, init?: Record<string, unknown>) => unknown;
  dispatchEvent(event: unknown): boolean;
  close(): void;
  [key: string]: unknown;
}
interface JsdomModule {
  JSDOM: new (html: string, options?: Record<string, unknown>) => { window: JsdomWindow };
  VirtualConsole: new () => { on(event: string, handler: (...args: unknown[]) => void): void };
}
const { JSDOM, VirtualConsole } = require("jsdom") as JsdomModule;

const TOKEN = "STEPStokenSTEPStokenST00";
interface StepsPage {
  window: JsdomWindow;
  posted: Record<string, unknown>[];
  warnings: string[];
  errors: unknown[];
  deliver(data: Record<string, unknown>, token?: string): void;
  field(name: string): DomNode;
}

const opened: JsdomWindow[] = [];

function loadSteps(): StepsPage {
  const errors: unknown[] = [];
  const warnings: string[] = [];
  const vc = new VirtualConsole();
  vc.on("jsdomError", (e: unknown) => errors.push(e));
  vc.on("warn", (...args: unknown[]) => warnings.push(args.map(String).join(" ")));
  const dom = new JSDOM(`<!DOCTYPE html><body>${stepsReceiverBody()}</body>`, {
    runScripts: "dangerously",
    virtualConsole: vc,
    url: "https://localhost/",
  });
  const window = dom.window;
  opened.push(window);
  const posted: Record<string, unknown>[] = [];
  window.acquireVsCodeApi = () => ({
    getState: () => null,
    setState: () => undefined,
    postMessage: (m: Record<string, unknown>) => void posted.push(m),
  });
  // Two script elements, as the provider serves them: the inline guard, then the static file.
  for (const text of stepsReceiverScripts(TOKEN)) {
    const el = window.document.createElement("script");
    el.textContent = text;
    window.document.body.appendChild(el);
  }
  assert.deepStrictEqual(errors.map(String), [], "the Steps page threw while loading");
  return {
    window,
    posted,
    warnings,
    errors,
    deliver(data, token = TOKEN): void {
      window.dispatchEvent(
        new window.MessageEvent("message", { origin: window.origin, source: null, data: { ...data, [CHANNEL_FIELD]: token } }),
      );
    },
    field: (name) => window.document.querySelector(`input.edit[data-name="${name}"]`),
  };
}

suite("Steps page -- the row-source receiver (BACKLOG #5943)", () => {
  teardown(() => {
    for (const w of opened.splice(0)) {
      w.close();
    }
  });

  const ack = (from: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
    command: "rowSource",
    projection: 1,
    handler: "h",
    lineStart: 2,
    lineEnd: 2,
    from,
    to: '    msg.set_field("PID-3", "B")',
    version: 4,
    ...over,
  });

  test("an acknowledgement moves the row's source and version, and the next edit echoes both", () => {
    const p = loadSteps();
    const value = p.field("value");
    assert.ok(value, "the row renders an editable value field");
    const from = value.dataset.expectSrc as string;
    p.deliver(ack(from));
    assert.deepStrictEqual(p.errors.map(String), []);
    for (const el of p.window.document.querySelectorAll('[data-line-start="2"][data-expect-src]')) {
      assert.strictEqual(el.dataset.expectSrc, '    msg.set_field("PID-3", "B")');
      assert.strictEqual(el.dataset.rowVer, "4");
    }
    const pathField = p.field("path");
    pathField.value = "PID-9";
    pathField.dispatchEvent(new p.window.Event("change"));
    const sent = p.posted.filter((m) => m.command === "edit");
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].expectSrc, '    msg.set_field("PID-3", "B")');
    assert.strictEqual(sent[0].rowVer, 4);
    assert.strictEqual(sent[0].projection, 1);
  });

  test("an acknowledgement moves the selection's source too, so a delete of the row carries it", () => {
    const p = loadSteps();
    const row = p.window.document.querySelector('li.row[data-line-start="2"]');
    row.dispatchEvent(new p.window.Event("click", { bubbles: true }));
    p.deliver(ack(row.dataset.expectSrc as string));
    p.window.document.querySelector('#stepsCtxMenu .ctx-item[data-cmd="deleteRow"]').click();
    const del = p.posted.filter((m) => m.command === "deleteRow");
    assert.strictEqual(del.length, 1);
    assert.strictEqual(del[0].expectSrc, '    msg.set_field("PID-3", "B")');
  });

  test("an edit posted before any acknowledgement carries no version", () => {
    const p = loadSteps();
    const pathField = p.field("path");
    pathField.value = "PID-9";
    pathField.dispatchEvent(new p.window.Event("change"));
    const sent = p.posted.filter((m) => m.command === "edit");
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].rowVer, undefined);
  });

  test("one for another projection, another row, or a row that no longer reads `from` changes nothing", () => {
    const p = loadSteps();
    const from = p.field("value").dataset.expectSrc as string;
    const before = p.window.document.body.innerHTML;
    for (const over of [{ projection: 2 }, { lineStart: 3, lineEnd: 3 }, { handler: "other" }, { from: `${from}x` }]) {
      p.deliver(ack(from, over));
    }
    assert.strictEqual(p.window.document.body.innerHTML, before);
    assert.deepStrictEqual(p.warnings, [], "a well-formed acknowledgement is never reported as discarded");
  });

  test("an unstamped or wrongly stamped one is ignored, and a malformed one is discarded and reported", () => {
    const p = loadSteps();
    const from = p.field("value").dataset.expectSrc as string;
    const before = p.window.document.body.innerHTML;
    p.deliver(ack(from), "not-the-token");
    assert.strictEqual(p.window.document.body.innerHTML, before);
    assert.deepStrictEqual(p.warnings, []);
    p.deliver(ack(from, { version: "4" }));
    assert.strictEqual(p.window.document.body.innerHTML, before);
    assert.deepStrictEqual(p.warnings, ["MessageFoundry Steps: discarded a malformed message"]);
  });
});

suite("Steps edit -- the provider wires the acknowledgement and the pick drain (BACKLOG #5943)", () => {
  const read = (...p: string[]): string => fs.readFileSync(path.join(__dirname, "..", "..", "..", ...p), "utf8");

  test("a pick request's arrival is taken before the picker is awaited, and rides on the pick", () => {
    const src = read("src", "stepsView.ts");
    const body = src.slice(src.indexOf("const pickThenApply = async"), src.indexOf("// Undo / redo the document"));
    const arrive = body.indexOf("const arrival = rebaser.arrive();");
    const picker = body.indexOf("await pickHl7Path(");
    assert.ok(arrive >= 0 && picker > arrive, "stamped on receipt, before the modal");
    assert.ok(body.includes('applyPickedEdit({ command: "edit", ...coords, arrival, value: build(picked) })'));
  });

  test("applyPickedEdit drains through the rebasing drain as a pick, never a bare applyOne loop", () => {
    const src = read("src", "stepsView.ts");
    const body = src.slice(src.indexOf("const applyPickedEdit = async"), src.indexOf("const refuseAnchor ="));
    assert.ok(/drainHeldEdits\(\s*guard,\s*msg,\s*"pick",\s*applyOne,/.test(body), "the pick goes through drainHeldEdits");
    assert.ok(/\brebase,\s*\);/.test(body), "with the same rebase the typed drain takes");
    assert.ok(!/takePending\(\)/.test(body), "no second drain loop of its own");
  });

  test("render marks the chain where it reads the buffer, before the parse is awaited", () => {
    const src = read("src", "stepsView.ts");
    const render = src.slice(src.indexOf("const render = async"), src.indexOf("const applyOne = async"));
    const readAt = render.indexOf("const source = document.getText();");
    const mark = render.indexOf("const at = rebaser.mark(source);");
    const parse = render.indexOf("await lensParseStdin(");
    assert.ok(readAt >= 0 && mark > readAt && parse > mark, "the mark is taken with the read, before the await");
    assert.ok(render.includes("rebaser.project(projection, source, at);"));
  });

  test("applyOne registers its write with the rebaser before it changes the document", () => {
    const src = read("src", "stepsView.ts");
    const body = src.slice(src.indexOf("const applyOne = async"), src.indexOf("const rebase: EditRebase ="));
    const pend = body.indexOf("pend?.(write);");
    const applyEdit = body.indexOf("await vscode.workspace.applyEdit(edit)");
    assert.ok(pend >= 0 && applyEdit > pend, "pend precedes the document change");
    assert.ok(body.includes("return write;"), "the drain records the same write it registered");
  });

  test("the acknowledgement is posted with the channel token, only to the projection it names", () => {
    const src = read("src", "stepsView.ts");
    const onAck = src.slice(src.indexOf("onAck: (ack) =>"), src.indexOf("const applyEdit = (msg"));
    assert.ok(onAck.includes("ack.projection === projectionId"));
    assert.ok(onAck.includes("postToWebview(panel.webview,"));
    assert.ok(src.includes("const { nonce: n, token } = openChannel(webview);"));
    assert.ok(/<script nonce="\$\{n\}">\$\{guardScript\(token\)\}/.test(src), "the guard is inline and nonced");
  });

  test("the panel's row record moves with an acknowledgement, so an insert anchor keeps its flags", () => {
    // Review round 1 finding 1: anchorFor matches on the row's source, and the page sends the moved one.
    const panel = new StepsPanelProjection();
    const row = {
      kind: "send" as const,
      lineStart: 3,
      lineEnd: 3,
      nesting: 0,
      expectSrc: "    yield Send('OB')",
      appended: true,
    };
    panel.update({ module: "m", handlers: [] }, [{ handler: "h", rows: [row] } as never]);
    const at = { handler: "h", lineStart: 3, lineEnd: 3, kind: "send" };
    assert.strictEqual(panel.anchorFor({ ...at, expectSrc: "    yield Send('OB2')" })?.appended, false, "control");
    panel.reSource("h", 3, 3, "    something else", "    yield Send('OB2')");
    assert.strictEqual(panel.anchorFor({ ...at, expectSrc: "    yield Send('OB2')" })?.appended, false, "not from `from`");
    panel.reSource("h", 3, 3, "    yield Send('OB')", "    yield Send('OB2')");
    assert.strictEqual(panel.anchorFor({ ...at, expectSrc: "    yield Send('OB2')" })?.appended, true);
    const src = read("src", "stepsView.ts");
    const onAck = src.slice(src.indexOf("onAck: (ack) =>"), src.indexOf("const applyEdit = (msg"));
    assert.ok(onAck.includes("panelState.reSource(ack.handler, ack.lineStart, ack.lineEnd, ack.from, ack.to);"));
  });

  test("every post that writes a row echoes the projection and the row version", () => {
    const js = read("media", "stepsWebview.js");
    assert.strictEqual((js.match(/projection: projectionId\(\)/g) ?? []).length, 3);
    assert.strictEqual((js.match(/rowVer: rowVerOf\(/g) ?? []).length, 3);
  });
});
