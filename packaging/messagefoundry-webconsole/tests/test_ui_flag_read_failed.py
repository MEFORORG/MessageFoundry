# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A failed flag read reads as unknown on the dashboard, never as no flags (BACKLOG #2623).

``ConnectionRow.flagged`` is ``None`` when the store's read failed. Taken for ``False``, that would
hide every row under Flagged only, on an empty page with no reason given, and every row's toggle
would post ``flagged=true`` until the read recovered: a value derived from a read that failed.
``tests/test_connection_audit_writes.py`` pins the ``None``. These tests pin what the console does
with it. The filter tests run the REAL ``static/app.js`` under Node with a fake DOM, because a text
grep of the source cannot tell which rows it hides.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from _node_app_js import HARNESS_TEST_TIMEOUT_S, NODE, NodeHarness

from messagefoundry.api.models import ConnectionRow
from messagefoundry_webconsole.pages import connections as connection_pages

#: Marks a test that runs the harness. The run bound, the cold-start warm-up, the hang breaker and
#: this timeout are explained once, in _node_app_js.py; the timeout stays off the tests that do not.
_harness_test_timeout = pytest.mark.timeout(HARNESS_TEST_TIMEOUT_S)


#: Loads app.js against just enough of a browser for the connections filter and the toolbar, one row
#: per given ``data-flagged`` value, then runs the steps: ``"click"`` clicks select-all, ``"swap"``
#: replaces the table as a poll does, firing the observers in the order the page registered them,
#: ``"flip"`` flips Flagged only and fires its change event, ``{"tick": value}`` clicks that row's
#: box, and ``{"query": text}`` types into the filter. Prints which values stayed visible and which
#: are selected.
_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [appPath, valuesJson, flaggedOnlyJson, stepsJson] = process.argv.slice(2);
const makeRows = () => JSON.parse(valuesJson).map((value) => {
  const row = { value, style: {}, textContent: `row ${value}` };
  row.cb = {
    value,
    checked: false,
    getAttribute(name) { return name === "data-flagged" ? value : null; },
    hasAttribute(name) { return name === "data-mf-conns-cb"; },
    closest() { return row; },
  };
  row.querySelector = () => row.cb;
  return row;
});
let rows = makeRows();
const all = {
  checked: false,
  indeterminate: false,
  hasAttribute(name) { return name === "data-mf-conns-all"; },
};
const listeners = {};
const poll = {
  querySelectorAll(sel) {
    return sel === "tbody tr" ? rows : rows.map((r) => r.cb);
  },
  querySelector() { return all; },
  addEventListener(type, fn) { listeners[type] = fn; },
  dispatchEvent(event) { listeners[event.type]?.(event); },
};
const input = { value: "", addEventListener(_type, fn) { input.onInput = fn; } };
const flaggedOnly = {
  checked: JSON.parse(flaggedOnlyJson),
  addEventListener(_type, fn) { flaggedOnly.onChange = fn; },
};
const toolbar = { querySelector() { return null; } };
const hooks = {
  "[data-poll]": poll,
  "[data-mf-conns-filter]": input,
  "[data-mf-conns-flagged]": flaggedOnly,
  "[data-mf-conns-toolbar]": toolbar,
};
const document = {
  querySelector(sel) { return hooks[sel] ?? null; },
  querySelectorAll() { return []; },
  getElementById() { return null; },
  addEventListener() {},
  body: { classList: { contains() { return false; } } },
};
const observers = [];
class FakeObserver {
  constructor(fn) { observers.push(fn); }
  observe() {}
}
const sandbox = {
  document,
  window: { addEventListener() {}, location: {} },
  location: { protocol: "https:", host: "ops.example" },
  MutationObserver: FakeObserver,
  Set,
  Date,
  Math,
  JSON,
  Object,
  Event: class { constructor(type) { this.type = type; } },
  parseInt,
  setInterval() { return 1; },
  clearInterval() {},
  setTimeout() { return 1; },
  clearTimeout() {},
  fetch() { return new Promise(() => {}); },
};
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(appPath, "utf8"), sandbox);
for (const step of JSON.parse(stepsJson)) {
  if (step === "click") {
    all.checked = !all.checked;
    listeners.change({ target: all });
  } else if (step === "swap") {
    rows = makeRows();
    all.checked = false;
    all.indeterminate = false;
    observers.forEach((fn) => fn());
  } else if (step === "flip") {
    flaggedOnly.checked = !flaggedOnly.checked;
    flaggedOnly.onChange();
  } else if ("query" in step) {
    input.value = step.query;
    input.onInput();
  } else {
    const { cb } = rows.find((r) => r.value === step.tick);
    cb.checked = !cb.checked;
    listeners.change({ target: cb });
  }
}
console.log(JSON.stringify({
  visible: rows.filter((r) => r.style.display !== "none").map((r) => r.value),
  selected: rows.filter((r) => r.cb.checked).map((r) => r.value),
  header: all.checked,
  indeterminate: all.indeterminate,
}));
"""


@pytest.fixture(scope="module")
def harness(tmp_path_factory: pytest.TempPathFactory) -> NodeHarness:
    path = tmp_path_factory.mktemp("flag_read_failed") / "harness.js"
    # No steps: the warm-up loads app.js and clicks nothing, so a hang in a handler under
    # test is charged to a test's run, not to the cold start.
    return NodeHarness(path, _HARNESS, '["1"]', "true", "[]")


def _run_app_js(
    harness: NodeHarness,
    *,
    flagged_only: bool,
    values: tuple[str, ...] = ("1", "0", "unknown"),
    steps: tuple[str | dict[str, str], ...] = ("click",),
    query: str = "",
) -> dict[str, Any]:
    if query:
        steps = ({"query": query}, *steps)
    result: dict[str, Any] = json.loads(
        harness.run(json.dumps(values), json.dumps(flagged_only), json.dumps(steps))
    )
    return result


def _row(*, flagged: bool | None, status: str = "running") -> ConnectionRow:
    return ConnectionRow.model_construct(
        role="destination",
        channel_id="IB_A",
        channel_name="IB_A",
        destination="OB_A",
        name="OB_A",
        status=status,
        direction="out",
        flagged=flagged,
        paused=False,
        waiting_for_reply=False,
        queue_depth=0,
        errored=0,
        alerts_active=0,
        read=0,
        written=0,
        idle_seconds=None,
    )


@pytest.mark.parametrize("status", ["running", "draining"])
def test_a_failed_read_offers_no_toggle(status: str) -> None:
    """RED when the row reads as unflagged: its form posts ``flagged=true``, from a failed read."""
    cell = str(connection_pages._flag_cell(_row(flagged=None, status=status)))
    assert "<form" not in cell
    assert 'name="flagged"' not in cell


@pytest.mark.parametrize("flagged", [False, True])
def test_a_read_that_answered_still_offers_the_toggle(flagged: bool) -> None:
    """The control: the toggle goes only for a failed read, and it still posts the opposite value."""
    cell = str(connection_pages._flag_cell(_row(flagged=flagged)))
    assert 'action="/ui/connections/OB_A/flag"' in cell
    assert f'name="flagged" value="{str(not flagged).lower()}"' in cell


@pytest.mark.parametrize(("flagged", "attribute"), [(None, "unknown"), (False, "0"), (True, "1")])
def test_the_row_tells_the_filter_which_of_the_three_it_is(
    flagged: bool | None, attribute: str
) -> None:
    fragment = str(connection_pages.connections_fragment([_row(flagged=flagged)]))
    assert f'data-flagged="{attribute}"' in fragment


def test_the_page_says_why_the_flags_are_missing() -> None:
    """An operator with no markers, no toggles and every row under Flagged only is told the cause
    on the page. The banner sits in the polled fragment, so it clears on the first read that
    answers."""
    failed = str(connection_pages.connections_fragment([_row(flagged=None)]))
    assert connection_pages.FLAGS_UNREAD_NOTICE in failed
    # Under Flagged only a failed read leaves select-all no row to take, so one click clears; the
    # hidden-row arm of test_a_click_with_no_row_to_take_clears_the_selection runs it (BACKLOG #2623).
    assert "one click on select-all clears the whole selection, hidden rows included" in failed
    answered = str(connection_pages.connections_fragment([_row(flagged=False)]))
    assert connection_pages.FLAGS_UNREAD_NOTICE not in answered
    assert connection_pages.FLAGS_UNREAD_NOTICE not in str(
        connection_pages.connections_fragment([])
    )


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_flagged_only_hides_only_a_row_known_to_be_unflagged(harness: NodeHarness) -> None:
    """RED when an unknown row is hidden: a failed read then empties the page under Flagged only.
    The ``"0"`` row is the control, so a pass is not a filter that stopped filtering."""
    assert _run_app_js(harness, flagged_only=True)["visible"] == ["1", "unknown"]


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_select_all_under_flagged_only_takes_no_row_of_unknown_flag(harness: NodeHarness) -> None:
    """A failed read keeps an unknown row on screen, so visibility alone would let one transient
    error sweep every connection into a bulk action the operator scoped to flagged rows. RED when
    select-all takes the ``"unknown"`` row."""
    assert _run_app_js(harness, flagged_only=True)["selected"] == ["1"]


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_select_all_with_flagged_only_off_takes_every_row(harness: NodeHarness) -> None:
    """The control: the skip belongs to the filter. With it off, the flag has no say."""
    assert _run_app_js(harness, flagged_only=False) == {
        "visible": ["1", "0", "unknown"],
        "selected": ["1", "0", "unknown"],
        "header": True,
        "indeterminate": False,
    }


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_a_select_all_that_took_nothing_leaves_its_box_clear(harness: NodeHarness) -> None:
    """RED when the box stays ticked: it then claims a selection that holds no row."""
    run = _run_app_js(harness, flagged_only=True, values=("unknown", "unknown"))
    assert run["selected"] == [] and run["header"] is False


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
@pytest.mark.parametrize(
    ("flagged_only", "values", "steps"),
    [
        (False, ("1", "0"), ("click", {"query": "no such row"}, "click")),
        (True, ("unknown", "0"), ({"tick": "unknown"}, "click")),
        (True, ("unknown", "x"), ({"tick": "x"}, {"query": "row unknown"}, "click")),
    ],
    ids=["every-row-hidden", "no-row-known-flagged", "a-hidden-row-in-a-failed-read"],
)
def test_a_click_with_no_row_to_take_clears_the_selection(
    harness: NodeHarness,
    flagged_only: bool,
    values: tuple[str, ...],
    steps: tuple[str | dict[str, str], ...],
) -> None:
    """RED when the box reads unticked here: such a click takes nothing and lands in the same state.
    With every row hidden, no box on the page could then clear the selection, and a bulk action
    would still reach it. The second arm pins that the rule has no exception for a row on screen:
    its own box could clear it, and the header clears it too. RED before the click when the box
    drops its mark: no row selected would then show on screen, and nothing would say a click clears."""
    held = _run_app_js(harness, flagged_only=flagged_only, values=values, steps=steps[:-1])
    assert held["selected"]
    assert held["header"] is True and held["indeterminate"] is True
    run = _run_app_js(harness, flagged_only=flagged_only, values=values, steps=steps)
    assert run["selected"] == []
    assert run["header"] is False and run["indeterminate"] is False


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
@pytest.mark.parametrize(
    "filtered",
    [{"flagged_only": True}, {"flagged_only": False, "query": "row 1"}],
    ids=["flagged-only", "typed-query"],
)
def test_a_filtered_select_all_keeps_its_box_ticked_and_the_next_click_clears(
    harness: NodeHarness, filtered: dict[str, Any]
) -> None:
    """RED when the box counts every rendered row: it clears as soon as it is clicked, and the next
    click selects again rather than clearing. Each arm hides a row: Flagged only hides the ``"0"``
    row and select-all skips ``"unknown"``, and the typed query hides everything but ``"1"``."""
    once = _run_app_js(harness, steps=("click",), **filtered)
    assert once["selected"] == ["1"] and once["header"] is True and once["indeterminate"] is False
    twice = _run_app_js(harness, steps=("click", "click"), **filtered)
    assert twice["selected"] == [] and twice["header"] is False


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_a_swap_leaves_a_filtered_select_all_ticked(harness: NodeHarness) -> None:
    """A poll replaces the table every few seconds, and the toolbar's observer runs before the
    filter hides the fresh rows. RED when the box is judged only there: every row then counts as
    takeable, so the box clears on the first tick and the next click selects again. Only a typed
    query can show this. Select-all reads Flagged only itself, so under that filter the order
    changes nothing, and the next test pins what that filter's own event does."""
    steps: tuple[str | dict[str, str], ...] = ({"query": "row 1"}, "click", "swap")
    swapped = _run_app_js(harness, flagged_only=False, steps=steps)
    assert swapped["selected"] == ["1"] and swapped["header"] is True
    cleared = _run_app_js(harness, flagged_only=False, steps=(*steps, "click"))
    assert cleared["selected"] == [] and cleared["header"] is False


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_flipping_flagged_only_judges_the_box_again(harness: NodeHarness) -> None:
    """RED when the filter's change event does not reach the box: it then reads the rows from
    before the flip until the next poll. Turned on, the ``"1"`` row is the only one select-all can
    take, and it is taken. Turned off, every row can be taken again."""
    steps: tuple[str | dict[str, str], ...] = ({"tick": "1"}, "flip")
    run = _run_app_js(harness, flagged_only=False, steps=steps)
    assert run["visible"] == ["1", "unknown"]
    assert run["header"] is True and run["indeterminate"] is False
    run = _run_app_js(harness, flagged_only=False, steps=(*steps, "flip"))
    assert run["visible"] == ["1", "0", "unknown"]
    assert run["header"] is False and run["indeterminate"] is True


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_a_part_selection_of_the_rows_it_can_take_reads_as_part(harness: NodeHarness) -> None:
    """The control: ticking the box is earned by every takeable row, not by any one of them."""
    run = _run_app_js(harness, flagged_only=False, steps=({"tick": "1"},))
    assert run["header"] is False and run["indeterminate"] is True
    run = _run_app_js(harness, flagged_only=True, values=("1", "unknown"), steps=({"tick": "1"},))
    assert run["header"] is True and run["indeterminate"] is False, "the only row it can take"


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_typing_a_filter_judges_the_box_again(harness: NodeHarness) -> None:
    """RED when only a click or a swap judges the box: it then reads the rows from before the
    filter moved until the next poll. A selected row the filter hides stays selected, so the box
    reads as part ticked rather than empty."""
    steps: tuple[dict[str, str], ...] = ({"tick": "1"}, {"query": "row 1"})
    run = _run_app_js(harness, flagged_only=False, values=("1", "0"), steps=steps)
    assert run["header"] is True and run["indeterminate"] is False
    steps = ({"tick": "0"}, {"query": "row 1"})
    run = _run_app_js(harness, flagged_only=False, values=("1", "0"), steps=steps)
    assert run["selected"] == ["0"] and run["visible"] == ["1"]
    assert run["header"] is False and run["indeterminate"] is True


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@_harness_test_timeout
def test_a_ticked_box_keeps_its_mark_for_a_selected_row_it_hides(harness: NodeHarness) -> None:
    """RED when the box reads plainly ticked: the operator then has no sign that a bulk action, and
    the next click, also reach a row the filter hides. The mark covers two opposite clicks. The
    first click here starts from it unticked, takes what it can and leaves the hidden row. The
    second starts from it ticked and clears both."""
    steps = ({"tick": "0"}, {"query": "row 1"}, "click")
    run = _run_app_js(harness, flagged_only=False, values=("1", "0"), steps=steps)
    assert run["selected"] == ["1", "0"] and run["visible"] == ["1"]
    assert run["header"] is True and run["indeterminate"] is True
    cleared = _run_app_js(harness, flagged_only=False, values=("1", "0"), steps=(*steps, "click"))
    assert cleared["selected"] == [] and cleared["header"] is False, "the hidden row goes too"
