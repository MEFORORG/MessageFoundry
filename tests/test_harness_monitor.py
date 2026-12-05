# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The harness Monitor tab: it builds disconnected, and observes a running engine over the API.

Like ``test_console_client``, this starts a real managed app (engine + API, auth disabled) in a
background uvicorn thread, then drives the GUI panel: connecting starts the off-thread poller,
which must populate the live connections table, and the reused message list must show the
delivered message with its disposition.
"""

from __future__ import annotations

import contextlib
import gc
import socket
import ssl
import sys
import threading
import time
import weakref
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn

from messagefoundry.config.settings import EgressSettings

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QInputDialog, QLineEdit  # noqa: E402

from harness import monitor  # noqa: E402
from harness.monitor import MonitorPanel  # noqa: E402
from messagefoundry.api import create_managed_app  # noqa: E402
from messagefoundry.api.auth_models import CurrentUser, LoginResponse  # noqa: E402
from messagefoundry.apiclient import (  # noqa: E402
    ApiError,
    EngineClient,
    IdpStepUpRequired,
    StepUpRequired,
)

ADT = "MSH|^~\\&|APP|FAC|RAPP|RFAC|20260604||ADT^A01|MSG1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"

#: How long the fixture waits for uvicorn to report ``started``. A module constant so the
#: leak regression below can drive the timeout path in well under a second instead of forty.
#: Match the scenarios fixture's single bring-up allowance; do not retry a slow lifespan.
_START_TIMEOUT_SECONDS = 40.0


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def _write_config(config_dir: Path, inbox: Path, outdir: Path) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    inbox.mkdir(parents=True, exist_ok=True)
    module = f'''\
from messagefoundry import File, Send, handler, inbound, outbound, router

inbound("in", File(directory="{inbox.as_posix()}", pattern="*.hl7", poll_seconds=0.05), router="r")
outbound("archive", File(directory="{outdir.as_posix()}", filename="{{MSH-10}}.hl7"))


@router("r")
def route(msg):
    return ["h"]


@handler("h")
def handle(msg):
    return Send("archive", msg)
'''
    (config_dir / "cfg.py").write_text(module, encoding="utf-8")


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    with _serve(tmp_path) as served:
        yield served


@pytest.fixture
def tls_server(tmp_path: Path) -> Iterator[tuple[str, Path, str]]:
    """The same engine served over TLS with the pair a stock engine mints for itself (ADR 0172),
    minted by the engine's own code. Yields the cert path to pin."""
    from messagefoundry.api.tls import ensure_api_tls_material
    from messagefoundry.config.settings import ApiSettings

    material = ensure_api_tls_material(ApiSettings(host="127.0.0.1"), state_dir=tmp_path)
    assert material is not None and material[1] is not None
    cert, key = material[0], material[1]
    with _serve(tmp_path, cert=cert, key=key) as (url, inbox):
        yield url, inbox, cert


@contextlib.contextmanager
def _serve(
    tmp_path: Path, *, cert: str | None = None, key: str | None = None
) -> Iterator[tuple[str, Path]]:
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    _write_config(tmp_path / "config", inbox, outdir)
    app = create_managed_app(
        db_path=tmp_path / "console.db",
        config_dir=tmp_path / "config",
        poll_interval=0.05,
        allow_no_auth=True,  # the monitor reads the API with no session
        egress_settings=EgressSettings(deny_by_default=False),
    )
    port = _free_port()
    uv = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            ssl_certfile=cert,
            ssl_keyfile=key,
        )
    )
    thread = threading.Thread(target=uv.run, daemon=True)
    thread.start()
    # The try opens HERE, immediately after the thread exists, not after the wait succeeds.
    # The start timeout used to raise from outside it, so the one exit path that fires on a
    # loaded machine -- the flaky one -- left a live uvicorn thread holding a bound port and an
    # open handle under `tmp_path` for the rest of the pytest worker's life (BACKLOG #1515).
    # `test_harness_scenarios.server` already had this right; this is that shape.
    try:
        deadline = time.monotonic() + _START_TIMEOUT_SECONDS
        while True:
            if not thread.is_alive():
                raise RuntimeError(f"monitor server exited during startup (api_port={port})")
            if uv.started:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(
                    f"monitor server startup timed out after {_START_TIMEOUT_SECONDS:g}s "
                    f"(api_port={port})"
                )
            time.sleep(min(0.05, remaining))
        yield f"{'https' if cert else 'http'}://127.0.0.1:{port}", inbox
    finally:
        uv.should_exit = True
        thread.join(timeout=10)


@pytest.fixture(scope="module")
def qapp() -> Any:
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def _spin(qapp: Any, predicate: Any, what: str, deadline: float, context: Any = None) -> None:
    """Pump the Qt event loop until ``predicate()`` holds, or the SHARED ``deadline`` passes.

    Takes an absolute deadline rather than a per-call timeout because this test makes two sequential
    waits, and two independent budgets fail where one shared budget would not: a first wait that eats
    25s of its own 30s allowance still hands the second a full fresh 30s, so the pair can blow the
    watchdog with most of it unspent — while a single budget simply absorbs the slow stage.

    ``what`` names the condition and ``context`` (called only on failure) reports live panel state,
    including the status label — which carries ``poll failed: …`` when the background poller is
    erroring. Both waits used to raise the same bare "condition not met within timeout", so four CI
    failures never revealed which stage stalled, and the diagnosis had to start from nothing.
    """
    start = time.time()
    while not predicate():
        if time.time() > deadline:
            detail = f" | {context()}" if context is not None else ""
            raise AssertionError(
                f"{what}: still false after {time.time() - start:.1f}s "
                f"(shared budget exhausted){detail}"
            )
        qapp.processEvents()
        time.sleep(0.05)


def test_poller_cancel_abandons_remaining_calls(qapp: Any) -> None:
    # low-25: a cancel (set from the GUI thread before the blocking stop) must short-circuit the
    # 3-call poll so shutdown waits at most for the one call already on the wire.
    from harness.monitor import MonitorPoller

    poller = MonitorPoller("http://127.0.0.1:1", None)

    class CountingClient:
        def __init__(self, poller: MonitorPoller) -> None:
            self.calls: list[str] = []
            self._poller = poller

        def stats(self) -> Any:
            self.calls.append("stats")
            self._poller.request_cancel()  # cancel arrives mid-poll, after the first call
            return type("S", (), {"outbox_by_status": {}})()

        def connections(self) -> list[Any]:
            self.calls.append("connections")
            return []

        def list_dead_letters(self, **k: Any) -> Any:
            self.calls.append("dead")
            return type("D", (), {"dead_letters": []})()

    client = CountingClient(poller)
    poller._client = client  # type: ignore[assignment]
    try:
        emitted: list[Any] = []
        poller.snapshot.connect(lambda s: emitted.append(s))
        poller._poll()
        assert client.calls == ["stats"]  # cancel skipped connections + dead-letters
        assert emitted == []  # and no snapshot was emitted

        # A cancel before the poll even starts makes it a no-op.
        poller._cancelled = True
        client.calls.clear()
        poller._poll()
        assert client.calls == []
    finally:
        # The poller and its client hold each other: a cycle only the cyclic collector frees, on
        # whatever thread runs it next, and a Qt object destroyed off the GUI thread can strand
        # its timers.
        poller._client = None


class _DeadLetterRefusingClient:
    """Serves stats and connections, and refuses the dead-letter read for a step-up, as the
    engine's PHI-read gate does for a host the session has not verified from."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def stats(self) -> Any:
        self.calls.append("stats")
        return SimpleNamespace(outbox_by_status={"PENDING": 1})

    def connections(self) -> list[Any]:
        self.calls.append("connections")
        return []

    def list_dead_letters(self, **_k: Any) -> Any:
        self.calls.append("dead")
        raise StepUpRequired("step-up required", status=403)


def test_a_dead_letter_step_up_refusal_is_handed_to_the_gui_thread_once(qapp: Any) -> None:
    """RED when: the poller's GET /dead-letters, refused for a step-up its handler-less client
    cannot prompt for, fails the whole poll on every tick instead of asking the GUI thread for a
    proof (BACKLOG #8525 item 10). Stats and connections are still polled meanwhile."""
    from harness.monitor import MonitorPoller

    poller = MonitorPoller("http://127.0.0.1:1", None)
    client = _DeadLetterRefusingClient()
    poller._client = client  # type: ignore[assignment]
    snapshots: list[Any] = []
    failures: list[str] = []
    step_ups: list[Any] = []
    poller.snapshot.connect(snapshots.append)
    poller.failed.connect(failures.append)
    poller.step_up_required.connect(step_ups.append)
    try:
        poller._poll()
        poller._poll()
        assert failures == []
        assert step_ups == [None]  # once, with the refusal's action: a session-window gate here
        assert client.calls == ["stats", "connections", "dead", "stats", "connections"]
        assert [s.dead_letters for s in snapshots] == [None, None]
        assert snapshots[0].stats == {"PENDING": 1}
    finally:
        poller._client = None  # the poller and its client hold each other, as above


class _DeadLetterView:
    """A panel with the connected view's Dead Letters tab and note, wired as ``_build_inner``
    wires them, a poller whose signals reach it as ``_start_poller`` connects them, and a password
    prompt that records each opening. ``_stop_poller`` and ``_start_poller`` are stubbed to count
    the restart a re-proof makes, without a thread."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, answer: tuple[str, bool], *, refuse: bool = False
    ) -> None:
        from PySide6.QtWidgets import QLabel, QTabWidget, QWidget

        from harness.monitor import MonitorPoller

        self.prompts: list[str] = []
        self.restarts = 0

        def get_text(_parent: object, _title: str, label: str, *_a: object) -> tuple[str, bool]:
            self.prompts.append(label)
            return answer

        def stop(panel: MonitorPanel) -> None:
            panel._poller = None
            panel._drop_dead_letter_hold()  # what the real _stop_poller does with the hold

        def start(panel: MonitorPanel) -> None:
            self.restarts += 1

        monkeypatch.setattr(QInputDialog, "getText", get_text)
        monkeypatch.setattr(MonitorPanel, "_stop_poller", stop)
        monkeypatch.setattr(MonitorPanel, "_start_poller", start)
        self.panel = MonitorPanel()
        self.client = _ReauthClient(refuse=refuse)
        self.panel._client = self.client  # type: ignore[assignment]
        self.panel._dead_note = QLabel()
        self.panel._dead_note.setVisible(False)
        self.tabs = QTabWidget()
        self.tabs.addTab(QWidget(), "Live")
        dead = QWidget()
        self.tabs.addTab(dead, "Dead Letters")
        self.panel._watch_dead_letter_tab(self.tabs, dead)
        self.tabs.resize(400, 200)
        self.tabs.show()
        self.poller = MonitorPoller("http://127.0.0.1:1", None)
        self.panel._poller = self.poller
        self.poller.step_up_required.connect(self.panel._on_poll_step_up)
        self.poller.idp_step_up_required.connect(self.panel._on_poll_idp_step_up)

    @property
    def note(self) -> Any:
        assert self.panel._dead_note is not None
        return self.panel._dead_note

    def click_dead_letters_tab(self, qapp: Any) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtTest import QTest

        bar = self.tabs.tabBar()
        QTest.mouseClick(bar, Qt.MouseButton.LeftButton, pos=bar.tabRect(1).center())
        qapp.processEvents()

    def close(self) -> None:
        self.tabs.close()
        self.tabs.deleteLater()
        self.panel._poller = None
        self.panel._client = None
        self.panel._dead_note = None
        self.panel.shutdown()


@pytest.mark.parametrize("on_the_tab", [False, True], ids=["elsewhere", "on-dead-letters"])
def test_a_background_dead_letter_step_up_opens_no_prompt(
    qapp: Any, monkeypatch: pytest.MonkeyPatch, on_the_tab: bool
) -> None:
    """RED when: the poller's refused dead-letter read pops a modal password prompt by itself, so a
    stray Enter typed elsewhere would submit a wrong password that counts toward the re-proof
    budget and the lockout (BACKLOG #8525). It is noted above the table instead, naming the act
    that asks, whichever tab is showing when it arrives."""
    view = _DeadLetterView(monkeypatch, ("", False))
    try:
        if on_the_tab:
            view.tabs.setCurrentIndex(1)
            qapp.processEvents()
        view.poller.step_up_required.emit("message_open")
        qapp.processEvents()
        assert view.prompts == []
        assert not view.note.isHidden()
        assert view.note.text().startswith("Dead letters are not being refreshed:")
        assert "Dead Letters tab" in view.note.text()
    finally:
        view.close()


@pytest.mark.parametrize("how", ["click", "click-current"])
def test_opening_the_dead_letters_tab_asks_for_the_password_once(
    qapp: Any, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """RED when: a click on the Dead Letters tab, switching to it or while it is already showing,
    does not ask for the held read's re-proof, or a click that switches to it asks twice (BACKLOG
    #8525). A keyboard tab change asks nothing (PR 3658 hold; the test below)."""
    view = _DeadLetterView(monkeypatch, ("", False))
    try:
        if how == "click-current":
            view.tabs.setCurrentIndex(1)
            qapp.processEvents()
        view.poller.step_up_required.emit("message_open")
        qapp.processEvents()
        assert view.prompts == []
        view.click_dead_letters_tab(qapp)
        assert view.tabs.currentIndex() == 1
        assert view.prompts == ["Reading the dead letters needs your password again:"]
    finally:
        view.close()


@pytest.mark.parametrize("key", ["ctrl-tab", "arrow"])
def test_a_keyboard_tab_change_to_dead_letters_opens_no_prompt(
    qapp: Any, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """RED when: reaching the Dead Letters tab by keyboard (Ctrl+Tab, or an arrow key on the tab
    bar) opens the modal password prompt, so the keys typed next and an Enter could post a wrong
    password that spends the re-proof budget and counts toward lockout (PR 3658 hold). The tab
    shows, the note still names the click that asks, and nothing is asked."""
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    view = _DeadLetterView(monkeypatch, ("", False))
    try:
        view.poller.step_up_required.emit("message_open")
        qapp.processEvents()
        if key == "ctrl-tab":
            QTest.keyClick(view.tabs, Qt.Key.Key_Tab, Qt.KeyboardModifier.ControlModifier)
        else:
            QTest.keyClick(view.tabs.tabBar(), Qt.Key.Key_Right)
        for _ in range(5):
            qapp.processEvents()
        assert view.tabs.currentIndex() == 1
        assert view.prompts == []
        assert not view.note.isHidden()
        assert "Dead Letters tab" in view.note.text()
    finally:
        view.close()


def test_a_re_proof_from_the_tab_restarts_the_poller_and_clears_the_note(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a re-proof made from the Dead Letters tab does not post the refusal's action,
    restart the poller on the rotated session, or clear the note once the restarted poller's read
    lands; or the note goes before that read, over an old table; or the next visit asks again
    though nothing is held (BACKLOG #8525)."""
    from harness.monitor import MonitorPoller, MonitorSnapshot

    view = _DeadLetterView(monkeypatch, ("typed-pw", True))
    try:
        view.poller.step_up_required.emit("message_open")
        qapp.processEvents()
        view.click_dead_letters_tab(qapp)
        assert view.client.passwords == ["typed-pw"]
        assert view.client.purposes == ["message_open"]
        assert view.restarts == 1
        assert not view.note.isHidden()
        assert view.note.text().startswith("Dead letters are not refreshed yet:")
        view.tabs.setCurrentIndex(0)
        view.click_dead_letters_tab(qapp)
        assert len(view.prompts) == 1
        # The restarted poller's first read lands.
        table = SimpleNamespace(
            begin_populate=lambda: None, setRowCount=lambda _n: None, end_populate=lambda: None
        )
        view.panel._stats = SimpleNamespace(setText=lambda _t: None)  # type: ignore[assignment]
        view.panel._live_table = view.panel._dead_table = table  # type: ignore[assignment]
        view.panel._poller = MonitorPoller("http://127.0.0.1:1", None)
        view.panel._on_snapshot(MonitorSnapshot(stats={}, connections=[], dead_letters=[]))
        assert view.note.isHidden()
    finally:
        view.panel._stats = view.panel._live_table = view.panel._dead_table = None
        view.close()


@pytest.mark.parametrize(
    ("refuse", "reason"),
    [
        (False, "Dead letters are not being refreshed: the engine wants your password again"),
        (True, "Dead letters are not being refreshed: re-verification failed."),
    ],
    ids=["declined", "refused"],
)
def test_a_declined_or_refused_re_proof_leaves_the_note_and_asks_on_the_next_visit(
    qapp: Any, monkeypatch: pytest.MonkeyPatch, refuse: bool, reason: str
) -> None:
    """RED when: a declined or refused re-proof hides the note, so an old table reads as current,
    or the next visit to the tab does not ask again (BACKLOG #8525)."""
    answer = ("typed-pw", True) if refuse else ("", False)
    view = _DeadLetterView(monkeypatch, answer, refuse=refuse)
    try:
        view.poller.step_up_required.emit(None)
        qapp.processEvents()
        view.click_dead_letters_tab(qapp)
        assert len(view.prompts) == 1
        assert view.restarts == 0
        assert not view.note.isHidden()
        assert view.note.text().startswith(reason)
        view.tabs.setCurrentIndex(0)
        view.click_dead_letters_tab(qapp)
        assert len(view.prompts) == 2
    finally:
        view.close()


def test_a_stopping_pollers_refused_read_is_not_handed_over(qapp: Any) -> None:
    """RED when: a dead-letter read refused after the panel cancelled its poller still emits the
    refusal, which the panel could then hold for a poller that holds nothing (BACKLOG #8525)."""
    from harness.monitor import MonitorPoller

    poller = MonitorPoller("http://127.0.0.1:1", None)
    client = _DeadLetterRefusingClient()
    step_ups: list[Any] = []
    poller.step_up_required.connect(step_ups.append)
    poller.request_cancel()
    assert poller._read_dead_letters(client) is None  # type: ignore[arg-type]
    assert step_ups == [] and client.calls == ["dead"]


def test_a_dead_letter_read_that_lands_drops_the_hold(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a dead-letter read that lands hides the note but keeps the refusal, so the next
    visit to the tab asks for a password nothing waits on (BACKLOG #8525)."""
    from harness.monitor import MonitorSnapshot

    view = _DeadLetterView(monkeypatch, ("typed-pw", True))
    table = SimpleNamespace(
        begin_populate=lambda: None, setRowCount=lambda _n: None, end_populate=lambda: None
    )
    try:
        view.poller.step_up_required.emit("message_open")
        qapp.processEvents()
        view.panel._stats = SimpleNamespace(setText=lambda _t: None)  # type: ignore[assignment]
        view.panel._live_table = view.panel._dead_table = table  # type: ignore[assignment]
        view.panel._on_snapshot(MonitorSnapshot(stats={}, connections=[], dead_letters=[]))
        assert view.note.isHidden()
        view.click_dead_letters_tab(qapp)
        assert view.prompts == []
    finally:
        view.panel._stats = view.panel._live_table = view.panel._dead_table = None
        view.close()


def test_a_stopped_pollers_step_up_is_ignored(qapp: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """A poller stopped since, as on a reconnect, may hold another session's refusal: it is
    neither noted nor asked for."""
    from harness.monitor import MonitorPoller

    view = _DeadLetterView(monkeypatch, ("typed-pw", True))
    stale = MonitorPoller("http://127.0.0.1:1", None)
    stale.step_up_required.connect(view.panel._on_poll_step_up)
    stale.idp_step_up_required.connect(view.panel._on_poll_idp_step_up)
    try:
        stale.step_up_required.emit("message_open")
        stale.idp_step_up_required.emit("step up at the identity provider")
        qapp.processEvents()
        view.click_dead_letters_tab(qapp)
        assert view.prompts == []
        assert view.note.isHidden()
    finally:
        view.close()


def test_an_idp_dead_letter_hold_is_noted_and_never_prompts(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: an oidc session's dead-letter hold is only a status line the next act overwrites,
    not the note above the table, or opening the tab asks for a password the engine would refuse
    for that session (BACKLOG #8525)."""
    view = _DeadLetterView(monkeypatch, ("typed-pw", True))
    try:
        view.poller.idp_step_up_required.emit("step up at the identity provider")
        qapp.processEvents()
        assert not view.note.isHidden()
        assert view.note.text().startswith(
            "Dead letters are not being refreshed: step up at the identity provider."
        )
        assert "read again on a reconnect" in view.note.text()
        view.click_dead_letters_tab(qapp)
        assert view.prompts == []
    finally:
        view.close()


def test_an_idp_step_up_of_the_dead_letter_read_is_said_once_and_held(qapp: Any) -> None:
    """RED when: an oidc session's dead-letter refusal, which only the web console can answer,
    fails the whole poll on every tick, or is not handed to the panel's note (BACKLOG #8525)."""
    from harness.monitor import MonitorPoller

    class IdpRefusingClient(_DeadLetterRefusingClient):
        def list_dead_letters(self, **_k: Any) -> Any:
            self.calls.append("dead")
            raise IdpStepUpRequired("step up at the identity provider", status=403)

    poller = MonitorPoller("http://127.0.0.1:1", None)
    client = IdpRefusingClient()
    poller._client = client  # type: ignore[assignment]
    snapshots: list[Any] = []
    failures: list[str] = []
    step_ups: list[Any] = []
    idp: list[str] = []
    poller.snapshot.connect(snapshots.append)
    poller.failed.connect(failures.append)
    poller.step_up_required.connect(step_ups.append)
    poller.idp_step_up_required.connect(idp.append)
    try:
        poller._poll()
        poller._poll()
        assert step_ups == [] and failures == []
        assert idp == ["step up at the identity provider"]
        assert client.calls == ["stats", "connections", "dead", "stats", "connections"]
        assert [s.dead_letters for s in snapshots] == [None, None]
    finally:
        poller._client = None


def test_a_poller_restart_fault_after_a_re_proof_still_answers_true(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a poller restart that raises after reauth() rotated the session escapes the step-up
    handler, so the main client's refused action is never repeated though the proof was made, and
    the stopped poll goes unreported (BACKLOG #8525)."""
    from PySide6.QtWidgets import QLabel

    panel = MonitorPanel()
    client = _ReauthClient()
    panel._client = client  # type: ignore[assignment]
    panel._dead_note = QLabel()
    panel._dead_note.setVisible(False)

    def broken_start(self: MonitorPanel) -> None:
        raise RuntimeError("no thread")

    monkeypatch.setattr(MonitorPanel, "_stop_poller", lambda self: None)
    monkeypatch.setattr(MonitorPanel, "_start_poller", broken_start)
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: ("typed-pw", True))
    try:
        assert panel._step_up() is True
        assert client.passwords == ["typed-pw"]
        assert panel._status.text().startswith("re-verified, but polling stopped (RuntimeError)")
        # The status line goes with the next act's report, so the dead-letter note keeps it.
        assert not panel._dead_note.isHidden()
        assert panel._dead_note.text() == (
            "Dead letters are not being refreshed: polling stopped after a re-verification. "
            "Reconnect to resume."
        )
    finally:
        panel._client = None
        panel._dead_note = None
        panel.shutdown()


def test_the_pollers_step_up_signal_reaches_the_panel(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``_start_poller`` wires both signals, so a refusal is held for the operator's next visit to
    the Dead Letters tab, an identity-provider one is not, and neither opens a prompt."""
    from harness._console_widgets import StepUpRefusal

    asked: list[str | None] = []

    def step_up(self: MonitorPanel, action: str | None = None, **_kw: Any) -> bool:
        asked.append(action)
        return False

    monkeypatch.setattr(MonitorPanel, "_step_up", step_up)
    panel = MonitorPanel()
    panel._client = SimpleNamespace(  # type: ignore[assignment]
        base_url="http://127.0.0.1:1", token=None, token_generation=0
    )
    try:
        panel._start_poller()
        poller = panel._poller
        assert poller is not None
        poller.step_up_required.emit("message_open")
        assert panel._dead_refusal == StepUpRefusal("message_open")
        poller.idp_step_up_required.emit("step up at the identity provider")
        assert panel._dead_refusal is None
        qapp.processEvents()
        assert asked == []
    finally:
        panel._stop_poller()
        panel._client = None
        panel.shutdown()


def test_monitor_panel_builds_disconnected(qapp: Any) -> None:
    panel = MonitorPanel()
    assert panel._client is None
    assert panel._body.currentIndex() == 0  # the "not connected" placeholder
    # The engine always serves TLS (ADR 0172), so an http default names a socket that never answers.
    assert panel._url.text().startswith("https://")
    panel.shutdown()  # safe to call when never connected


class _ReauthClient:
    """Records what ``reauth`` was given, and refuses it when told to."""

    token_generation = (
        0  # what ask_step_up reads to tell a fault after the re-proof from one before
    )

    def __init__(self, refuse: bool = False) -> None:
        self.refuse = refuse
        self.passwords: list[str] = []
        self.purposes: list[str | None] = []

    def reauth(self, password: str, *, purpose: str | None = None) -> None:
        self.passwords.append(password)
        self.purposes.append(purpose)
        if self.refuse:
            raise ApiError("re-verification failed", status=403)


@pytest.mark.parametrize(
    ("answer", "refuse", "expected", "restarts"),
    [
        (("typed-pw", True), False, True, 1),  # re-proved: the poller moves to the new token
        (("", False), False, False, 0),  # cancelled: nothing is sent
        # Refused: the reauth error rises out of the action that asked, so its report names the
        # real cause, and the poller is left on the untouched old session.
        (("typed-pw", True), True, None, 0),
    ],
)
def test_the_step_up_handler_re_proves_and_restarts_the_poller(
    qapp: Any,
    monkeypatch: pytest.MonkeyPatch,
    answer: tuple[str, bool],
    refuse: bool,
    expected: bool | None,
    restarts: int,
) -> None:
    """Vault BACKLOG #2625: reload and purge take a proof bound to their action, which a sign-in
    does not mint, so the harness answers the step-up refusal with a masked password prompt. The
    re-proof rotates the session, so the poller, which holds its own copy of the token, restarts."""
    panel = MonitorPanel()
    client = _ReauthClient(refuse=refuse)
    panel._client = client  # type: ignore[assignment]
    started: list[int] = []
    # On the class: an instance patch would leave a bound method in the panel's own dict on undo.
    monkeypatch.setattr(MonitorPanel, "_stop_poller", lambda self: None)
    monkeypatch.setattr(MonitorPanel, "_start_poller", lambda self: started.append(1))
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: answer)
    try:
        if expected is None:
            with pytest.raises(ApiError, match="re-verification failed"):
                panel._step_up()
        else:
            assert panel._step_up() is expected
        assert client.passwords == ([answer[0]] if answer[1] and answer[0] else [])
        # As the client's handler it names no purpose: reauth takes the action the client stashed.
        assert client.purposes == [None] * len(client.passwords)
        assert len(started) == restarts
    finally:
        panel._client = None
        panel.shutdown()


def test_a_search_step_up_during_a_purge_prompt_mints_no_purge_grant(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused message search can reach the GUI thread through the Purge prompt's nested event
    loop. Its re-proof must not post the purge action the client stashed for that prompt, which
    would mint a purge grant from a password typed for the search and leave the purge's own reauth
    with no purpose."""
    import json

    bodies: list[dict[str, object]] = []
    purges: list[int] = []

    def _send(request: httpx.Request, *args: object, **kwargs: object) -> httpx.Response:
        if request.url.path == "/me/reauth":
            bodies.append(json.loads(request.content))
            return httpx.Response(200, json={"token": "rotated"}, request=request)
        purges.append(1)
        if len(purges) == 1:
            headers = {"X-Step-Up-Required": "1", "X-Step-Up-Action": "purge"}
            return httpx.Response(403, json={"detail": "refused"}, headers=headers, request=request)
        return httpx.Response(200, json={}, request=request)

    client = EngineClient("http://127.0.0.1:8765")
    client._http.send = _send  # type: ignore[method-assign]
    panel = MonitorPanel()
    panel._client = client
    client.set_step_up_handler(panel._step_up)
    monkeypatch.setattr(MonitorPanel, "_stop_poller", lambda self: None)
    monkeypatch.setattr(MonitorPanel, "_start_poller", lambda self: None)
    prompts: list[int] = []
    nested: list[bool] = []

    def prompt(*_a: object, **_k: object) -> tuple[str, bool]:
        prompts.append(1)
        if len(prompts) == 1:
            # The search's step-up, as the messages panel would call it from inside this prompt.
            nested.append(panel._step_up())
        return ("typed-pw", True)

    monkeypatch.setattr(QInputDialog, "getText", prompt)
    try:
        client._request("POST", "/connections/c/purge")
        assert nested == [False]
        assert len(prompts) == 1
        assert [b.get("purpose") for b in bodies] == ["purge"]
        assert len(purges) == 2  # the purge's own re-proof carried its grant, and the retry ran
    finally:
        panel._client = None
        panel.shutdown()
        client.close()


def test_the_step_up_handler_refuses_off_the_gui_thread(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Qt dialog built off the GUI thread can crash the process. Every worker read goes through
    the handler-less polling client, and this is the second guard: called from any other thread,
    the handler declines without opening a dialog or sending anything."""
    panel = MonitorPanel()
    client = _ReauthClient()
    panel._client = client  # type: ignore[assignment]
    monkeypatch.setattr(
        QInputDialog, "getText", lambda *a, **k: pytest.fail("a dialog opened off the GUI thread")
    )
    answers: list[bool] = []
    worker = threading.Thread(target=lambda: answers.append(panel._step_up()))
    try:
        worker.start()
        worker.join(10)
        assert answers == [False] and client.passwords == []
    finally:
        panel._client = None
        panel.shutdown()


class _MustChangeClient:
    """Answers ``me()`` like an authed engine does before sign-in: a 401."""

    def me(self) -> None:
        raise ApiError("not authenticated", status=401)


def _must_change_dialog(expires_at: float | None) -> type:
    class _Dialog:
        def __init__(self, client: object, parent: object = None) -> None:
            self.must_change_password = True
            self.credential_expires_at = expires_at

        def exec(self) -> bool:
            return True

    return _Dialog


@pytest.mark.parametrize(
    ("expires_at", "stated"),
    [
        (1.8e9, "Your temporary password stops working at 2027-01-15 08:00:00Z."),
        (None, None),  # control: no deadline is owed, so none is stated
        (1e15, None),  # a deadline the clock cannot render states nothing rather than raising
    ],
)
def test_the_must_change_message_states_the_temporary_passwords_deadline(
    qapp: Any, monkeypatch: pytest.MonkeyPatch, expires_at: float | None, stated: str | None
) -> None:
    # BACKLOG #2009 (ASVS 6.4.5): the harness reads the deadline the engine's login response carries
    # and states it where it refuses to connect, in the web console's own stamp and advice.
    monkeypatch.setattr(monitor, "LoginDialog", _must_change_dialog(expires_at))
    panel = MonitorPanel()
    try:
        assert panel._ensure_auth(_MustChangeClient()) is False  # type: ignore[arg-type]
        text = panel._status.text()
        assert text.startswith("Account must change its password before use")
        if stated is None:
            assert "stops working" not in text
        else:
            assert stated in text and "ask an administrator to reset it" in text
    finally:
        panel.shutdown()


class _RefusedClient:
    """Stands in for the ``EngineClient`` that ``_connect`` builds, and records what it is asked.

    It is reachable, answers ``me()`` with a 401 so the panel prompts for a sign-in, and holds
    ``token`` as the dialog left it."""

    def __init__(self, token: str | None, logout_fails: bool) -> None:
        self.token = token
        self.calls: list[str] = []
        self._logout_fails = logout_fails

    def health(self) -> None:
        self.calls.append("health")

    def me(self) -> None:
        self.calls.append("me")
        raise ApiError("not authenticated", status=401)

    def logout(self) -> None:
        self.calls.append("logout")
        self.token = None
        if self._logout_fails:
            raise ApiError("engine unreachable")

    def close(self) -> None:
        self.calls.append("close")


def _cancelled_dialog(client: object, parent: object = None) -> Any:
    class _Dialog:
        must_change_password = False
        session_may_remain = False

        def exec(self) -> bool:
            return False

    return _Dialog()


@pytest.mark.parametrize(
    ("dialog", "token", "logout_fails", "expected"),
    [
        (_must_change_dialog(None), "tok-must-change", False, ["health", "me", "logout", "close"]),
        (_must_change_dialog(None), "tok-must-change", True, ["health", "me", "logout", "close"]),
        (_cancelled_dialog, None, False, ["health", "me", "close"]),  # control: nothing to end
    ],
    ids=["must-change", "must-change-logout-fails", "cancelled"],
)
def test_a_refused_connect_ends_the_session_the_sign_in_left(
    qapp: Any,
    monkeypatch: pytest.MonkeyPatch,
    dialog: Any,
    token: str | None,
    logout_fails: bool,
    expected: list[str],
) -> None:
    """BACKLOG #2091. A must-change sign-in hands the client a live session the panel will not use.

    RED when: ``_connect`` closes the client without logging that session out first, so it stays
    live until it expires; when a failed logout escapes, or skips the close; or when a cancelled
    sign-in, which holds no session, sends a logout anyway. The engine lets a must-change session
    reach ``/auth/logout`` (``messagefoundry/api/security.py``, ``_MUST_CHANGE_EXEMPT_PATHS``)."""
    client = _RefusedClient(token, logout_fails)
    monkeypatch.setattr(monitor, "EngineClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(monitor, "LoginDialog", dialog)
    panel = MonitorPanel()
    try:
        panel._connect()
        assert client.calls == expected
        assert panel._client is None
    finally:
        panel.shutdown()


class _SignedInClient(_RefusedClient):
    """Signed in already (``me`` answers), and its polling client cannot be built."""

    def me(self) -> None:
        self.calls.append("me")

    def for_polling(self) -> None:
        self.calls.append("for_polling")
        raise ApiError("cannot load TLS material")


def test_a_connect_whose_polling_client_fails_ends_its_session(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #2625 built the message panels' polling client during connect. When that fails,
    the panel stays disconnected, and the session the sign-in left is ended before the client is
    dropped, as the must-change refusal does (BACKLOG #2091)."""
    client = _SignedInClient("tok-live", logout_fails=False)
    monkeypatch.setattr(monitor, "EngineClient", lambda *args, **kwargs: client)
    panel = MonitorPanel()
    try:
        panel._connect()
        assert client.calls == ["health", "me", "for_polling", "logout", "close"]
        assert panel._client is None and panel._poll_client is None
        assert "cannot load TLS material" in panel._status.text()
    finally:
        panel.shutdown()


class _LoginClient:
    """Answers the dialog's two calls: no provider list, then a must-change sign-in."""

    def __init__(self, expires_at: float | None) -> None:
        self._expires_at = expires_at

    def providers(self) -> None:
        raise ApiError("unreachable", status=503)

    def login(self, *args: object, **kwargs: object) -> LoginResponse:
        return LoginResponse(
            token="t",
            must_change_password=True,
            user=CurrentUser(
                user_id="u", username="op", auth_provider="local", roles=[], permissions=[]
            ),
            credential_expires_at=self._expires_at,
        )


def _settle_login(qapp: Any, dialog: Any) -> None:
    """The dialog's engine calls run off the GUI thread (BACKLOG #5946); wait for them to land."""
    deadline = time.time() + 10
    while dialog._busy and time.time() < deadline:
        qapp.processEvents()
        time.sleep(0.005)
    assert not dialog._busy


_MAY_REMAIN = "sign-in cancelled, but a session may stay valid until it expires"


@pytest.mark.parametrize(
    ("outcome", "status", "logouts"),
    [
        ("logged-out", "sign-in cancelled", 1),
        ("logout-failed", _MAY_REMAIN, 1),
        ("logout-401", "sign-in cancelled", 1),
        ("sign-in-no-reply", _MAY_REMAIN, 0),
        ("sign-in-refused", "sign-in cancelled", 0),
    ],
    ids=["logged-out", "logout-failed", "logout-401", "sign-in-no-reply", "sign-in-refused"],
)
def test_a_cancel_during_sign_in_wins_and_the_monitor_does_not_connect(
    qapp: Any, monkeypatch: pytest.MonkeyPatch, outcome: str, status: str, logouts: int
) -> None:
    """A Cancel pressed while the sign-in is in flight is held until it answers. If the sign-in
    then succeeds, the dialog is still rejected: the monitor does not connect, and it ends the
    session the client was handed. When that logout fails, the status bar says the session may
    stay valid until it expires. A 401 on the logout means the session has already ended, so it
    does not. A sign-in with no reply (status None) leaves the outcome unknown, so it does; a
    sign-in the engine refused made no session, so it does not."""
    from harness import _login

    login_gate = threading.Event()

    class _Client:
        def __init__(self, *_a: object, **_k: object) -> None:
            self.token: str | None = None
            self.logouts = 0
            self.polled = 0

        def health(self) -> None:
            pass

        def me(self) -> None:
            raise ApiError("sign in", status=401)

        def providers(self) -> None:
            raise ApiError("unreachable", status=503)

        def login(self, *_a: object, **_k: object) -> LoginResponse:
            if not login_gate.wait(10):
                raise TimeoutError("login gate never opened")
            if outcome == "sign-in-no-reply":
                raise ApiError("timed out waiting for the engine", status=None)
            if outcome == "sign-in-refused":
                raise ApiError("refused", status=403)
            self.token = "t"
            return LoginResponse(
                token="t",
                must_change_password=False,
                user=CurrentUser(
                    user_id="u", username="op", auth_provider="local", roles=[], permissions=[]
                ),
            )

        def logout(self) -> None:
            self.logouts += 1
            self.token = None
            if outcome == "logout-failed":
                raise ApiError("engine unreachable", status=None)
            if outcome == "logout-401":
                raise ApiError("not signed in", status=401)

        def for_polling(self) -> Any:
            self.polled += 1
            raise ApiError("must not be reached", status=None)

        def close(self) -> None:
            pass

    clients: list[_Client] = []

    def make_client(*a: object, **k: object) -> _Client:
        clients.append(_Client(*a, **k))
        return clients[-1]

    class _CancellingDialog(_login.LoginDialog):
        def exec(self) -> int:
            # Stands in for the operator: sign in, press Cancel while it is in flight, and the
            # sign-in then succeeds.
            _settle_login(qapp, self)
            self._username.setText("op")
            self._password.setText("pw")
            self._attempt()
            self.reject()
            login_gate.set()
            _settle_login(qapp, self)
            return int(self.result())

    monkeypatch.setattr(monitor, "EngineClient", make_client)
    monkeypatch.setattr(monitor, "LoginDialog", _CancellingDialog)
    panel = MonitorPanel()
    try:
        panel._connect()
        assert panel._client is None
        assert panel._status.text() == status
        assert clients and clients[0].polled == 0
        assert clients[0].logouts == logouts and clients[0].token is None
    finally:
        login_gate.set()
        panel.shutdown()


def test_the_login_dialog_carries_the_deadline_the_engine_returned(qapp: Any) -> None:
    # The monitor states only what the dialog hands back, so the hand-off is its own link.
    from harness._login import LoginDialog

    dialog = LoginDialog(_LoginClient(1.8e9))  # type: ignore[arg-type]
    _settle_login(qapp, dialog)
    dialog._username.setText("op")
    dialog._password.setText("pw")
    dialog._attempt()
    _settle_login(qapp, dialog)
    assert dialog.must_change_password is True
    assert dialog.credential_expires_at == 1.8e9


def test_a_mistyped_cert_path_is_reported_not_raised(qapp: Any, tmp_path: Path) -> None:
    # The Cert field is free text. A path that does not load must land in the status label; it used
    # to escape the Connect slot as a raw FileNotFoundError, so the tab silently did nothing.
    panel = MonitorPanel()
    panel._cacert.setText(str(tmp_path / "missing.pem"))
    panel._connect_btn.click()
    try:
        assert panel._client is None
        assert "cannot load TLS material" in panel._status.text()
    finally:
        panel.shutdown()


def _refuse_like_truststore() -> None:
    """Raise the way truststore does when the OS trust store refuses a certificate on Windows: bind
    the error to a local, then raise it, so this frame and the error hold each other."""
    err = ssl.SSLCertVerificationError("root certificate is not trusted by the trust provider")
    raise err from None


def _refusing_transport(request: httpx.Request) -> httpx.Response:
    try:
        _refuse_like_truststore()
    except ssl.SSLCertVerificationError as exc:
        # httpcore re-raises with `from None`, so the refusal is reachable through __context__ only.
        raise httpx.ConnectError(str(exc), request=request) from None
    raise AssertionError("unreachable")


def test_a_refused_certificate_leaves_no_panel_in_a_reference_cycle(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Windows CI leg's module guard (``tests/conftest.py``) found the Cert-blank TLS control's
    panel freed only by the cyclic collector. The refusal's frame-and-error cycle reached the panel
    by ``f_back`` through ``EngineClient._request`` into ``_connect``. ``_release_raising_frames``
    in ``messagefoundry/apiclient/client.py`` has the mechanism.

    RED when: ``EngineClient._request`` keeps the locals of the frames that raised a transport error,
    so the panel outlives its last reference with automatic collection off."""
    real = EngineClient

    def client_on_a_refusing_transport(*args: Any, **kwargs: Any) -> Any:
        client = real(*args, **kwargs)
        client._http.close()
        client._http = httpx.Client(
            base_url=client.base_url, transport=httpx.MockTransport(_refusing_transport)
        )
        return client

    monkeypatch.setattr(monitor, "EngineClient", client_on_a_refusing_transport)
    # Automatic collection is already off: the module-scoped guard in tests/conftest.py applies to
    # every module that defines `qapp`, this one included, even when this test runs alone.
    assert not gc.isenabled()
    panel = MonitorPanel()
    alive = weakref.ref(panel)
    try:
        panel._url.setText("http://127.0.0.1:1")
        panel._connect_btn.click()
        assert panel._client is None
        assert "root certificate is not trusted" in panel._status.text()
    finally:
        panel.shutdown()
        del panel
    assert alive() is None, "the refused connect left the panel reachable only by a cycle"


@pytest.mark.timeout(120)
def test_monitor_reaches_a_tls_engine_only_with_its_minted_cert_pinned(
    qapp: Any, tls_server: tuple[str, Path, str]
) -> None:
    """A stock engine serves a certificate it minted itself, which no trust store holds. The Cert
    field is the only way the tab can reach it, and the pin must reach the off-thread poller too:
    it builds its own client, so a pin applied only to the GUI client would connect and then fail
    every poll."""
    url, inbox, cert = tls_server
    (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))

    # CONTROL: the same engine with the field blank verifies against the OS store and is refused.
    # Without this, the pass below could come from verification having been switched off.
    blank = MonitorPanel()
    blank._url.setText(url)
    blank._connect_btn.click()
    try:
        assert blank._client is None
        status = blank._status.text().lower()
        assert "certificate" in status or "ssl" in status
    finally:
        blank.shutdown()

    panel = MonitorPanel()
    panel._url.setText(url)
    panel._cacert.setText(cert)
    panel._connect_btn.click()
    try:
        assert panel._client is not None, panel._status.text()
        assert not panel._cacert.isEnabled()  # a live connection's pin cannot be edited under it
        _spin(
            qapp,
            lambda: _live_rows(panel) > 0,
            "poller populated the live table over the pinned TLS hop",
            time.time() + 60,
            lambda: f"status={panel._status.text()!r}",
        )
    finally:
        panel.shutdown()
    assert panel._cacert.isEnabled()


# Override the global 60s per-test watchdog: the two waits share a 60s budget, and fixture/engine
# startup sits outside it, so a slow-but-passing CI run could otherwise brush the 60s cap.
#
# NO reruns=2 here any more, deliberately. It was added to let this "self-heal" within a run, on the
# theory that it was a residual timing flake on loaded Windows runners. It was not: the message list
# was livelocking (MessagesPanel._apply discarded every snapshot as superseded while this test polled
# refresh() at 50ms — see tests/test_console_messages_refresh.py), which is why neither 10s→30s nor the
# reruns ever fixed it. That is now fixed at the source. Keeping the retry would only hide the next real
# defect the same way it hid this one, and would make the fix unmeasurable — a masked failure looks
# exactly like a working one.
#
# The comment this replaced blamed "BACKLOG #17". That is the py3.11 pytest/aiosqlite cancellation
# deadlock, OBSOLETE since the 3.14-only migration and unrelated to anything here — a wrong citation
# that survived long enough to be copied into new files. This defect has no backlog entry.
@pytest.mark.timeout(120)
def test_monitor_observes_engine(qapp: Any, server: tuple[str, Path]) -> None:
    url, inbox = server
    (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))

    panel = MonitorPanel()
    panel._url.setText(url)
    panel._connect_btn.click()  # connects (auth disabled) and starts the off-thread poller
    deadline = time.time() + 60  # ONE budget spanning both waits, not 30s each
    try:
        assert panel._client is not None
        # Vault BACKLOG #2625: the main client carries a Qt step-up handler, so the message panels,
        # whose reads run on worker threads, must read through the handler-less polling client.
        assert panel._poll_client is not None and panel._poll_client is not panel._client
        assert panel._poll_client._step_up_handler is None
        assert panel._messages is not None and panel._messages._poll is panel._poll_client
        assert panel._detail is not None and panel._detail._poll is panel._poll_client
        # BACKLOG #8525: the connected view watches its own Dead Letters tab for the visit that
        # answers a held dead-letter refusal.
        assert panel._tabs is not None and panel._dead_page is not None
        assert panel._tabs.tabText(panel._tabs.indexOf(panel._dead_page)) == "Dead Letters"

        def ctx() -> str:
            """Failure-path only. The status label carries 'poll failed: …' when the background
            poller is erroring, which is otherwise invisible to this test."""
            return f"live_rows={_live_rows(panel)} status={panel._status.text()!r}"

        # The poller runs on its own thread; processEvents() delivers its queued snapshot.
        _spin(
            qapp, lambda: _live_rows(panel) > 0, "live connections table populated", deadline, ctx
        )
        # The reused message list shows the delivered message with a disposition.
        _spin(qapp, lambda: _has_message(panel, qapp), "delivered message in list", deadline, ctx)
    finally:
        panel.shutdown()
    assert panel._client is None and panel._poll_client is None


@pytest.mark.timeout(120)
def test_monitor_observes_a_message_that_arrives_after_connect(
    qapp: Any, server: tuple[str, Path]
) -> None:
    """The deterministic form of what CI kept hitting, and the reason this looked like a flake at all.

    The sibling test writes the message BEFORE the panel connects, so the single initial ``refresh()``
    in ``_build_inner`` normally renders it and the polling path below is never exercised at all. That
    race is the whole difference between local and CI: a fast machine wins it every time, a loaded
    runner lost it about a third of the time and then hit a livelock no timeout could escape.

    Connecting first makes the initial snapshot empty by construction, so the message can ONLY appear
    via the 50ms ``refresh()`` polling — exercising the path that used to discard every snapshot.
    """
    url, inbox = server
    panel = MonitorPanel()
    panel._url.setText(url)
    panel._connect_btn.click()
    (inbox / "a.hl7").write_bytes(
        ADT.encode("utf-8")
    )  # only AFTER the initial refresh has gone out

    deadline = time.time() + 60
    try:
        assert panel._client is not None
        _spin(
            qapp,
            lambda: _has_message(panel, qapp),
            "message arriving after connect appears in list",
            deadline,
            lambda: f"status={panel._status.text()!r}",
        )
    finally:
        panel.shutdown()


def _live_rows(panel: MonitorPanel) -> int:
    return panel._live_table.rowCount() if panel._live_table is not None else 0


def _has_message(panel: MonitorPanel, qapp: Any) -> bool:
    if panel._messages is None:
        return False
    panel._messages.refresh()  # user-initiated re-query (GUI thread)
    qapp.processEvents()
    return panel._messages._table.rowCount() > 0


# --- BACKLOG #1515: the fixture's own teardown ---------------------------------------------------


class _NeverStartingServer:
    """A uvicorn.Server stand-in whose ``started`` never flips, so the fixture hits its timeout.

    ``run`` blocks until ``should_exit`` is set, which is exactly how the real server's thread
    behaves -- so if the fixture forgets to set it, the thread stays alive and the assertion below
    catches the leak rather than a shutdown that happened for some other reason.
    """

    def __init__(self, config: Any) -> None:
        self.started = False
        self.should_exit = False

    def run(self) -> None:
        while not self.should_exit:
            time.sleep(0.01)


def test_server_fixture_stops_its_thread_when_startup_times_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The timeout path must tear the thread down, not raise past it.

    A leaked uvicorn thread is a daemon: it survives the test, keeps its port bound and keeps a
    handle open under `tmp_path`, and nothing reports it. The fixture is the thing under test here,
    so it is driven directly as a generator.
    """
    monkeypatch.setattr(uvicorn, "Server", _NeverStartingServer)
    monkeypatch.setattr(uvicorn, "Config", lambda *a, **k: None)
    monkeypatch.setattr(sys.modules[__name__], "_START_TIMEOUT_SECONDS", 0.3)

    before = {t.ident for t in threading.enumerate()}
    gen = server.__wrapped__(tmp_path)  # type: ignore[attr-defined]
    with pytest.raises(RuntimeError, match="server startup timed out"):
        next(gen)

    leaked = [t for t in threading.enumerate() if t.ident not in before and t.is_alive()]
    # join(timeout=10) has already run inside the fixture's finally, so a thread still alive here
    # was never asked to stop.
    assert leaked == [], f"the fixture leaked {len(leaked)} live thread(s): {leaked}"


# --- the second factor a sign-in still owes (BACKLOG #5568) -----------------


def _mfa_pending_dialog(client: object, parent: object = None) -> Any:
    """A sign-in the engine accepted with ``mfa_required``: the session is pending a second factor."""

    class _Dialog:
        must_change_password = False
        mfa_required = True

        def exec(self) -> bool:
            return True

    return _Dialog()


class _MfaPendingClient(_RefusedClient):
    """Holds the MFA-pending session the sign-in left. ``GOOD`` is the one code it verifies; any
    other is a 401, as the engine answers a wrong code. ``totp`` is whether the account has an
    authenticator enrolled, and ``refusal``, when set, is what every verify raises instead."""

    GOOD = "123456"

    def __init__(
        self,
        *,
        totp: bool = True,
        refusal: ApiError | None = None,
        status_error: ApiError | None = None,
    ) -> None:
        super().__init__("tok-pending", logout_fails=False)
        self.codes: list[str] = []
        self.polling_token: str | None = None
        self._totp = totp
        self._refusal = refusal
        self._status_error = status_error

    def mfa_status(self) -> Any:
        self.calls.append("mfa_status")
        if self._status_error is not None:
            raise self._status_error
        return SimpleNamespace(enabled=self._totp)

    def verify_mfa(self, code: str) -> None:
        self.calls.append("verify_mfa")
        self.codes.append(code)
        if self._refusal is not None:
            raise self._refusal
        if code != self.GOOD:
            raise ApiError("invalid code", status=401)
        self.token = "tok-verified"

    def for_polling(self) -> None:
        # Records the session the polling client would take, then stops _connect there, so a test
        # reads everything up to the point the panel adopts a verified session.
        self.calls.append("for_polling")
        self.polling_token = self.token
        raise ApiError("stop here")


def _answer(monkeypatch: pytest.MonkeyPatch, answer: tuple[str, bool]) -> list[tuple[Any, ...]]:
    """Answer the code prompt with ``answer``, and return the arguments each prompt was shown."""
    shown: list[tuple[Any, ...]] = []

    def get_text(*args: Any, **kwargs: Any) -> tuple[str, bool]:
        shown.append(args)
        return answer

    monkeypatch.setattr(QInputDialog, "getText", get_text)
    return shown


def test_an_mfa_pending_sign_in_verifies_the_code_before_connecting(
    qapp: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``_ensure_auth`` ignores the dialog's ``mfa_required`` and connects on the pending
    session, whose every poll and action the engine refuses until a second factor is verified; or
    when the polling client is built before the verify rotates the session."""
    client = _MfaPendingClient()
    monkeypatch.setattr(monitor, "EngineClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(monitor, "LoginDialog", _mfa_pending_dialog)
    shown = _answer(monkeypatch, (" 123456 ", True))
    panel = MonitorPanel()
    try:
        panel._connect()
        assert client.codes == ["123456"]
        assert client.calls[:5] == ["health", "me", "mfa_status", "verify_mfa", "for_polling"]
        assert client.polling_token == "tok-verified"
        # The code is a secret, masked as the step-up password prompt masks its own.
        assert QLineEdit.EchoMode.Password in shown[0]
    finally:
        panel.shutdown()


@pytest.mark.parametrize(
    ("client_kwargs", "answer", "codes", "status"),
    [
        ({}, ("", False), [], "no second factor"),
        ({}, ("   ", True), [], "no second factor"),
        ({}, ("000000", True), ["000000"], "second factor refused: invalid code"),
        (
            {"refusal": ApiError("session ended; sign in again", status=401)},
            ("123456", True),
            ["123456"],
            "session ended; sign in again",
        ),
        (
            {"refusal": ApiError("the directory could not confirm it", status=403)},
            ("123456", True),
            ["123456"],
            "the directory could not confirm it",
        ),
        (
            {"refusal": ApiError("could not reach engine: timed out")},
            ("123456", True),
            ["123456"],
            "second factor outcome unknown: could not reach engine",
        ),
        ({"totp": False}, None, [], "enrol an authenticator"),
        (
            {"status_error": ApiError("engine unavailable", status=503)},
            None,
            [],
            "engine unavailable",
        ),
    ],
    ids=[
        "cancelled",
        "blank",
        "wrong-code",
        "session-ended",
        "refused",
        "reply-lost",
        "no-authenticator",
        "status-unreadable",
    ],
)
def test_an_unverified_second_factor_ends_the_pending_session(
    qapp: Any,
    monkeypatch: pytest.MonkeyPatch,
    client_kwargs: dict[str, Any],
    answer: tuple[str, bool] | None,
    codes: list[str],
    status: str,
) -> None:
    """RED when: a sign-in whose second factor was never verified still connects, or leaves the
    pending session live when the panel drops the client (BACKLOG #2091's rule, for this case); or
    when an account with no authenticator, which no code can verify, is asked for one."""
    client = _MfaPendingClient(**client_kwargs)
    monkeypatch.setattr(monitor, "EngineClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(monitor, "LoginDialog", _mfa_pending_dialog)
    if answer is None:
        monkeypatch.setattr(
            QInputDialog, "getText", lambda *a, **k: pytest.fail("asked for a code no one has")
        )
    else:
        _answer(monkeypatch, answer)
    panel = MonitorPanel()
    try:
        panel._connect()
        assert client.codes == codes
        assert [c for c in client.calls if c not in ("mfa_status", "verify_mfa")] == [
            "health",
            "me",
            "logout",
            "close",
        ]
        assert panel._client is None
        assert status in panel._status.text()
    finally:
        panel.shutdown()
