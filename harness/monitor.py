# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Monitor tab: connect to a running engine and observe what it actually did with traffic.

The harness's other tabs only see the transport edge (an ACK, a file). This tab closes the loop
by reading the engine's own API ([`EngineClient`][messagefoundry.apiclient.EngineClient]):
live queue/connection stats, the message store with per-message disposition + delivery trail, and
the dead-letter queue (with replay). It also drives a `config/reload`.

Threading split (CLAUDE.md §10): the **background** stats/connections/dead-letter poll runs off the
GUI thread in :class:`MonitorPoller` (a slow/unreachable engine must never freeze the UI), and
emits a snapshot via signal. **User-initiated** calls (login, message browsing/detail, replay,
reload, connection control) run briefly on the GUI thread. It reuses the
:class:`~harness._console_widgets.MessagesPanel` / :class:`~harness._console_widgets.MessageDetailPanel`
view widgets, rehomed here from the retired desktop console (BACKLOG #103).
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from PySide6.QtCore import QEvent, QMetaObject, QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from harness._console_widgets import (
    ERROR_COLOR,
    ConfigurableTable,
    MessageDetailPanel,
    MessagesPanel,
    StepUpRefusal,
    ask_step_up,
    fmt_ts,
    log_fault,
)
from harness._login import LoginDialog
from messagefoundry.api.models import ConnectionRow, DeadLetterRow, PendingApprovalResponse
from messagefoundry.api_tls_source import GENERATED_CERT_NAME
from messagefoundry.apiclient import ApiError, EngineClient, IdpStepUpRequired, StepUpRequired

# https because the engine always serves TLS (ADR 0172). A stock engine's certificate is one it minted
# itself and no trust store holds it, so the bar beside the URL takes the PEM to pin.
_DEFAULT_URL = "https://127.0.0.1:8765"
_POLL_INTERVAL_MS = 1500

_LIVE_COLUMNS = [
    "Name",
    "Role",
    "Status",
    "Method",
    "Queue",
    "# Read",
    "# Written",
    "# Errored",
    "Peer",
    "Port",
]
_DEAD_COLUMNS = ["Failed at", "Channel", "Destination", "Attempts", "Control ID", "Type", "Error"]

# (role, channel_id, destination) identifies a connections row for control actions.
_RowKey = tuple[str, str, str]


def _fmt_int(n: int | None) -> str:
    return "—" if n is None else str(n)


@dataclass
class MonitorSnapshot:
    """One off-thread poll of the engine's observable state."""

    stats: dict[str, int]
    connections: list[ConnectionRow]
    # None when the dead letters were not read this tick: the read is held for a step-up (see
    # MonitorPoller._read_dead_letters), and the table keeps what it last showed.
    dead_letters: list[DeadLetterRow] | None


class MonitorPoller(QObject):
    """Polls stats/connections/dead-letters on a worker thread and emits a snapshot each tick.

    Built on the GUI thread, then ``moveToThread``'d; :meth:`start`/:meth:`stop` run in the
    worker's own event loop (which drives the :class:`QTimer`), so a slow or dead engine blocks
    only this thread, never the UI. It owns a private :class:`EngineClient` so it never shares a
    connection pool with the GUI-thread client.
    """

    snapshot = Signal(object)  # MonitorSnapshot
    failed = Signal(str)
    # The dead-letter read was refused for a step-up, which this handler-less client cannot prompt
    # for. Carries the refusal's StepUpRequired.action, a str or None, to the GUI thread.
    step_up_required = Signal(object)
    # The dead-letter read was refused for a step-up only the identity provider can give, through
    # the web console. Carries the refusal's text.
    idp_step_up_required = Signal(str)

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        interval_ms: int = _POLL_INTERVAL_MS,
        allow_insecure: bool = False,
        timeout: float = 3.0,
        cacert: str | None = None,
    ) -> None:
        super().__init__()
        self._base_url = base_url
        self._token = token
        self._interval_ms = interval_ms
        self._allow_insecure = allow_insecure
        self._cacert = cacert
        self._timeout = timeout
        self._client: EngineClient | None = None
        self._timer: QTimer | None = None
        self._cancelled = False  # set from the GUI thread to abandon an in-flight poll (low-25)
        self._dead_letters_held = False  # see _read_dead_letters

    @Slot()
    def start(self) -> None:
        try:
            self._client = EngineClient(
                self._base_url,
                timeout=self._timeout,
                allow_insecure=self._allow_insecure,
                cacert=self._cacert,
            )
            if self._token:
                self._client.set_token(self._token)
        except ApiError as exc:
            if self._client is not None:  # don't leak the httpx pool if set_token() failed
                self._client.close()
                self._client = None
            self.failed.emit(str(exc))
            return
        timer = QTimer(self)
        timer.timeout.connect(self._poll)
        timer.start(self._interval_ms)
        self._timer = timer
        self._poll()

    def request_cancel(self) -> None:
        """Signal an in-flight poll to abandon its remaining calls. Set from the GUI thread *before*
        the blocking ``stop()`` so shutdown waits at most for the one call already on the wire, not
        the full three-call cycle (the httpx timeout is per-phase, so a hung call can far exceed the
        nominal budget) — review low-25. A bare bool is safe to flip across threads under the GIL."""
        self._cancelled = True

    @Slot()
    def stop(self) -> None:
        self._cancelled = True
        if self._timer is not None:
            self._timer.stop()
            self._timer = None
        if self._client is not None:
            self._client.close()
            self._client = None

    def _poll(self) -> None:
        client = self._client
        if client is None or self._cancelled:
            return
        try:
            stats = client.stats().outbox_by_status
            if self._cancelled:
                return
            connections = client.connections()
            if self._cancelled:
                return
            dead_letters = self._read_dead_letters(client)
        except ApiError as exc:
            self.failed.emit(str(exc))
            return
        if self._cancelled:
            return
        self.snapshot.emit(
            MonitorSnapshot(stats=stats, connections=connections, dead_letters=dead_letters)
        )

    def _read_dead_letters(self, client: EngineClient) -> list[DeadLetterRow] | None:
        """Read the dead letters, or None when the read is refused for a step-up.

        ``GET /dead-letters`` is a PHI read, which the engine refuses with a step-up at least from
        a host the session has not verified from. This client has no handler to prompt, so the
        refusal goes to the GUI thread by :attr:`step_up_required`, once, where the panel notes it
        and asks for the password only on an act of the operator's (see
        ``MonitorPanel._on_poll_step_up``). The read is held for the rest of this poller's life
        rather than refused and asked for again every tick, while stats and connections are still
        polled. A re-proof restarts the poller on the new token, and the new poller reads the
        dead letters again (BACKLOG #8525)."""
        if self._dead_letters_held:
            return None
        try:
            return client.list_dead_letters(limit=200).dead_letters
        except StepUpRequired as exc:
            self._dead_letters_held = True
            if not self._cancelled:  # a stopping poller's refusal is not the panel's to hold
                self.step_up_required.emit(exc.action)
            return None
        except IdpStepUpRequired as exc:
            # Only the web console can answer this one, at the identity provider, so it is said
            # once and the read held, rather than failing the whole poll every tick.
            self._dead_letters_held = True
            if not self._cancelled:
                self.idp_step_up_required.emit(str(exc))
            return None


def _deadline_sentence(expires_at: float | None) -> str:
    """The temporary password's deadline as a sentence to append, or ``""`` when there is none.

    BACKLOG #2009 (ASVS 6.4.5). The engine's login response already carries the instant its sign-in
    gate refuses on, so the harness states it as the web console does: the same UTC stamp and the
    same advice. A deadline the clock cannot render states nothing rather than raising."""
    if expires_at is None:
        return ""
    try:
        when = datetime.fromtimestamp(expires_at, UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""
    return (
        f" Your temporary password stops working at {when}."
        " After that, ask an administrator to reset it."
    )


class MonitorPanel(QWidget):
    """Connect/login bar over a stacked body: a disconnected placeholder, or the live view."""

    def __init__(self, *, allow_insecure: bool = False) -> None:
        super().__init__()
        self._allow_insecure = allow_insecure
        self._client: EngineClient | None = None
        # The handler-less reader the message panels use off the GUI thread (see _build_inner).
        self._poll_client: EngineClient | None = None
        self._thread: QThread | None = None
        self._poller: MonitorPoller | None = None
        # The last poller stopped, kept alive until the next stop: a signal it queued before it
        # stopped is told from the current poller's by sender() identity, which a new poller
        # allocated at the freed one's address would pass.
        self._retired_poller: MonitorPoller | None = None
        # True while a step-up password prompt is up (see _step_up).
        self._step_up_open = False

        # Sub-widgets of the connected view (rebuilt per connect, so they bind the live client).
        self._stats: QLabel | None = None
        self._live_table: ConfigurableTable | None = None
        self._dead_table: ConfigurableTable | None = None
        # Says the Dead Letters table is not being refreshed, while the poller holds that read.
        self._dead_note: QLabel | None = None
        # The current poller's held dead-letter refusal, answered on the operator's next click on
        # the Dead Letters tab (see _on_poll_step_up); None when nothing waits on a password.
        self._dead_refusal: StepUpRefusal | None = None
        self._tabs: QTabWidget | None = None
        self._dead_page: QWidget | None = None
        self._messages: MessagesPanel | None = None
        self._detail: MessageDetailPanel | None = None

        self._url = QLineEdit(_DEFAULT_URL)
        self._cacert = QLineEdit()
        self._cacert.setPlaceholderText(f"{GENERATED_CERT_NAME} (blank = OS trust store)")
        self._cacert.setToolTip(
            f"PEM to trust for the engine API. A stock engine mints {GENERATED_CERT_NAME} beside "
            "its store database."
        )
        self._connect_btn = QPushButton("Connect")
        self._connect_btn.clicked.connect(self._toggle_connect)
        self._reload_btn = QPushButton("Reload config")
        self._reload_btn.setEnabled(False)
        self._reload_btn.clicked.connect(self._reload_config)
        self._status = QLabel("disconnected")
        # Plain text: the status carries the engine's own error and hold text, and a QLabel's
        # default AutoText would render a string that looks like HTML as rich text (ASVS 1.1.2).
        self._status.setTextFormat(Qt.TextFormat.PlainText)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Engine:"))
        bar.addWidget(self._url, stretch=1)
        bar.addWidget(QLabel("Cert:"))
        bar.addWidget(self._cacert, stretch=1)
        bar.addWidget(self._connect_btn)
        bar.addWidget(self._reload_btn)

        self._body = QStackedWidget()
        placeholder = QLabel("Not connected. Enter the engine API URL and press Connect.")
        placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._body.addWidget(placeholder)  # index 0

        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(self._body, stretch=1)
        layout.addWidget(self._status)

    # --- connect / disconnect ------------------------------------------------

    def _toggle_connect(self) -> None:
        if self._client is not None:
            self._disconnect()
        else:
            self._connect()

    def _connect(self) -> None:
        url = self._url.text().strip()
        try:
            client = EngineClient(
                url, timeout=4.0, allow_insecure=self._allow_insecure, cacert=self._cacert_path()
            )
        except ApiError as exc:
            self._set_status(str(exc), error=True)
            return
        try:
            client.health()  # reachable?
        except ApiError as exc:
            # An unverified minted cert fails here on a first connect, so close the pool it opened.
            client.close()
            self._set_status(str(exc), error=True)
            return
        if not self._ensure_auth(client):
            # A sign-in this panel will not use can leave the client holding a session, for example
            # a must-change one or one whose second factor was never verified. End it before
            # dropping the client, or it stays live until it expires (BACKLOG #2091, #5568). The
            # engine lets a must-change or an MFA-pending session reach /auth/logout. A cancelled
            # sign-in's dialog logs out itself, which clears the token, so this skips it.
            if client.token is not None:
                with contextlib.suppress(ApiError):
                    client.logout()
            client.close()
            return

        # Built before the panel adopts the client: it reloads the pinned certificate and can fail,
        # and a failure must leave the panel disconnected, not half-connected.
        try:
            poll_client = client.for_polling()
        except ApiError as exc:
            # End the session the sign-in just made before dropping the client, as the must-change
            # refusal above does, or it stays live until it expires (BACKLOG #2091).
            if client.token is not None:
                with contextlib.suppress(ApiError):
                    client.logout()
            client.close()
            self._set_status(str(exc), error=True)
            return
        self._client = client
        self._poll_client = poll_client
        # Vault BACKLOG #2625: reload and purge take a step-up proof bound to their action, which
        # a sign-in does not mint, so answer the engine's step-up refusal with a re-proof.
        client.set_step_up_handler(self._step_up)
        inner = self._build_inner()
        self._body.addWidget(inner)
        self._body.setCurrentWidget(inner)
        self._start_poller()

        self._connect_btn.setText("Disconnect")
        self._reload_btn.setEnabled(True)
        self._url.setEnabled(False)
        self._cacert.setEnabled(False)
        user = client.current_user
        who = f"{user.username} ({', '.join(user.roles) or 'no roles'})" if user else "no-auth"
        self._set_status(f"connected to {url} as {who}")

    def _ensure_auth(self, client: EngineClient) -> bool:
        """Return True if usable: a no-auth engine answers ``/auth/me`` directly; an authed one
        401/403s, so prompt sign-in via the :class:`LoginDialog`, then for the second factor the
        sign-in still owes, if any."""
        try:
            client.me()
            return True
        except ApiError as exc:
            if exc.status not in (401, 403):
                self._set_status(str(exc), error=True)
                return False
        dialog = LoginDialog(client, self)
        if not dialog.exec():
            if dialog.session_may_remain:
                self._set_status(
                    "sign-in cancelled, but a session may stay valid until it expires",
                    error=True,
                )
            else:
                self._set_status("sign-in cancelled")
            return False
        if dialog.must_change_password:
            # The token works but is restricted to the password-change routes, so every poll/action
            # would 403. Don't connect with it — the web console is where you rotate the password.
            self._set_status(
                "Account must change its password before use — do that in the web console first."
                + _deadline_sentence(dialog.credential_expires_at),
                error=True,
            )
            return False
        if dialog.mfa_required and not self._verify_second_factor(client):
            return False
        return client.token is not None

    def _verify_second_factor(self, client: EngineClient) -> bool:
        """Verify the second factor an accepted sign-in still owes (BACKLOG #5568).

        A user who leaves the dialog's code blank, or whose engine requires MFA, gets an
        MFA-pending session, on which the engine refuses every poll and action. When the account
        has an authenticator enrolled, ask once for a TOTP or recovery code and verify it. Return
        False when it has none (a passkey cannot answer here, and enrolment is the web console's),
        on a cancel or a blank answer, and on any refusal, naming the engine's reason; the caller
        then ends the pending session. ``verify_mfa`` rotates the session, and the polling client is
        built from the rotated token after this returns. A verify whose reply is lost is the one
        case that can strand a session: the engine may have rotated it, and the caller's logout
        then ends only the old token, so the status says the outcome is unknown."""
        try:
            totp_enrolled = client.mfa_status().enabled
        except ApiError as exc:
            self._set_status(str(exc), error=True)
            return False
        if not totp_enrolled:
            self._set_status(
                "Account needs a second factor, and this panel takes only an authenticator app "
                "code: enrol an authenticator in the web console first.",
                error=True,
            )
            return False
        code, ok = QInputDialog.getText(
            self,
            "Second factor required",
            "Enter the code from your authenticator app, or a recovery code:",
            QLineEdit.EchoMode.Password,
        )
        code = code.strip()
        if not ok or not code:
            self._set_status("sign-in cancelled: no second factor was entered")
            return False
        try:
            client.verify_mfa(code)
        except ApiError as exc:
            if exc.status is None:
                # No answer: the engine may have verified and rotated the session anyway.
                self._set_status(f"second factor outcome unknown: {exc}", error=True)
            else:
                self._set_status(f"second factor refused: {exc}", error=True)
            return False
        return True

    def _step_up(self, action: str | None = None, *, asks: str = "This action") -> bool:
        """Answer a step-up refusal (403 + ``X-Step-Up-Required``): ask for the password, masked,
        and re-prove it through ``EngineClient.reauth``, which adopts the re-keyed session. True
        once re-proved; the caller then repeats the refused call once.

        As the main client's step-up handler it is called with no ``action``, and ``reauth`` posts
        the action that client stashed for the refusal being answered, if it named one, so the
        grant is bound to it. A message panel whose worker read was refused through the
        handler-less polling client, and the background poller, pass that refusal's
        ``StepUpRequired.action`` instead, since the main client stashed nothing for it (BACKLOG
        #5945, #8525). For a session-window refusal that is None and no purpose is posted: the
        main client's stash holds an action only while its handler runs, and a call arriving then
        is declined below.

        ``asks`` names what needs the password, in the prompt: the dead-letter prompt opens on a
        click on the Dead Letters tab, not on an act that itself needs the password, so it says
        what it is for.

        The re-proof rotates the session, so the poller's copy of the old token is dead: it is
        restarted on the new one. A restart that fails is logged and reported, and True is still
        returned, since the proof was made and the refused call may be repeated under it (BACKLOG
        #8525). The password is passed straight to ``reauth`` and kept nowhere."""
        client = self._client
        # A dialog belongs on the GUI thread. Every worker read goes through the polling client,
        # which has no handler, so this is a second guard: refuse rather than build Qt off-thread.
        if client is None or QThread.currentThread() is not self.thread():
            return False
        if self._step_up_open:
            # One prompt at a time. The open prompt's nested event loop delivered a second
            # step-up, such as a refused message search arriving while a Purge prompt is up, and
            # its caller reports the refusal. Going ahead could mint a grant nobody proved for:
            # a call with no action would post the open prompt's stashed action as its purpose,
            # binding that action's grant to a password typed for another. A nested refusal
            # through the main client leaves the stash as it found it once this decline returns,
            # so the open prompt's own re-proof still posts its action (BACKLOG #8525).
            return False
        self._step_up_open = True
        try:
            password, ok = QInputDialog.getText(
                self,
                "Confirm it's you",
                f"{asks} needs your password again:",
                QLineEdit.EchoMode.Password,
            )
        finally:
            self._step_up_open = False
        if not ok or not password:
            return False
        # A refused re-proof raises out of the action that asked for it, so the action's own error
        # report names the real cause ("re-verification failed") rather than the original 403.
        client.reauth(password, purpose=action)
        try:
            self._stop_poller()
            self._start_poller()
        except Exception as exc:  # noqa: BLE001 -- the proof is made; say the poll stopped
            log_fault("monitor poller restart after a re-proof", exc)
            self._set_status(
                f"re-verified, but polling stopped ({type(exc).__name__}): reconnect to resume",
                error=True,
            )
            # The status line goes with the next act's report; the note stays with the table.
            self._note_dead_letters_held(
                "polling stopped after a re-verification", then="Reconnect to resume."
            )
        return True

    def _disconnect(self) -> None:
        self._stop_poller()
        # Stop the panels' background readers first, so none is mid-call on a closed client and no
        # late result reaches a widget that is about to go.
        for panel in (self._messages, self._detail):
            if panel is not None:
                panel.stop()
        if self._poll_client is not None:
            self._poll_client.close()
            self._poll_client = None
        if self._client is not None:
            with contextlib.suppress(ApiError):
                self._client.logout()
            self._client.close()
            self._client = None
        inner = self._body.widget(1)
        if inner is not None:
            self._body.removeWidget(inner)
            inner.deleteLater()
        self._stats = self._live_table = self._dead_table = self._dead_note = None
        self._tabs = self._dead_page = None
        self._messages = self._detail = None
        self._body.setCurrentIndex(0)
        self._connect_btn.setText("Connect")
        self._reload_btn.setEnabled(False)
        self._url.setEnabled(True)
        self._cacert.setEnabled(True)
        self._set_status("disconnected")

    def _cacert_path(self) -> str | None:
        """The pinned PEM, or None (blank field) to verify against the OS trust store."""
        return self._cacert.text().strip() or None

    def shutdown(self) -> None:
        """Stop the worker thread cleanly (called by the window on close)."""
        if self._client is not None:
            self._disconnect()

    # --- poller lifecycle ----------------------------------------------------

    def _start_poller(self) -> None:
        assert self._client is not None
        thread = QThread(self)
        # Short per-phase httpx timeout. _poll() makes 3 sequential calls; the timeout is per-phase
        # (connect/read/write), so a single hung call can exceed it — _stop_poller therefore also
        # cancels (low-25) so shutdown waits at most for the one call already on the wire.
        poller = MonitorPoller(
            self._client.base_url,
            self._client.token,
            allow_insecure=self._allow_insecure,
            timeout=1.5,
            cacert=self._cacert_path(),
        )
        poller.moveToThread(thread)
        thread.started.connect(poller.start)
        poller.snapshot.connect(self._on_snapshot)
        poller.failed.connect(self._on_poll_failed)
        poller.step_up_required.connect(self._on_poll_step_up)
        poller.idp_step_up_required.connect(self._on_poll_idp_step_up)
        self._thread = thread
        self._poller = poller
        thread.start()

    def _stop_poller(self) -> None:
        poller, thread = self._poller, self._thread
        self._poller = self._thread = None
        self._retired_poller = poller
        self._drop_dead_letter_hold()
        if poller is not None:
            # Cancel first (from this GUI thread) so an in-flight _poll abandons its remaining calls;
            # then the blocking stop() runs on the worker, stopping its QTimer and closing its
            # EngineClient *before* we quit the loop. A plain QueuedConnection races quit() and is
            # almost always skipped (the loop exits before draining the posted slot), leaking the
            # httpx pool. Safe from deadlock because sender/receiver are always different threads.
            poller.request_cancel()
            QMetaObject.invokeMethod(poller, "stop", Qt.ConnectionType.BlockingQueuedConnection)
        if thread is not None:
            thread.quit()
            if not thread.wait(8000):  # stop() already released resources; ensure the thread exits
                thread.terminate()
                thread.wait()

    def _drop_dead_letter_hold(self) -> None:
        """The held refusal was the stopped poller's: a restarted one reads the dead letters
        afresh. The note stays over the old table until that read lands (``_on_snapshot``), but
        no longer asks for a click that would now do nothing."""
        self._dead_refusal = None
        note = self._dead_note
        if note is not None and not note.isHidden():
            note.setText(
                "Dead letters are not refreshed yet: the table shows what it last read until the "
                "restarted poll reads them again. If it does not, reconnect."
            )

    # --- connected view ------------------------------------------------------

    def _build_inner(self) -> QWidget:
        assert self._client is not None
        tabs = QTabWidget()

        # Live: stats summary + read-only connections table + inbound/outbound control.
        self._stats = QLabel("…")
        self._stats.setTextFormat(Qt.TextFormat.PlainText)  # the engine names the stat keys
        self._live_table = ConfigurableTable(_LIVE_COLUMNS, settings_key="harness/monitor/live")
        start = QPushButton("Start")
        stop = QPushButton("Stop")
        restart = QPushButton("Restart")
        purge = QPushButton("Purge")
        start.clicked.connect(lambda: self._inbound_action(self._client.start_connection))
        stop.clicked.connect(lambda: self._inbound_action(self._client.stop_connection))
        restart.clicked.connect(lambda: self._inbound_action(self._client.restart_connection))
        purge.clicked.connect(self._purge_outbound)
        live_buttons = QHBoxLayout()
        for btn in (start, stop, restart, purge):
            live_buttons.addWidget(btn)
        live_buttons.addStretch(1)
        live = QWidget()
        live_layout = QVBoxLayout(live)
        live_layout.addWidget(self._stats)
        live_layout.addLayout(live_buttons)
        live_layout.addWidget(self._live_table, stretch=1)
        tabs.addTab(live, "Live")

        # Messages: reuse the console's filter list + detail pane (user-initiated, GUI thread).
        # Their reads run on worker threads, so they get a polling client: it shares the token but
        # carries no step-up handler, so a refusal there can never open a Qt dialog off the GUI
        # thread (vault BACKLOG #2625 gave the main client one). A step-up refusal of the content
        # search, the open or the body read is handed back to the GUI thread, which answers it with
        # the same re-proof, posting the action the refusal named, if any, as its purpose (BACKLOG
        # #5945).
        self._messages = MessagesPanel(
            self._client, poll_client=self._poll_client, step_up=self._step_up
        )
        self._detail = MessageDetailPanel(
            self._client, poll_client=self._poll_client, step_up=self._step_up
        )
        self._messages.message_selected.connect(self._detail.load)
        self._messages.error.connect(lambda m: self._set_status(m, error=True))
        self._detail.error.connect(lambda m: self._set_status(m, error=True))
        self._detail.changed.connect(self._messages.refresh)
        msg_split = QSplitter(Qt.Orientation.Horizontal)
        msg_split.addWidget(self._messages)
        msg_split.addWidget(self._detail)
        msg_split.setStretchFactor(0, 1)
        msg_split.setStretchFactor(1, 1)
        tabs.addTab(msg_split, "Messages")
        self._messages.refresh()

        # Dead letters: read-only table (snapshot-fed) + scoped/bulk replay.
        self._dead_table = ConfigurableTable(_DEAD_COLUMNS, settings_key="harness/monitor/dead")
        replay_sel = QPushButton("Replay selected destination")
        replay_all = QPushButton("Replay all")
        replay_sel.clicked.connect(self._replay_selected_dead)
        replay_all.clicked.connect(self._replay_all_dead)
        # Shown only while the poller holds the dead-letter read for a step-up nobody answered,
        # so an empty or old table is not read as the engine's current list (BACKLOG #8525).
        self._dead_note = QLabel()
        self._dead_note.setTextFormat(Qt.TextFormat.PlainText)
        self._dead_note.setStyleSheet(f"color: {ERROR_COLOR};")
        self._dead_note.setVisible(False)
        dead_buttons = QHBoxLayout()
        dead_buttons.addWidget(replay_sel)
        dead_buttons.addWidget(replay_all)
        dead_buttons.addStretch(1)
        dead = QWidget()
        dead_layout = QVBoxLayout(dead)
        dead_layout.addLayout(dead_buttons)
        dead_layout.addWidget(self._dead_note)
        dead_layout.addWidget(self._dead_table, stretch=1)
        tabs.addTab(dead, "Dead Letters")
        self._watch_dead_letter_tab(tabs, dead)

        return tabs

    def _watch_dead_letter_tab(self, tabs: QTabWidget, dead: QWidget) -> None:
        """Make a left click on the Dead Letters tab the act that answers a held dead-letter
        refusal, whether it switches to the tab or the tab is already showing. A keyboard tab
        change (Ctrl+Tab, or an arrow key on the tab bar) only shows the tab: a modal opened then
        would take the keys typed next, and an Enter would post a wrong password that spends the
        re-proof budget and counts toward lockout. The note above the table names the click.

        The click is read at its left-button release, not from ``tabBarClicked``, which fires on
        the press of any button and before a style that selects on release has switched."""
        self._tabs, self._dead_page = tabs, dead
        tabs.tabBar().installEventFilter(self)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        tabs = self._tabs
        if (
            tabs is not None
            and watched is tabs.tabBar()
            and event.type() == QEvent.Type.MouseButtonRelease
            and isinstance(event, QMouseEvent)
            and event.button() == Qt.MouseButton.LeftButton
            and tabs.widget(tabs.tabBar().tabAt(event.position().toPoint())) is self._dead_page
        ):
            self._ask_dead_letter_step_up_soon()
        return super().eventFilter(watched, event)

    def _ask_dead_letter_step_up_soon(self) -> None:
        """Ask once control is back in the event loop, not inside the tab bar's own handling of
        the release, so the tab bar finishes the click (a style that selects on release switches
        there) before the modal opens."""
        if self._dead_refusal is not None:
            QTimer.singleShot(0, self, self._ask_dead_letter_step_up)

    @Slot(object)
    def _on_snapshot(self, snapshot: MonitorSnapshot) -> None:
        if self._stats is None or self._live_table is None or self._dead_table is None:
            return  # disconnected mid-flight
        ordered = sorted(snapshot.stats.items())
        self._stats.setText(
            "outbox — " + " · ".join(f"{k}: {v}" for k, v in ordered)
            if ordered
            else "outbox — (empty)"
        )

        table = self._live_table
        table.begin_populate()
        table.setRowCount(len(snapshot.connections))
        for r, row in enumerate(snapshot.connections):
            key: _RowKey = (row.role, row.channel_id, row.destination or "")
            cells = [
                row.name,
                row.role,
                row.status,
                row.method,
                _fmt_int(row.queue_depth),
                _fmt_int(row.read),
                _fmt_int(row.written),
                _fmt_int(row.errored),
                row.peer or "",
                _fmt_int(row.port),
            ]
            for c, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if c == 0:
                    item.setData(Qt.ItemDataRole.UserRole, key)
                table.setItem(r, c, item)
        table.end_populate()

        if snapshot.dead_letters is None:
            return  # not read this tick: the table keeps what it last showed, under the note
        self._dead_refusal = None  # read: nothing is held any more
        if self._dead_note is not None:
            self._dead_note.setVisible(False)
        dead = self._dead_table
        dead.begin_populate()
        dead.setRowCount(len(snapshot.dead_letters))
        for r, dl in enumerate(snapshot.dead_letters):
            cells = [
                fmt_ts(dl.failed_at),
                dl.channel_id,
                dl.destination_name,
                str(dl.attempts),
                dl.control_id or "",
                dl.message_type or "",
                dl.last_error or "",
            ]
            for c, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if c == 0:
                    item.setData(Qt.ItemDataRole.UserRole, (dl.channel_id, dl.destination_name))
                dead.setItem(r, c, item)
        dead.end_populate()

    @Slot(str)
    def _on_poll_failed(self, message: str) -> None:
        self._set_status(f"poll failed: {message}", error=True)

    @Slot(object)
    def _on_poll_step_up(self, action: object) -> None:
        """The poller's dead-letter read was refused for a step-up (BACKLOG #8525). It is held and
        noted above the table, and no prompt opens here: a modal popped by a background poll
        would take keystrokes typed elsewhere, and a stray Enter would spend a wrong password on
        the re-proof budget and the lockout. The operator's next click on the Dead Letters tab
        asks for the password (``_ask_dead_letter_step_up``). A re-proof from any prompt, or a
        reconnect, also restarts the poller, whose read clears the note."""
        if not self._from_current_poller():
            return
        self._dead_refusal = StepUpRefusal(action if isinstance(action, str) else None)
        self._note_dead_letters_held("the engine wants your password again before reading them")

    def _ask_dead_letter_step_up(self) -> None:
        """Answer the held dead-letter refusal with the GUI-thread re-proof the message panels
        use, on a click on the Dead Letters tab. Once re-proved, ``_step_up`` restarts the poller,
        whose new read carries the fresh proof, and the note goes when that read lands. Declined,
        refused or failed, the note stays, says why, and the next click asks again."""
        refusal, client = self._dead_refusal, self._client
        if refusal is None or client is None:
            return  # answered, or the poller restarted, since this ask was queued

        def prompt(refused_action: str | None) -> bool:
            return self._step_up(refused_action, asks="Reading the dead letters")

        answer = ask_step_up(prompt, refusal, client, what="the dead-letter read")
        # Re-proved, _step_up's poller restart has already dropped the refusal and reworded the
        # note; otherwise say why, unless something superseded the refusal while the prompt was up.
        if answer is not True and self._dead_refusal is refusal:
            reason = "the engine wants your password again" if answer is False else answer
            self._note_dead_letters_held(reason)

    @Slot(str)
    def _on_poll_idp_step_up(self, message: str) -> None:
        """The poller's dead-letter read was refused for a step-up only the identity provider
        can give, which this harness cannot ask for (BACKLOG #8525). It is noted above the table
        like a password refusal, and no click on the tab asks for anything."""
        if not self._from_current_poller():
            return
        self._dead_refusal = None
        self._note_dead_letters_held(
            message,
            then="This harness cannot re-verify a sign-in at its identity provider; the dead "
            "letters are read again on a reconnect.",
        )

    def _from_current_poller(self) -> bool:
        """False for a signal from a poller stopped since, whose session may not be this one."""
        poller = self._poller
        return poller is not None and self._client is not None and self.sender() is poller

    def _note_dead_letters_held(
        self,
        reason: str,
        *,
        then: str = "Click the Dead Letters tab to enter your password; they are also read again "
        "after any re-verification, or on a reconnect.",
    ) -> None:
        if self._dead_note is None:
            return
        self._dead_note.setText(f"Dead letters are not being refreshed: {reason}. {then}")
        self._dead_note.setVisible(True)

    # --- actions (GUI thread) ------------------------------------------------

    def _selected_live_key(self) -> _RowKey | None:
        table = self._live_table
        if table is None:
            return None
        model = table.selectionModel()
        rows = model.selectedRows() if model else []
        if not rows:
            return None
        item = table.item(rows[0].row(), 0)
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        return data if isinstance(data, tuple) else None

    def _inbound_action(self, action: Callable[[str], None]) -> None:
        key = self._selected_live_key()
        if key is None or key[0] != "source":
            self._set_status("Select an inbound (source) row.", error=True)
            return
        try:
            action(key[1])
        except ApiError as exc:
            self._set_status(str(exc), error=True)

    def _purge_outbound(self) -> None:
        key = self._selected_live_key()
        if key is None or key[0] != "destination" or not key[2]:
            self._set_status("Select an outbound (destination) row to purge.", error=True)
            return
        assert self._client is not None
        try:
            result = self._client.purge_connection(key[2], "all")
        except ApiError as exc:
            self._set_status(str(exc), error=True)
            return
        if isinstance(result, PendingApprovalResponse):
            self._set_held_status(result)
            return
        self._set_status(f"purged {result.cancelled} queued delivery(ies) from {key[2]}")

    def _replay_selected_dead(self) -> None:
        table = self._dead_table
        if table is None:
            return
        model = table.selectionModel()
        rows = model.selectedRows() if model else []
        if not rows:
            self._set_status("Select a dead-letter row.", error=True)
            return
        item = table.item(rows[0].row(), 0)
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(data, tuple):
            return
        channel_id, destination = data
        self._do_replay(channel_id=channel_id, destination_name=destination)

    def _replay_all_dead(self) -> None:
        if (
            QMessageBox.question(
                self,
                "Replay all dead letters",
                "Re-queue every dead-lettered delivery for redelivery?",
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        self._do_replay(channel_id=None, destination_name=None)

    def _do_replay(self, *, channel_id: str | None, destination_name: str | None) -> None:
        assert self._client is not None
        try:
            result = self._client.replay_dead_letters(
                channel_id=channel_id, destination_name=destination_name
            )
        except ApiError as exc:
            self._set_status(str(exc), error=True)
            return
        if isinstance(result, PendingApprovalResponse):
            self._set_held_status(result)
            return
        self._set_status(f"re-queued {result.requeued} dead-lettered delivery(ies)")

    def _reload_config(self) -> None:
        assert self._client is not None
        try:
            result = self._client.reload_config()
        except ApiError as exc:
            self._set_status(str(exc), error=True)
            return
        if isinstance(result, PendingApprovalResponse):
            self._set_held_status(result)
            return
        self._set_status(
            f"reloaded: {result.inbound} inbound · {result.outbound} outbound · "
            f"{result.routers} routers · {result.handlers} handlers"
        )

    # --- status --------------------------------------------------------------

    def _set_held_status(self, held: PendingApprovalResponse) -> None:
        """Report a dual-control hold (ASVS 2.3.5): the engine accepted the request and did NOT run
        it, so this is neither a failure nor a completed action. A distinct second approver must
        release it, and the requester cannot release their own."""
        self._set_status(
            f"{held.operation} held for a second approver (approval {held.approval_id}): "
            f"{held.detail}"
        )

    def _set_status(self, message: str, *, error: bool = False) -> None:
        self._status.setStyleSheet("color: #c62828;" if error else "")
        self._status.setText(message)
