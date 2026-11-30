# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The High Availability page and its stepdown control (ADR 0056, BACKLOG #1495).

Two halves. The page builders are pure, so the control's enable rule, the leaderless-window wording and
the per-status refusal pages are pinned without an engine. The routes then run against a real engine
whose coordinator is a stand-in, the house pattern ``tests/test_api_cluster_stepdown.py`` uses: the real
``POST /cluster/stepdown`` handler runs behind the console's own gate, so every status a page renders
here is one that handler actually raised.
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import asdict, replace
from pathlib import Path

import httpx
import pytest
from _ui_clients import create_local_user_chosen

from messagefoundry.api import create_app
from messagefoundry.api.models import ClusterNode, ClusterNodeList, ClusterStatus
from messagefoundry.auth import Role
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings, ClusterSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.pipeline.cluster import (
    ClusterMember,
    NullCoordinator,
    StepdownLockTimeout,
    StepdownOutcome,
    StepdownReleaseUnconfirmed,
    has_promotable_sibling,
    stepdown_pause_seconds,
)
from messagefoundry_webconsole import pages
from messagefoundry_webconsole.pages.cluster import _takeover_candidates

PW = "a-strong-test-passphrase"  # >=15, no app/vendor terms — satisfies the ASVS policy (WP-3)
SAME_ORIGIN = {"Sec-Fetch-Site": "same-origin"}
CONFIRM = "/ui/cluster/stepdown-confirm"
FORCE_CONFIRM = "/ui/cluster/force-stepdown-confirm"

# --- the page builders -----------------------------------------------------------------------------


def _status(
    node_id: str = "node-a",
    *,
    clustered: bool = True,
    is_leader: bool = True,
    owns_lease_row: bool | None = None,
) -> ClusterStatus:
    """``owns_lease_row`` defaults to what a real engine publishes outside the self-fence window: True
    on a clustered leader, False otherwise (single-node has no lease row)."""
    role = "single-node" if not clustered else ("primary" if is_leader else "standby")
    owns = (clustered and is_leader) if owns_lease_row is None else owns_lease_row
    return ClusterStatus(
        node_id=node_id,
        clustered=clustered,
        is_leader=is_leader,
        role=role,
        config_version=3,
        owns_lease_row=owns,
    )


def _fenced() -> ClusterStatus:
    """node-a self-fenced: its flag is clear, and the engine would still drain its lease row."""
    return _status(is_leader=False, owns_lease_row=True)


def _node(
    node_id: str,
    *,
    is_leader: bool = False,
    fresh: bool = True,
    promotable: bool = True,
    status: str = "active",
) -> ClusterNode:
    return ClusterNode(
        node_id=node_id,
        host="h1",
        pid=42,
        status=status,
        started_at=1_700_000_000.0,
        last_seen=1_700_000_010.0,
        is_leader=is_leader,
        promotable=promotable,
        fresh=fresh,
    )


def _nodes(
    *members: ClusterNode, leader: str | None = "node-a", lease_owner: str | None = "node-a"
) -> ClusterNodeList:
    return ClusterNodeList(
        nodes=list(members),
        leader_node_id=leader,
        lease_owner=lease_owner,
        lease_expires_at=1_700_000_030.0,
    )


def _healthy() -> ClusterNodeList:
    """node-a leads; node-b is a live promotable standby."""
    return _nodes(_node("node-a", is_leader=True), _node("node-b"))


def _offers(html: str, path: str) -> bool:
    """Whether the page carries a live form to ``path``. A disabled button carries no action at all,
    so this is the question "can the operator act", not "is the label on screen"."""
    return f'action="{path}"' in html


def _h1(html: str) -> str:
    match = re.search(r"<h1>(.*?)</h1>", html)
    assert match is not None, "the page rendered no heading"
    return match.group(1)


def test_the_leader_with_cluster_control_is_offered_both_actions() -> None:
    html = str(pages.high_availability(_status(), _healthy(), can_control=True))
    assert _offers(html, CONFIRM)
    assert _offers(html, FORCE_CONFIRM)
    assert "disabled title=" not in html
    assert "Leader: node-a." in html
    assert "enabled (active-passive)" in html
    # The live body is a fragment target, polled the way the Flow page is.
    assert 'data-fragment-url="/ui/cluster/live"' in html


@pytest.mark.parametrize(
    ("cluster", "nodes", "can_control", "reason"),
    [
        (
            _status(clustered=False),
            _nodes(_node("node-a", is_leader=True, fresh=False)),
            True,
            "Clustering is not enabled",
        ),
        (_status(), _healthy(), False, "needs the cluster:control permission"),
        (
            # The just-released window, after the heartbeat caught up: the lease row still names
            # node-a but the engine owes it nothing, so owns_lease_row is False and nothing drains.
            # This is the case a console rule of "the lease names this node" would wrongly offer.
            _status(is_leader=False),
            _nodes(_node("node-a"), _node("node-b"), leader=None, lease_owner="node-a"),
            True,
            "No node holds live leadership",
        ),
        (
            # The same release, one heartbeat earlier: the heartbeat still names node-a.
            _status(is_leader=False),
            _healthy(),
            True,
            "it has let go of its lease",
        ),
        (
            # The other side of a failover: node-a has just taken the lease and its heartbeat does
            # not show it yet. The engine would drain it, but the page still describes the failover
            # that promoted it, so the control waits one heartbeat, as it always did.
            _status(),
            _nodes(_node("node-a"), _node("node-b"), leader=None),
            True,
            "it holds the lease, but its heartbeat",
        ),
        (
            _status("node-b", is_leader=False),
            _healthy(),
            True,
            "open the console on the leader, node-a",
        ),
    ],
    ids=[
        "single-node",
        "no-permission",
        "no-leader",
        "flag-and-heartbeat-disagree",
        "just-promoted",
        "standby",
    ],
)
def test_the_control_is_disabled_with_its_reason_whenever_it_cannot_act(
    cluster: ClusterStatus, nodes: ClusterNodeList, can_control: bool, reason: str
) -> None:
    html = str(pages.high_availability(cluster, nodes, can_control=can_control))
    assert not _offers(html, CONFIRM)
    assert not _offers(html, FORCE_CONFIRM)
    # Both buttons carry the reason as a tooltip, and it is also printed once for a reader who cannot
    # hover: three copies, and a count, so a page that dropped the visible line fails here.
    assert html.count("disabled title=") == 2
    assert html.count(reason) == 3, reason


def test_the_leaderless_window_reads_as_a_failover_in_progress() -> None:
    """ADR 0056's step 4, which outlives the console it was written for: right after a stepdown there
    is a real window with no live leader, and a bare "no leader" would tell the operator who clicked
    that they broke the cluster."""
    released = _nodes(_node("node-a"), _node("node-b"), leader=None, lease_owner="node-a")
    html = str(pages.high_availability(_status(is_leader=False), released, can_control=True))
    assert "Failover in progress" in html
    # The node that let go is the lease owner, and it is not offered as its own successor.
    assert "Nodes that can take it: node-b." in html


@pytest.mark.parametrize(
    "nodes",
    [
        _healthy(),  # before its next heartbeat, which still carries the leader flag
        _nodes(_node("node-a"), _node("node-b"), leader=None),  # after it
    ],
    ids=["heartbeat-lags", "heartbeat-caught-up"],
)
def test_a_self_fenced_node_is_offered_the_control_with_its_own_wording(
    nodes: ClusterNodeList,
) -> None:
    """BACKLOG #1988. The engine drains a self-fenced node (#1508), so the console offers the
    control there too, on the engine's own ``owns_lease_row`` rather than a lease-expiry guess. The
    wording says the node is releasing a lease it no longer serves, and it does not call this a
    failover in progress: no standby can take a lease row that still names this node."""
    html = str(pages.high_availability(_fenced(), nodes, can_control=True))
    assert _offers(html, CONFIRM)
    assert _offers(html, FORCE_CONFIRM)
    assert "disabled title=" not in html
    assert "releases the lease node-a no longer serves" in html
    assert "its lease row still names it" in html
    assert "Failover in progress" not in html
    # The heartbeat can still show node-a as leader, so the banner must not say there is none.
    assert "No live leader" not in html


def test_a_self_fenced_node_whose_lease_moved_is_told_what_the_engine_will_answer() -> None:
    """The engine still sends the owner-scoped write while it has not seen its lease move, so the
    control stays offered; the page says the lease names another node, so expect a refusal."""
    moved = _nodes(
        _node("node-a"), _node("node-b", is_leader=True), leader="node-b", lease_owner="node-b"
    )
    html = str(pages.high_availability(_fenced(), moved, can_control=True))
    assert _offers(html, CONFIRM)
    assert "Expect the engine to refuse it" in html
    assert "its lease row still names it" not in html


def test_a_moved_lease_before_the_successors_heartbeat_names_the_successor() -> None:
    """node-b has taken the lease and its heartbeat does not show it yet. The failover line usually
    leaves the lease owner out of its candidates because that is the node that let go; here it is
    the successor, so the line must name node-b and must not offer node-a as a candidate."""
    taken = _nodes(_node("node-a"), _node("node-b"), leader=None, lease_owner="node-b")
    html = str(pages.high_availability(_fenced(), taken, can_control=True))
    assert "the lease names node-b" in html
    assert "Nodes that can take it" not in html


def test_the_self_fenced_confirm_says_it_releases_a_lease_not_leadership() -> None:
    planned = str(pages.stepdown_confirm(_fenced(), _healthy(), force=False))
    assert "This releases the lease node-a no longer serves." in planned
    assert "This releases leadership on" not in planned
    assert 'method="post" action="/ui/cluster/stepdown"' in planned
    forced = str(pages.stepdown_confirm(_fenced(), _healthy(), force=True))
    assert "This releases the lease node-a no longer serves." in forced
    assert 'method="post" action="/ui/cluster/force-stepdown"' in forced
    # The forced page used to say force "does not step down a node that is not the leader", which
    # a self-fenced node, offered this very page, would contradict.
    assert "not the leader" not in forced


def test_a_confirm_page_where_the_lease_moved_names_no_successor_as_a_candidate() -> None:
    """The lease already names node-b, so node-b is the successor. The confirm pages must not
    promise a handover this stepdown cannot make, nor list node-b as a node that could take over."""
    moved = _nodes(
        _node("node-a"), _node("node-b", is_leader=True), leader="node-b", lease_owner="node-b"
    )
    for force in (False, True):
        html = str(pages.stepdown_confirm(_fenced(), moved, force=force))
        assert "the lease no longer names it" in html, force
        assert "Expect the engine to refuse it" in html, force
        assert "still holds" not in html, force
        assert "A standby takes the lease on its next heartbeat" not in html, force
        assert "does not stay drained" not in html, force
        assert "Do not step it down" in html, force
        assert "node-b" not in html, force


def test_a_leaderless_cluster_with_no_candidate_does_not_claim_a_failover() -> None:
    drained = _nodes(
        _node("node-a"), _node("node-b", fresh=False), leader=None, lease_owner="node-a"
    )
    html = str(pages.high_availability(_status(is_leader=False), drained, can_control=True))
    assert "Failover in progress" not in html
    assert "nothing else can take the lease" in html


def test_a_divergent_lease_owner_is_shown_as_the_source_of_truth() -> None:
    moving = _nodes(_node("node-a", is_leader=True), _node("node-b"), lease_owner="node-b")
    html = str(pages.high_availability(_status(), moving, can_control=True))
    assert "The lease names node-b." in html


def test_each_node_state_comes_from_the_engine_signals() -> None:
    nodes = _nodes(
        _node("node-a", is_leader=True),
        _node("node-b"),
        _node("node-c", promotable=False),
        _node("node-d", fresh=False),
        _node("node-e", status="left"),
    )
    html = str(pages.high_availability(_status(), nodes, can_control=True))
    for line in (
        "Leader, running the graph",
        "Standby, can take over",
        "Standby, never takes over (promotable = false)",
        "Stale: heartbeat missed",
        "Left the cluster",
    ):
        assert line in html, line
    assert "node-a (this console)" in html


def test_a_leader_with_no_successor_is_warned_before_the_engine_refuses() -> None:
    alone = _nodes(_node("node-a", is_leader=True), _node("node-b", promotable=False))
    html = str(pages.high_availability(_status(), alone, can_control=True))
    assert _offers(html, CONFIRM)  # still offered: the engine's own read decides, not this snapshot
    assert "the engine would refuse a planned stepdown" in html


def test_no_page_renders_a_vip() -> None:
    """``GET /cluster/status`` has no ``vip`` member and the engine binds no address (BACKLOG #1495,
    "What NOT to build"), so neither a VIP owner nor a promise that one moves may appear."""
    vip = re.compile(r"\bvip\b", re.IGNORECASE)
    assert vip.search("the VIP will move"), "positive control: the pattern must find a VIP"
    rendered = [
        pages.high_availability(_status(), _healthy(), can_control=True, notice="released"),
        pages.high_availability(_status(), _healthy(), can_control=True, notice="drained"),
        pages.stepdown_confirm(_status(), _healthy(), force=False),
        pages.stepdown_confirm(_status(), _healthy(), force=True),
        *(pages.stepdown_refused(s, "engine detail") for s in (400, 409, 412, 503, 500)),
    ]
    for html in rendered:
        assert not vip.search(str(html))


def test_hostile_node_identifiers_render_inert() -> None:
    evil = "<script>alert(1)</script>"
    nodes = _nodes(_node(evil, is_leader=True), _node("node-b"), leader=evil, lease_owner=evil)
    for html in (
        str(pages.high_availability(_status(evil), nodes, can_control=True)),
        str(pages.stepdown_confirm(_status(evil), nodes, force=True)),
        str(pages.stepdown_refused(503, f"node {evil} could not")),
    ):
        assert evil not in html
        assert "&lt;script&gt;" in html


def test_the_planned_confirm_names_the_successors_and_posts_the_planned_action() -> None:
    html = str(pages.stepdown_confirm(_status(), _healthy(), force=False))
    assert "This releases leadership on node-a." in html
    assert "Nodes that can take over now: node-b." in html
    assert 'method="post" action="/ui/cluster/stepdown"' in html
    assert not _offers(html, "/ui/cluster/force-stepdown")


def test_the_planned_confirm_points_at_the_forced_drain_when_nothing_could_take_over() -> None:
    alone = _nodes(_node("node-a", is_leader=True), _node("node-b", promotable=False))
    html = str(pages.stepdown_confirm(_status(), alone, force=False))
    assert "the engine would refuse a planned stepdown" in html
    assert f'href="{FORCE_CONFIRM}"' in html


def test_the_force_confirm_states_the_consequence_truthfully() -> None:
    alone = _nodes(_node("node-a", is_leader=True))
    html = str(pages.stepdown_confirm(_status(), alone, force=True))
    assert "nothing does leader work until a node takes the lease" in html
    # The engine renews a force-drained node's own lease when nothing else takes it, so the page must
    # not promise a drain that stays drained.
    assert "A forced drain does not stay drained" in html
    assert "stop the service" in html
    assert 'method="post" action="/ui/cluster/force-stepdown"' in html
    assert not _offers(html, "/ui/cluster/stepdown")


def test_a_confirm_page_whose_control_went_stale_offers_no_form() -> None:
    html = str(pages.stepdown_confirm(_status("node-b", is_leader=False), _healthy(), force=False))
    assert not _offers(html, "/ui/cluster/stepdown")
    assert "open the console on the leader, node-a" in html


def test_each_refusal_renders_its_own_guidance() -> None:
    by_status = {
        s: str(pages.stepdown_refused(s, f"engine says {s}")) for s in (400, 409, 412, 503)
    }
    headlines = {s: _h1(html) for s, html in by_status.items()}
    assert len(set(headlines.values())) == len(headlines), headlines
    for s, html in by_status.items():
        assert f"engine says {s}" in html  # the engine's own detail, verbatim
        assert f"status {s}" in html
    # A 412 is not a wrong-node answer, so its page must not send the operator to find a leader...
    assert "not a wrong-node answer" in by_status[412]
    assert "open the console there" not in by_status[412]
    assert f'href="{FORCE_CONFIRM}"' in by_status[412]
    # ...while a 409 does, with the one case where it is the failover having worked.
    assert "open the console there" in by_status[409]
    assert "healthy successor" in by_status[409]
    # The warning comes first: the remedy names the leader, which can be that very successor.
    assert by_status[409].index("healthy successor") < by_status[409].index("open the console")
    assert "the retry re-sends the write" in by_status[503]
    assert "There is no leadership lease to release" in by_status[400]


def test_the_notice_is_selected_by_code_never_supplied_by_the_query() -> None:
    plain = str(pages.high_availability(_status(), _healthy(), can_control=True))
    released = pages.high_availability(_status(), _healthy(), can_control=True, notice="released")
    drained = pages.high_availability(_status(), _healthy(), can_control=True, notice="drained")
    assert "Leadership lease released." in str(released)
    assert "Leadership lease released with force" in str(drained)
    hostile = pages.high_availability(_status(), _healthy(), can_control=True, notice="<b>x</b>")
    assert str(hostile) == plain


def test_the_page_takeover_rule_matches_the_engine_stepdown_check() -> None:
    """The console never imports ``pipeline/``, so the page re-applies ``has_promotable_sibling`` to
    the ``ClusterNode`` fields. This holds the copy to the engine's function over every combination of
    the three fields it reads, so a change on either side fails here instead of letting a confirm page
    name a successor the engine then refuses with ``412``."""
    agreed_on_a_successor = False
    for status, promotable, fresh in itertools.product(
        ("active", "left"), (True, False), (True, False)
    ):
        sibling = replace(_member("node-b"), status=status, promotable=promotable, fresh=fresh)
        members = [_member("node-a", is_leader=True), sibling]
        # The same mapping the API applies at its boundary: one ClusterNode per ClusterMember.
        nodes = _nodes(*(ClusterNode.model_validate(asdict(m)) for m in members))
        engine_says = has_promotable_sibling(members, "node-a")
        assert bool(_takeover_candidates(nodes, excluding="node-a")) == engine_says, sibling
        agreed_on_a_successor = agreed_on_a_successor or engine_says
    # Positive control: without it, two rules that both always answered False would agree above.
    assert agreed_on_a_successor


def test_the_quoted_stepdown_pause_matches_the_engine_default() -> None:
    """The force confirm page quotes the stepdown pause at the shipped default. Pinned to the engine's
    own arithmetic and default, so retuning either fails here instead of leaving the page wrong."""
    # 0.0: the quoted figure is the no-delayed-sibling case the page describes.
    seconds = stepdown_pause_seconds(ClusterSettings().heartbeat_seconds, 0.0)
    html = " ".join(str(pages.stepdown_confirm(_status(), _healthy(), force=True)).split())
    assert f"({seconds:g} seconds at the shipped default)" in html


# --- the routes, against a real engine --------------------------------------------------------------


def _member(
    node_id: str, *, is_leader: bool = False, promotable: bool = True, fresh: bool = True
) -> ClusterMember:
    return ClusterMember(
        node_id=node_id,
        host="h",
        pid=1,
        started_at=1.0,
        last_seen=2.0,
        status="active",
        is_leader=is_leader,
        promotable=promotable,
        fresh=fresh,
    )


class _Coordinator(NullCoordinator):
    """A coordinator stand-in whose answers each test sets. Subclasses :class:`NullCoordinator`, the
    house pattern, so only the answers varied here are written here."""

    def __init__(
        self,
        *,
        clustered: bool = True,
        leader: bool = True,
        owns_row: bool | None = None,
        members: list[ClusterMember] | None = None,
        step_down: tuple[bool, float | None, bool] = (True, 1_700_000_000.5, True),
        raises: Exception | None = None,
    ) -> None:
        super().__init__("node-a")
        self._clustered = clustered
        self._leader = leader
        # What a real coordinator reports outside the self-fence window: it owns a row while it leads.
        self._owns_row = (clustered and leader) if owns_row is None else owns_row
        self._members = (
            members
            if members is not None
            else [_member("node-a", is_leader=True), _member("node-b")]
        )
        self._step_down = StepdownOutcome(*step_down)
        self._raises = raises
        # Set by a test after sign-in, since _console reads the page once to prove the session.
        self.members_raise: Exception | None = None
        self.lease_raise: Exception | None = None
        self.step_down_calls = 0

    def is_clustered(self) -> bool:
        return self._clustered

    def is_leader(self) -> bool:
        return self._leader

    def may_own_lease_row(self) -> bool:
        return self._owns_row

    async def cluster_members(self) -> list[ClusterMember]:
        if self.members_raise is not None:
            raise self.members_raise
        return self._members

    async def leadership_lease(self) -> tuple[str | None, float | None]:
        if self.lease_raise is not None:
            raise self.lease_raise
        return ("node-a", 1_700_000_030.0) if self._clustered else (self.node_id, None)

    async def step_down_leadership(
        self, *, sibling_acquire_delay_seconds: float
    ) -> StepdownOutcome:
        self.step_down_calls += 1
        if self._raises is not None:
            raise self._raises
        return self._step_down


@asynccontextmanager
async def _console(
    tmp_path: Path,
    coordinator: _Coordinator,
    *,
    role: Role = Role.ADMINISTRATOR,
    settings: AuthSettings | None = None,
) -> AsyncIterator[tuple[Engine, httpx.AsyncClient]]:
    """A started engine holding ``coordinator`` and a browser tab signed in as ``role``."""
    engine = await Engine.create(
        tmp_path / "ha.db",
        poll_interval=0.02,
        coordinator=coordinator,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    await engine.start()
    try:
        service = AuthService(
            engine.store,
            settings or AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
        )
        await service.initialize()
        user_id = await create_local_user_chosen(
            service,
            username="u",
            password=PW,
            display_name=None,
            email=None,
            roles=[role.value],
            actor="test",
        )
        user = await service.store.get_user(user_id)
        assert user is not None and user.password_hash is not None
        await service.store.set_password(
            user_id,
            password_hash=user.password_hash,
            must_change_password=False,
            password_generated=False,
            audits=(),  # a test's direct store write, not an audited flow: no row, as on main
        )
        transport = httpx.ASGITransport(app=create_app(engine, auth=service, serve_ui=True))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            await client.post("/ui/login", data={"username": "u", "password": PW})
            # The login answers 303 whether or not the password was right, so a gated read is the proof.
            assert (await client.get("/ui/cluster")).status_code == 200
            yield engine, client
    finally:
        await engine.stop()


async def _stepdown_rows(engine: Engine) -> list[dict[str, object]]:
    return [
        r for r in await engine.store.list_audit(limit=200) if r["action"] == "cluster_stepdown"
    ]


async def test_a_monitoring_reader_sees_the_page_but_cannot_reach_the_control(
    tmp_path: Path,
) -> None:
    coord = _Coordinator()
    async with _console(tmp_path, coord, role=Role.OPERATOR) as (_engine, c):
        page_ = await c.get("/ui/cluster")
        assert "<h1>High Availability</h1>" in page_.text
        # An operator reads the page and is told why the control is off.
        assert "needs the cluster:control permission" in page_.text
        assert not _offers(page_.text, CONFIRM)
        live = await c.get("/ui/cluster/live")
        assert live.status_code == 200
        assert 'id="ha-live"' in live.text and "<html" not in live.text
        # The page swaps this fragment in every 5 seconds and the fragment reads the permission for
        # itself, so the page's refusal above holds only until the first refresh unless this does.
        assert not _offers(live.text, CONFIRM)
        # Listed in the nav, so the page is reachable from every other page.
        assert 'href="/ui/cluster"' in (await c.get("/ui/status")).text
        # The gate behind the disabled buttons refuses the same caller on every control route.
        for method, path in (
            ("GET", CONFIRM),
            ("GET", FORCE_CONFIRM),
            ("POST", "/ui/cluster/stepdown"),
            ("POST", "/ui/cluster/force-stepdown"),
        ):
            r = await c.request(method, path, headers=SAME_ORIGIN)
            assert r.status_code == 403, (method, path)
    assert coord.step_down_calls == 0


async def test_a_stale_step_up_returns_to_the_confirm_page_never_the_post(tmp_path: Path) -> None:
    """A stepdown is never auto-re-POSTed across a re-auth. Both its POST and its confirm page send a
    stale session to re-verify with the CONFIRM page as the continuation, so the operator reads the
    consequence again before anything moves."""
    coord = _Coordinator()
    stale = AuthSettings(
        admin_write_min_interval_seconds=0, require_mfa=False, step_up_max_age_seconds=-1
    )
    async with _console(tmp_path, coord, settings=stale) as (_engine, c):
        for post, confirm in (
            ("/ui/cluster/stepdown", CONFIRM),
            ("/ui/cluster/force-stepdown", FORCE_CONFIRM),
        ):
            bounced = await c.post(post, headers=SAME_ORIGIN)
            assert bounced.status_code == 303, post
            assert bounced.headers["location"] == f"/ui/reauth?next={confirm}"
            opened = await c.get(confirm)
            assert opened.status_code == 303, confirm
            assert opened.headers["location"] == f"/ui/reauth?next={confirm}"
            # A registered unlock target, so the re-auth form renders for it instead of bouncing to /ui.
            assert (await c.get("/ui/reauth", params={"next": confirm})).status_code == 200
    assert coord.step_down_calls == 0


async def test_a_stepdown_through_the_console_reaches_the_engine_and_redirects(
    tmp_path: Path,
) -> None:
    coord = _Coordinator()
    async with _console(tmp_path, coord) as (engine, c):
        # A cross-site POST is refused before the engine is touched. It shares this tab rather than
        # starting an engine of its own: require_ui checks provenance BEFORE it charges the admin-write
        # budget, so the refusal leaves the real stepdown below nothing less to spend.
        cross = await c.post("/ui/cluster/stepdown", headers={"Sec-Fetch-Site": "cross-site"})
        assert cross.status_code == 403
        assert coord.step_down_calls == 0

        # The other half of the operator test: each route offers the control when the caller holds
        # cluster:control, or the fragment would take it away on the page's first 5-second refresh.
        for path in ("/ui/cluster", "/ui/cluster/live"):
            assert _offers((await c.get(path)).text, CONFIRM), path

        confirm = await c.get(CONFIRM)
        assert confirm.status_code == 200
        assert _offers(confirm.text, "/ui/cluster/stepdown")
        r = await c.post("/ui/cluster/stepdown", headers=SAME_ORIGIN)
        assert r.status_code == 303, r.text
        assert r.headers["location"] == "/ui/cluster?m=released"
        assert coord.step_down_calls == 1
        rows = await _stepdown_rows(engine)
        assert len(rows) == 1 and rows[0]["actor"] == "u"
        assert json.loads(str(rows[0]["detail"]))["force"] is False
        assert "Leadership lease released." in (await c.get(r.headers["location"])).text


async def test_a_self_fenced_node_is_drained_through_the_console(tmp_path: Path) -> None:
    """BACKLOG #1988, close criterion 2. The node's flag is clear, its heartbeat no longer names it,
    and the engine would still drain its lease row. Before this change only the API could: the page
    disabled the control and the confirm page rendered no form. The whole path runs here, from the
    offered control through the confirm page to the real ``POST /cluster/stepdown`` handler."""
    coord = _Coordinator(
        leader=False,
        owns_row=True,
        members=[_member("node-a"), _member("node-b")],
        step_down=(False, None, True),
    )
    async with _console(tmp_path, coord) as (engine, c):
        for path in ("/ui/cluster", "/ui/cluster/live"):
            html = (await c.get(path)).text
            assert _offers(html, CONFIRM), path
            assert "releases the lease node-a no longer serves" in html, path
        confirm = await c.get(CONFIRM)
        assert confirm.status_code == 200
        assert "This releases the lease node-a no longer serves." in confirm.text
        assert _offers(confirm.text, "/ui/cluster/stepdown")
        r = await c.post("/ui/cluster/stepdown", headers=SAME_ORIGIN)
        assert r.status_code == 303, r.text
        assert r.headers["location"] == "/ui/cluster?m=released"
        assert coord.step_down_calls == 1
        detail = json.loads(str((await _stepdown_rows(engine))[0]["detail"]))
        assert detail["was_leader"] is False and detail["lease_released"] is True


@pytest.mark.parametrize(
    ("leader", "members", "reason"),
    [
        (
            # A standby that never held the lease: the engine would drain nothing here.
            False,
            [_member("node-a"), _member("node-b", is_leader=True)],
            "open the console on the leader, node-b",
        ),
        (
            # Just released: no leader yet, the lease row still names node-a, and nothing is owed.
            False,
            [_member("node-a"), _member("node-b")],
            "No node holds live leadership",
        ),
    ],
    ids=["standby", "just-released"],
)
async def test_a_node_the_engine_would_not_drain_is_not_offered_the_control(
    tmp_path: Path, leader: bool, members: list[ClusterMember], reason: str
) -> None:
    coord = _Coordinator(leader=leader, owns_row=False, members=members)
    async with _console(tmp_path, coord) as (_engine, c):
        html = (await c.get("/ui/cluster")).text
        assert not _offers(html, CONFIRM)
        assert reason in html
        confirm = await c.get(CONFIRM)
        assert confirm.status_code == 200
        assert not _offers(confirm.text, "/ui/cluster/stepdown")
    assert coord.step_down_calls == 0


async def test_a_forced_drain_of_the_last_node_carries_the_drain_notice(tmp_path: Path) -> None:
    coord = _Coordinator(members=[_member("node-a", is_leader=True)])
    async with _console(tmp_path, coord) as (engine, c):
        r = await c.post("/ui/cluster/force-stepdown", headers=SAME_ORIGIN)
        assert r.status_code == 303, r.text
        assert r.headers["location"] == "/ui/cluster?m=drained"
        detail = json.loads(str((await _stepdown_rows(engine))[0]["detail"]))
        assert detail["force"] is True and detail["new_leader_eligible"] is False


@pytest.mark.parametrize(
    ("make", "status", "headline", "calls"),
    [
        (lambda: _Coordinator(clustered=False), 400, "This engine is not clustered", 0),
        (
            lambda: _Coordinator(step_down=(False, None, False)),
            409,
            "This node holds no lease to release",
            1,
        ),
        (
            lambda: _Coordinator(
                members=[_member("node-a", is_leader=True), _member("node-b", fresh=False)]
            ),
            412,
            "No other node could take over",
            0,
        ),
        (
            lambda: _Coordinator(raises=StepdownLockTimeout("the leadership lock was still held")),
            503,
            "The stepdown did not finish",
            1,
        ),
        (
            lambda: _Coordinator(raises=StepdownReleaseUnconfirmed("the write did not return")),
            503,
            "The stepdown did not finish",
            1,
        ),
    ],
    ids=["400-not-clustered", "409-not-leader", "412-no-sibling", "503-lock", "503-unconfirmed"],
)
async def test_each_engine_refusal_renders_its_own_page(
    tmp_path: Path, make: Callable[[], _Coordinator], status: int, headline: str, calls: int
) -> None:
    coord = make()
    async with _console(tmp_path, coord) as (_engine, c):
        r = await c.post("/ui/cluster/stepdown", headers=SAME_ORIGIN)
    assert r.status_code == status, r.text
    assert f"<h1>{headline}</h1>" in r.text
    assert f"Engine message (status {status})" in r.text
    assert coord.step_down_calls == calls


@pytest.mark.parametrize(
    "failure",
    [ConnectionError("store unreachable"), TimeoutError("pool exhausted")],
    ids=["outage", "timeout"],
)
async def test_a_store_failure_degrades_the_pages_instead_of_a_500(
    tmp_path: Path, failure: Exception
) -> None:
    """BACKLOG #5932. The membership read is a store read, so a store timeout or outage used to
    unwind every cluster page into the catch-all 500. Each now renders this node's in-memory status
    and the reason, and neither confirm page offers a form it could not describe."""
    coord = _Coordinator()
    async with _console(tmp_path, coord) as (_engine, c):
        coord.members_raise = failure
        page_ = await c.get("/ui/cluster")
        assert page_.status_code == 503, page_.text
        assert "<h1>High Availability</h1>" in page_.text
        assert "could not read cluster membership" in page_.text
        assert "unconfirmed" in page_.text and "primary" in page_.text
        assert not _offers(page_.text, CONFIRM)
        live = await c.get("/ui/cluster/live")
        # Ok, so the page's poller swaps it in rather than keeping the last good view.
        assert live.status_code == 200
        assert 'id="ha-live"' in live.text and "<html" not in live.text
        assert "could not read cluster membership" in live.text
        assert not _offers(live.text, CONFIRM)
        for path, post in (
            (CONFIRM, "/ui/cluster/stepdown"),
            (FORCE_CONFIRM, "/ui/cluster/force-stepdown"),
        ):
            confirm = await c.get(path)
            assert confirm.status_code == 503, path
            assert "could not read cluster membership" in confirm.text
            assert post not in confirm.text
        # The store answers again: the same session reads the full page.
        coord.members_raise = None
        assert (await c.get("/ui/cluster")).status_code == 200
    assert coord.step_down_calls == 0


_LOGGER = "messagefoundry_webconsole.routes.cluster"


async def test_a_failed_lease_read_degrades_and_keeps_the_notice(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5932, the second store read: membership answers and the lease read then fails. The
    post-stepdown notice still shows, since the stepdown it reports already ran, and an outage
    logs one warning however often the page polls."""
    coord = _Coordinator()
    async with _console(tmp_path, coord) as (_engine, c):
        coord.lease_raise = ConnectionError("store unreachable")
        with caplog.at_level("DEBUG", logger=_LOGGER):
            page_ = await c.get("/ui/cluster", params={"m": "drained"})
            for _ in range(3):
                assert (await c.get("/ui/cluster/live")).status_code == 200
        assert page_.status_code == 503
        assert "could not read cluster membership" in page_.text
        assert "Leadership lease released with force" in page_.text
        released = await c.get("/ui/cluster", params={"m": "released"})
        # Neither the notice nor the intro points at a lease owner or a cluster view not shown.
        assert "lease owner below" not in released.text
        assert "shows the whole cluster" not in released.text
        assert "cannot read the lease owner right now" in released.text
        warnings = [r for r in caplog.records if r.name == _LOGGER and r.levelname == "WARNING"]
        assert len(warnings) == 1
        # The store answers again, so the next failure is a new outage and warns again.
        coord.lease_raise = None
        assert (await c.get("/ui/cluster")).status_code == 200
        coord.lease_raise = ConnectionError("store unreachable")
        caplog.clear()
        with caplog.at_level("DEBUG", logger=_LOGGER):
            assert (await c.get("/ui/cluster/live")).status_code == 200
        assert [r.levelname for r in caplog.records if r.name == _LOGGER] == ["WARNING"]
