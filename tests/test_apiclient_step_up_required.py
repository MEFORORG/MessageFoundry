# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An unanswered step-up refusal is a typed error, and a declined one leaves no stale purpose
(BACKLOG #5945).

A polling client has no step-up handler, so the harness messages panel could see a step-up refusal
only as a bare 403, which a role or scope refusal shares. ``StepUpRequired`` names it. And a step-up
the handler declined used to leave its ``X-Step-Up-Action`` stashed, so the next ``reauth()`` made
for another reason posted that action as its purpose.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest

from messagefoundry.apiclient import ApiError, EngineClient, IdpStepUpRequired, StepUpRequired


def _client_answering(answer: Callable[[httpx.Request], httpx.Response]) -> EngineClient:
    client = EngineClient("http://127.0.0.1:8765")

    def _send(request: httpx.Request, *args: object, **kwargs: object) -> httpx.Response:
        return answer(request)

    client._http.send = _send  # type: ignore[method-assign]
    return client


def _refusing(headers: dict[str, str], bodies: list[dict[str, object]]) -> EngineClient:
    def _answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/me/reauth":
            bodies.append(json.loads(request.content))
            return httpx.Response(200, json={"token": "rotated"}, request=request)
        return httpx.Response(403, json={"detail": "refused"}, headers=headers, request=request)

    return _client_answering(_answer)


def test_a_step_up_refusal_with_no_handler_raises_step_up_required() -> None:
    client = _refusing({"X-Step-Up-Required": "1"}, [])
    try:
        with pytest.raises(StepUpRequired) as raised:
            client.search_messages(content="x")
    finally:
        client.close()
    assert isinstance(raised.value, ApiError)
    assert raised.value.status == 403


@pytest.mark.parametrize(
    "headers",
    [{}, {"X-MFA-Required": "1"}],
    ids=["role-or-scope", "second-factor"],
)
def test_another_403_stays_a_plain_api_error(headers: dict[str, str]) -> None:
    client = _refusing(headers, [])
    try:
        with pytest.raises(ApiError) as raised:
            client.search_messages(content="x")
    finally:
        client.close()
    assert not isinstance(raised.value, StepUpRequired)


def test_an_idp_step_up_is_not_step_up_required() -> None:
    client = _refusing({"X-Step-Up-Required": "1", "X-Step-Up-Via": "idp"}, [])
    try:
        with pytest.raises(IdpStepUpRequired) as raised:
            client.search_messages(content="x")
    finally:
        client.close()
    assert not isinstance(raised.value, StepUpRequired)


def test_a_declined_step_up_leaves_no_purpose_for_the_next_reauth() -> None:
    bodies: list[dict[str, object]] = []
    client = _refusing({"X-Step-Up-Required": "1", "X-Step-Up-Action": "purge"}, bodies)
    client.set_step_up_handler(lambda: False)  # the operator cancels the prompt
    try:
        with pytest.raises(StepUpRequired):
            client.search_messages(content="x")
        client.reauth("pw")  # a re-proof made later, for something else
    finally:
        client.close()
    assert bodies == [{"password": "pw"}], "the declined action rode along as the purpose"


@pytest.mark.parametrize(
    ("headers", "action"),
    [
        ({"X-Step-Up-Required": "1", "X-Step-Up-Action": "purge"}, "purge"),
        ({"X-Step-Up-Required": "1"}, None),
        ({"X-Step-Up-Required": "1", "X-Step-Up-Action": ""}, None),
    ],
    ids=["per-action", "session-window", "empty-action"],
)
def test_step_up_required_names_the_action_the_refusal_named(
    headers: dict[str, str], action: str | None
) -> None:
    """A per-action gate (ADR 0077) mints its grant only for a re-proof that names the action, and
    a handler-less client stashes nothing, so the refusal itself must carry it."""
    client = _refusing(headers, [])
    try:
        with pytest.raises(StepUpRequired) as raised:
            client.search_messages(content="x")
    finally:
        client.close()
    assert raised.value.action == action


def test_an_empty_action_posts_no_purpose_through_the_handler() -> None:
    """The handler path normalizes an empty X-Step-Up-Action the same way: as a purpose an empty
    string would win over none and be refused."""
    bodies: list[dict[str, object]] = []
    client = _refusing({"X-Step-Up-Required": "1", "X-Step-Up-Action": ""}, bodies)

    def prove() -> bool:
        client.reauth("pw")
        return True

    client.set_step_up_handler(prove)
    try:
        with pytest.raises(StepUpRequired):  # the fake refuses the retry too
            client.search_messages(content="x")
    finally:
        client.set_step_up_handler(None)
        client.close()
    assert bodies == [{"password": "pw"}]


def test_a_declined_handler_still_names_the_action() -> None:
    """The handler declined, so the caller sees the refusal and may re-prove for it later."""
    client = _refusing({"X-Step-Up-Required": "1", "X-Step-Up-Action": "purge"}, [])
    client.set_step_up_handler(lambda: False)
    try:
        with pytest.raises(StepUpRequired) as raised:
            client.search_messages(content="x")
    finally:
        client.close()
    assert raised.value.action == "purge"


# --- BACKLOG #8525: the stash lives for the handler that answers its refusal ----------------------


def _granting(bodies: list[dict[str, object]], *, wrong: str = "") -> EngineClient:
    """A fake engine: ``/me/reauth`` records its body and mints a single-use grant for its purpose
    (refusing the password ``wrong`` with a 403), and any other path names its last segment as the
    action it gates, served only on a grant for it."""
    granted: list[str] = []

    def _answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/me/reauth":
            body = json.loads(request.content)
            bodies.append(body)
            if body["password"] == wrong:
                return httpx.Response(
                    403, json={"detail": "re-verification failed"}, request=request
                )
            if "purpose" in body:
                granted.append(str(body["purpose"]))
            return httpx.Response(200, json={"token": f"rotated{len(bodies)}"}, request=request)
        action = request.url.path.rsplit("/", 1)[-1]
        if action in granted:
            granted.remove(action)
            return httpx.Response(200, json={}, request=request)
        headers = {"X-Step-Up-Required": "1", "X-Step-Up-Action": action}
        return httpx.Response(403, json={"detail": "refused"}, headers=headers, request=request)

    return _client_answering(_answer)


def test_a_declined_nested_refusal_leaves_the_outer_refusals_action() -> None:
    """RED when: a step-up refusal met while the handler's prompt is open overwrites the one-slot
    stash, and its decline empties it, so the outer re-proof posts no purpose, mints no grant for
    the outer action, and the outer retry is refused again."""
    bodies: list[dict[str, object]] = []
    client = _granting(bodies)
    nested: list[str | None] = []
    depth = [0]

    def prompt() -> bool:
        if depth[0]:
            return False  # one prompt at a time, as the harness monitor's _step_up declines
        depth[0] += 1
        try:
            # The operator's act inside the prompt's event loop meets its own step-up refusal.
            with pytest.raises(StepUpRequired) as inner:
                client._request("GET", "/gate/message_export")
            nested.append(inner.value.action)
        finally:
            depth[0] -= 1
        client.reauth("pw")
        return True

    client.set_step_up_handler(prompt)
    try:
        client._request("POST", "/gate/purge")  # served on the retry: no raise
        client.reauth("later")  # a re-proof made afterwards, for something else
    finally:
        client.set_step_up_handler(None)
        client.close()
    assert nested == ["message_export"]
    assert bodies == [{"password": "pw", "purpose": "purge"}, {"password": "later"}]


def test_a_second_attempt_after_a_mistyped_password_is_bound_to_the_action() -> None:
    """RED when: reauth() empties the stash before its POST, so a handler that asks again after
    the engine refused a mistyped password posts its second attempt with no purpose."""
    bodies: list[dict[str, object]] = []
    client = _granting(bodies, wrong="typo")

    def prompt() -> bool:
        with pytest.raises(ApiError) as refused:
            client.reauth("typo")
        assert refused.value.status == 403
        client.reauth("pw")
        return True

    client.set_step_up_handler(prompt)
    try:
        client._request("POST", "/gate/purge")
    finally:
        client.set_step_up_handler(None)
        client.close()
    assert bodies == [
        {"password": "typo", "purpose": "purge"},
        {"password": "pw", "purpose": "purge"},
    ]


@pytest.mark.parametrize("status", [None, 504], ids=["no-reply", "proxy-504"])
def test_a_re_proof_that_may_have_minted_spends_the_stash(status: int | None) -> None:
    """The engine may have minted the grant before the reply was lost, or before a proxy in front
    of it answered 504, so a second re-proof in the same handler is not bound to the action
    again: one refusal binds one grant at most. RED (proxy-504) when only a lost reply spends it."""
    bodies: list[dict[str, object]] = []
    client = _granting(bodies)
    real_send: Callable[..., httpx.Response] = client._http.send
    lost = [True]

    def _send(request: httpx.Request, *args: object, **kwargs: object) -> httpx.Response:
        if request.url.path == "/me/reauth" and lost[0]:
            lost[0] = False
            bodies.append(json.loads(request.content))
            if status is None:
                raise httpx.ReadTimeout("the reply was lost", request=request)
            return httpx.Response(status, json={"detail": "gateway timeout"}, request=request)
        return real_send(request, *args, **kwargs)

    client._http.send = _send  # type: ignore[method-assign]

    def prompt() -> bool:
        with pytest.raises(ApiError) as unanswered:
            client.reauth("pw")
        assert unanswered.value.status == status
        client.reauth("pw")
        return True

    client.set_step_up_handler(prompt)
    try:
        with pytest.raises(StepUpRequired):  # the second re-proof minted no purge grant
            client._request("POST", "/gate/purge")
    finally:
        client.set_step_up_handler(None)
        client.close()
    assert bodies == [{"password": "pw", "purpose": "purge"}, {"password": "pw"}]


def test_the_token_generation_moves_on_a_re_proof_and_reaches_every_clone() -> None:
    """RED when: no counter is kept on the shared token cell, so a panel reading through a polling
    clone cannot see a re-proof made through the primary (BACKLOG #8525 item 9)."""
    client = _granting([])
    poll = client.for_polling()
    try:
        before = poll.token_generation
        client.reauth("pw")
        assert poll.token_generation == client.token_generation == before + 1
        client.reauth("pw")
        assert poll.token_generation == before + 2
    finally:
        poll.close()
        client.close()
