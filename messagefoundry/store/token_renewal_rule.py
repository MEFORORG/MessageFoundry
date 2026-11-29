# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Which store Vault token the Transit cipher renews (BACKLOG #5609).

One rule, read by the cipher's renewal (:mod:`messagefoundry.store.crypto_transit`) and by
``check-privileges`` (:mod:`messagefoundry.privilege_check`), so the check cannot pass a token
lacking ``auth/token/renew-self`` that the cipher then tries, and fails, to renew. A leaf module
with no imports, so neither reader pulls the other in.
"""

from __future__ import annotations


def renewable_flag(flag: object) -> bool:
    """A token reply's ``renewable`` value: only ``False`` says not renewable. A missing or
    unreadable flag, as a trimmed body could give, counts as renewable, so the renewal is tried and
    a token Vault will not renew fails it, logged at ERROR, rather than lapsing unrenewed."""
    return flag is not False


def token_renewed(ttl: int | None, renewable: object) -> bool:
    """Whether the cipher renews a token a lookup read with ``ttl`` and ``renewable``: a TTL above
    0, and a flag :func:`renewable_flag` reads as renewable."""
    return ttl is not None and ttl > 0 and renewable_flag(renewable)


def renew_self_needed(lookup_forbidden: bool, ttl: int | None, renewable: object) -> bool:
    """Whether the cipher calls ``auth/token/renew-self`` on a token: one :func:`token_renewed`
    reads as renewed, and one whose ``auth/token/lookup-self`` Vault refused with its 403, since
    the cipher then renews it without lookups, whatever its TTL. This is the rule; the docs that
    name the grant point here rather than restate it."""
    return lookup_forbidden or token_renewed(ttl, renewable)
