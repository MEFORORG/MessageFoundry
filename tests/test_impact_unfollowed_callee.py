# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Rename false successes the unfollowed-call rule still let through (BACKLOG #5980).

The rule took a role call as followed when any reached function shared the callee's bare name,
so a nested def, a builtin or another module's function named like a reached helper passed. A
method call on a value, a starred or splatted ``Send()`` argument, and a collector filled through
``update``, ``|=``, ``+=`` or a subscript store were not seen at all. In each case the plan reported
no unresolved referrer and ``impact --apply`` left the referrer naming the old object. Each test
loads a real config and checks the plan either rewrites the name or reports the referrer."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from messagefoundry.config import impact
from messagefoundry.config.impact import apply_rename, plan_rename
from messagefoundry.config.reachability import Reference
from messagefoundry.config.wiring import load_config

_HEAD = "from messagefoundry import MLLP, Send, handler, inbound, outbound, router\n\n"

_WIRE = (
    'inbound("IB_P", MLLP(port=2961), router="r_p")\n'
    'outbound("OB_OLD", MLLP(host="127.0.0.1", port=6961))\n'
    'outbound("OB_A", MLLP(host="127.0.0.1", port=6962))\n'
    "\n"
    '@router("r_p")\n'
    "def r_p(msg):\n"
    '    return ["h_p"]\n'
    "\n"
)

_H_P = Reference("handler", "h_p", "outbound", "OB_OLD")


@pytest.fixture(autouse=True)
def _forget_helper_modules(tmp_path: Path) -> object:
    """Config helper modules are imported by name, so one test's ``_util`` must not serve the next."""
    before = set(sys.modules)
    yield None
    root = tmp_path.resolve()
    for name in set(sys.modules) - before:
        file = getattr(sys.modules[name], "__file__", None)
        if file and Path(file).resolve().is_relative_to(root):
            del sys.modules[name]


def _write(tmp_path: Path, files: dict[str, str]) -> Path:
    d = tmp_path / "config"
    d.mkdir()
    for name, body in files.items():
        (d / name).write_text(body, encoding="utf-8", newline="")
    return d


def _text(config_dir: Path) -> str:
    return (config_dir / "mod.py").read_text(encoding="utf-8")


def _handler(module: str, body: str) -> str:
    return _HEAD + module + "\n" + _WIRE + '@handler("h_p")\ndef h_p(msg):\n' + body


#: A helper module whose ``pick``, ``max`` and ``getitem`` are reached through ``label()``.
_UTIL = (
    "def pick():\n    return 'label'\n\n\n"
    "def max(xs):\n    return 'label'\n\n\n"
    "def getitem(a, b):\n    return 'label'\n\n\n"
    "def label():\n    return pick() + max([1]) + getitem(1, 2)\n"
)


@pytest.mark.parametrize(
    ("module", "body"),
    [
        # A nested def named like a reached function.
        (
            'from _util import label\n\nTARGET = "OB_OLD"\n',
            "    tag = label()\n    def pick():\n        return TARGET\n"
            "    return Send(pick(), msg) if tag else None\n",
        ),
        # A local lambda named like one.
        (
            'from _util import label\n\nTARGET = "OB_OLD"\n',
            "    tag = label()\n    pick = lambda: TARGET\n"
            "    return Send(pick(), msg) if tag else None\n",
        ),
        # The builtin max while another module's max is reached.
        (
            'from _util import label\n\nTARGETS = ["OB_OLD"]\n',
            "    tag = label()\n    return Send(max(TARGETS), msg) if tag else None\n",
        ),
        # operator.getitem while another module's getitem is reached.
        (
            'import operator\n\nfrom _util import label\n\nROUTES = {"adt": "OB_OLD"}\n',
            '    tag = label()\n    return Send(operator.getitem(ROUTES, "adt"), msg) if tag else None\n',
        ),
    ],
)
def test_a_callee_named_like_a_reached_function_is_not_taken_for_it(
    tmp_path: Path, module: str, body: str
) -> None:
    config_dir = _write(tmp_path, {"_util.py": _UTIL, "mod.py": _handler(module, body)})
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


@pytest.mark.parametrize(
    ("module", "body"),
    [
        # A module lambda bound to a builtin's name, called with no argument.
        ('set = lambda: ["OB_OLD"]\n', "    return [Send(d, msg) for d in set()]\n"),
        ('list = lambda: ["OB_OLD"]\n', "    return [Send(d, msg) for d in list()]\n"),
        # ... and one called like a copying builtin.
        ('list = lambda xs: ["OB_OLD"]\n', '    return [Send(d, msg) for d in list("x")]\n'),
    ],
)
def test_a_module_binding_that_shadows_a_builtin_is_not_the_builtin(
    tmp_path: Path, module: str, body: str
) -> None:
    config_dir = _write(tmp_path, {"mod.py": _handler(module, body)})
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


@pytest.mark.parametrize(
    ("module", "body"),
    [
        # A method on a class the module defines. Before, the plan rewrote the literal Send and
        # reported clean, leaving Routes.D on the old name.
        (
            "class Routes:\n    D = 'OB_OLD'\n\n    @staticmethod\n    def pick():\n"
            "        return Routes.D\n",
            '    return [Send("OB_OLD", msg), Send(Routes.pick(), msg)]\n',
        ),
        # Pins: a method on a literal or a module constant was already reported.
        ("", '    return Send("OB_OLD".strip(), msg)\n'),
        ('DEST = "OB_OLD"\n', '    return [Send("OB_OLD", msg), Send(DEST.strip(), msg)]\n'),
    ],
)
def test_a_method_call_on_a_value_in_a_role_reports_the_referrer(
    tmp_path: Path, module: str, body: str
) -> None:
    config_dir = _write(tmp_path, {"mod.py": _handler(module, body)})
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


@pytest.mark.parametrize(
    ("module", "body"),
    [
        ("", '    return Send(*("OB_OLD", msg))\n'),
        ("", '    return Send(**{"to": "OB_OLD", "message": msg})\n'),
        (
            "def _send(d, m):\n    return Send(d, m)\n",
            '    return _send(*("OB_OLD", msg))\n',
        ),
        (
            "def _send(d, m):\n    return Send(d, m)\n",
            '    return _send(**{"d": "OB_OLD", "m": msg})\n',
        ),
    ],
)
def test_a_starred_or_splatted_target_reports_the_referrer(
    tmp_path: Path, module: str, body: str
) -> None:
    config_dir = _write(tmp_path, {"mod.py": _handler(module, body)})
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


@pytest.mark.parametrize(
    "fill",
    [
        # A list extended by a name, and a dict filled by subscript (the {} form is a pin: it was
        # already reported).
        "    out = []\n    out += TARGETS\n",
        "    out = dict()\n    for t in TARGETS:\n        out[t] = 1\n",
        "    out = {}\n    for t in TARGETS:\n        out[t] = 1\n",
        # A dict keyed by an identifier, which no literal rewrite reaches.
        "    out = dict()\n    out.update(dict(OB_OLD=1))\n",
        "    out = dict()\n    out.update(OB_OLD=1)\n",
        "    out = dict(OB_OLD=1)\n",
        # An update or |= from a name may be a dict over pairs, keyed by each pair's first item.
        "    out = set()\n    out.update(TARGETS)\n",
        "    out = dict()\n    out.update(TARGETS)\n",
        "    out = {}\n    out.update(TARGETS)\n",
        "    out = set()\n    out |= TARGETS\n",
    ],
)
def test_a_collector_filled_in_a_form_the_scan_does_not_pair_reports_the_referrer(
    tmp_path: Path, fill: str
) -> None:
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                'TARGETS = ["OB_OLD"]\n', fill + "    return [Send(d, msg) for d in out]\n"
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


@pytest.mark.parametrize(
    "fill",
    [
        "    out = set()\n    out.update(set(TARGETS))\n",
        "    out = {}\n    out.update({TARGETS[0]: 1})\n",
        "    out = set()\n    out |= set(TARGETS)\n",
        "    out = {}\n    out.setdefault(TARGETS[0], 1)\n",
    ],
)
def test_a_collector_filled_by_update_is_renamed(tmp_path: Path, fill: str) -> None:
    """An update or ``|=`` whose keys the scan can see (a ``set(...)`` copy, a dict display) gives
    ``out`` those keys, and ``out.setdefault(k, v)`` keys it by ``k``, so the module binding is
    rewritten. Before, a ``set()`` collector planned clean and kept the old name, and a ``{}`` one
    or a ``setdefault`` was reported unresolved."""
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                'TARGETS = ["OB_OLD"]\n', fill + "    return [Send(d, msg) for d in out]\n"
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'TARGETS = ["OB_NEW"]' in _text(config_dir)


def test_a_router_filling_a_dict_by_subscript_reports_the_router(tmp_path: Path) -> None:
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _HEAD + 'NAMES = ["h_p"]\n\n'
            'inbound("IB_P", MLLP(port=2969), router="r_d")\n'
            'outbound("OB_A", MLLP(host="127.0.0.1", port=6969))\n\n\n'
            '@router("r_d")\ndef r_d(msg):\n    out = dict()\n    for t in NAMES:\n'
            "        out[t] = 1\n    return out\n\n\n"
            '@handler("h_p")\ndef h_p(msg):\n    return Send("OB_A", msg)\n'
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "handler", "h_p", "h_new")
    assert plan.unresolved == (Reference("router", "r_d", "handler", "h_p"),)


def test_a_helper_imported_from_a_sibling_module_is_still_followed(tmp_path: Path) -> None:
    """The control: a helper a role calls by its own name, imported or attribute-qualified, is the
    reached function, so its returned name is rewritten and the plan stays clean."""
    config_dir = _write(
        tmp_path,
        {
            "_dests.py": 'def dest():\n    return "OB_OLD"\n',
            "mod.py": _handler(
                "import _dests\nfrom _dests import dest\n",
                "    return [Send(dest(), msg), Send(_dests.dest(), msg)]\n",
            ),
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'return "OB_NEW"' in (config_dir / "_dests.py").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("module", "body"),
    [
        # A helper with no readable source is never scanned, so a call to it is unfollowed.
        (
            "exec(\"def pick():\\n    return 'OB_OLD'\\n\")\n",
            '    return [Send("OB_OLD", msg), Send(pick(), msg)]\n',
        ),
        # A module dict filled in place is still the global: setdefault returns from it.
        (
            'ROUTES = {"adt": "OB_OLD"}\n',
            '    label = ROUTES.setdefault("adt", "")\n    msg.tag = label\n'
            '    return Send(ROUTES["adt"], msg)\n',
        ),
        # Subscript stores nested in a tuple target, and one made through __setitem__.
        (
            'TARGETS = ["OB_OLD"]\n',
            '    out = dict()\n    out[TARGETS[0]], out["OB_A"] = 1, 2\n'
            "    return [Send(d, msg) for d in out]\n",
        ),
        (
            'TARGETS = ["OB_OLD"]\n',
            "    out = dict()\n    out.__setitem__(TARGETS[0], 1)\n"
            "    return [Send(d, msg) for d in out]\n",
        ),
    ],
)
def test_a_form_review_round_one_found_reports_the_referrer(
    tmp_path: Path, module: str, body: str
) -> None:
    config_dir = _write(tmp_path, {"mod.py": _handler(module, body)})
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


def test_an_update_with_several_iterables_renames_each(tmp_path: Path) -> None:
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                'TARGETS = ["OB_OLD"]\nOTHER = ["OB_A"]\n',
                "    out = set()\n    out.update(set(TARGETS), set(OTHER))\n"
                "    return [Send(d, msg) for d in out]\n",
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'TARGETS = ["OB_NEW"]' in _text(config_dir)


def test_a_nested_parameter_named_like_a_helper_does_not_hide_it(tmp_path: Path) -> None:
    """A nested def's own parameter ``pick``, never called there, leaves the outer call to the
    module ``pick`` followed, as before."""
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                'def pick():\n    return "OB_OLD"\n',
                "    def fmt(pick):\n        return 1\n    fmt(0)\n    return Send(pick(), msg)\n",
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'return "OB_NEW"' in _text(config_dir)


@pytest.mark.parametrize(
    ("module", "fill", "renamed"),
    [
        # The module binding holds the name: main read TARGETS as a local and left it.
        ('TARGETS = ["OB_OLD"]\n', '    TARGETS.append("OB_A")\n', 'TARGETS = ["OB_NEW"]'),
        # What the module list is filled with holds it, as main renamed.
        ('TARGETS = []\nOTHER = "OB_OLD"\n', "    TARGETS.append(OTHER)\n", 'OTHER = "OB_NEW"'),
        ('TARGETS = []\nOTHER = ["OB_OLD"]\n', "    TARGETS.extend(OTHER)\n", 'OTHER = ["OB_NEW"]'),
    ],
)
def test_a_module_list_filled_in_place_reads_the_global_and_the_fill(
    tmp_path: Path, module: str, fill: str, renamed: str
) -> None:
    """A module list filled in place is read both as the global and for what it is filled with,
    so either binding is rewritten."""
    config_dir = _write(
        tmp_path,
        {"mod.py": _handler(module, fill + "    return [Send(d, msg) for d in TARGETS]\n")},
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert renamed in _text(config_dir)


def test_a_dict_updated_from_pairs_reports_the_referrer(tmp_path: Path) -> None:
    """``dict.update(PAIRS)`` keys the dict by each pair's first item: the plan rewrote the
    pair's second item, a data value the handler never sends to."""
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                'PAIRS = [("OB_A", "OB_OLD")]\n',
                "    out = {}\n    out.update(PAIRS)\n    return [Send(d, msg) for d in out]\n",
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


def test_a_config_module_filled_in_place_keeps_its_get_a_helper(tmp_path: Path) -> None:
    """``_routes.add(...)`` does not make ``_routes`` a local, so ``_routes.get(...)`` is still the
    module's function and its returned name is rewritten."""
    config_dir = _write(
        tmp_path,
        {
            "_routes.py": 'def add(x):\n    return x\n\n\ndef get(kind):\n    return "OB_OLD"\n',
            "mod.py": _handler(
                "import _routes\n",
                '    _routes.add("x")\n    return Send(_routes.get("adt"), msg)\n',
            ),
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'return "OB_NEW"' in (config_dir / "_routes.py").read_text(encoding="utf-8")


def test_a_local_dict_named_like_a_module_is_iterated_as_the_local(tmp_path: Path) -> None:
    """``for d in cfg.get(...)`` on a local dict reads the dict, as on main, when another function
    imports a module as ``cfg``."""
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                "def _other():\n    import json as cfg\n    return cfg\n",
                '    cfg = {"adt": ["OB_OLD"]}\n    return [Send(d, msg) for d in cfg.get("adt")]\n',
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'cfg = {"adt": ["OB_NEW"]}' in _text(config_dir)


def test_a_local_dict_named_like_a_module_imported_elsewhere_is_the_local(tmp_path: Path) -> None:
    """``cfg.get(...)`` on a local dict is a dict read even when another function imports a module
    as ``cfg``, so the literal is rewritten, as on main."""
    config_dir = _write(
        tmp_path,
        {
            "mod.py": _handler(
                "def _other():\n    import json as cfg\n    return cfg\n",
                '    cfg = {"adt": "OB_OLD"}\n    return Send(cfg.get("adt"), msg)\n',
            )
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'cfg = {"adt": "OB_NEW"}' in _text(config_dir)


@pytest.mark.parametrize(
    ("files", "body"),
    [
        # A generator's own iteration variable named like a reached helper.
        (
            {
                "mod.py": 'TARGET = "OB_OLD"\nFNS = [lambda: TARGET]\n\n\n'
                'def pick():\n    return "OB_A"\n'
            },
            '    first = pick()\n    out = [Send("OB_OLD", msg), Send(first, msg)]\n'
            "    return out + [Send(d, msg) for d in (pick() for pick in FNS)]\n",
        ),
        # A nested def importing a function of a reached helper's name.
        (
            {
                "_x.py": 'def pick():\n    return "OB_OLD"\n',
                "mod.py": 'def pick():\n    return "OB_A"\n',
            },
            "    first = pick()\n    def inner():\n        from _x import pick\n"
            '        return Send(pick(), msg)\n    return [Send("OB_OLD", msg), Send(first, msg), inner()]\n',
        ),
        # A **kw collector keyed by an identifier.
        ({"mod.py": ""}, ""),
    ],
)
def test_a_form_review_round_two_found_reports_the_referrer(
    tmp_path: Path, files: dict[str, str], body: str
) -> None:
    files = dict(files)
    if body:
        files["mod.py"] = _handler(files["mod.py"], body)
    else:
        files["mod.py"] = (
            _HEAD + _WIRE + '@handler("h_p")\ndef h_p(msg, **kw):\n    kw.update(OB_OLD=1)\n'
            '    return [Send("OB_OLD", msg)] + [Send(d, msg) for d in kw]\n'
        )
    config_dir = _write(tmp_path, files)
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == (_H_P,)


@pytest.mark.parametrize(
    ("normcase", "expected"),
    [(str.lower, {"Feed.PY", "mod.py"}), (lambda name: name, {"mod.py"})],
)
def test_the_reader_census_matches_py_files_by_the_platform_case_rule(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    normcase: Callable[[str], str],
    expected: set[str],
) -> None:
    """The census of modules that may read a rewritten binding uses the loader's suffix rule. With
    Windows' case folding, ``Feed.PY`` is loaded, so it must be checked as a reader; before, it was
    skipped on every platform, and a rename could miss a reader there."""
    for name in ("mod.py", "Feed.PY", "notes.txt"):
        (tmp_path / name).write_text("", encoding="utf-8")
    monkeypatch.setattr(os.path, "normcase", normcase)
    found = impact._config_modules(tmp_path)
    assert found is not None
    assert {Path(f).name for f in found} == expected


def test_a_config_module_function_named_get_is_followed_as_a_helper(tmp_path: Path) -> None:
    """``_routes.get(...)`` on a config module is that module's function, not a dict method, so its
    returned name is rewritten. Before, it was read as a dict ``.get`` and left on the old name."""
    config_dir = _write(
        tmp_path,
        {
            "_routes.py": 'def get(kind):\n    return "OB_OLD"\n',
            "mod.py": _handler("import _routes\n", '    return Send(_routes.get("adt"), msg)\n'),
        },
    )
    plan = plan_rename(load_config(config_dir), config_dir, "outbound", "OB_OLD", "OB_NEW")
    assert plan.unresolved == ()
    apply_rename(plan)
    assert 'return "OB_NEW"' in (config_dir / "_routes.py").read_text(encoding="utf-8")
