# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The default rules map the person fields of EVN, PD1, IN1 and IN2, and the job codes NK1-11 and
GT1-50, that BACKLOG #5533's third pass left unmapped.

After the third pass (``tests/test_anon_5533_third_pass.py``) the rules comment named NK1-11 and
GT1-50 as fields of the class with no rule, and the EVN, PD1, IN1 and IN2 segments, which the
default map already scrubs, still carried unmapped ids, names, phones, birth places, job codes and
dates, so plain ``anonymize`` passed them through as captured. This pins each to a kind, checks on
both adapters that a made-up value in each is gone, and keeps a control that shows the value
survives when its rule is taken away. Every message here is synthetic (CLAUDE.md section 9), and
no test prints a message body.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any

import pytest

from messagefoundry_toolkit.anon import SurrogateKind
from messagefoundry_toolkit.anon import anonymize as engine_anonymize
from messagefoundry_toolkit.anon import rules as engine_rules
from tee.anon import anonymize as tee_anonymize
from tee.anon import rules as tee_rules

_SALT = "b5533-fourth-salt-0123456789abcdef-fedcba"
_EACH_RULES = pytest.mark.parametrize("module", (engine_rules, tee_rules), ids=("engine", "tee"))
_EACH_ADAPTER = pytest.mark.parametrize(
    "adapter", (engine_anonymize, tee_anonymize), ids=("engine", "tee")
)

_K = SurrogateKind
# The fields this pass added to DEFAULT_RULES, with the kind each takes.
_NEW_DEFAULTS = {
    "NK1-11": _K.FREETEXT,
    "GT1-50": _K.FREETEXT,
    "EVN-3": _K.DATE,
    "EVN-5": _K.PROVIDER,
    "PD1-10": _K.MRN,
    "PD1-13": _K.DATE,
    "PD1-14": _K.FREETEXT,
    "PD1-17": _K.DATE,
    "PD1-18": _K.DATE,
    "IN1-9": _K.FREETEXT,
    "IN1-10": _K.ID,
    "IN1-12": _K.DATE,
    "IN1-13": _K.DATE,
    "IN1-24": _K.DATE,
    "IN1-26": _K.DATE,
    "IN1-28": _K.ID,
    "IN1-29": _K.DATE,
    "IN1-30": _K.PROVIDER,
    "IN1-51": _K.DATE,
    "IN1-52": _K.FREETEXT,
    "IN2-1": _K.ID,
    "IN2-6": _K.ID,
    "IN2-7": _K.NAME,
    "IN2-8": _K.ID,
    "IN2-9": _K.NAME,
    "IN2-10": _K.ID,
    "IN2-12": _K.FREETEXT,
    "IN2-13": _K.FREETEXT,
    "IN2-17": _K.DATE,
    "IN2-22": _K.NAME,
    "IN2-26": _K.ID,
    "IN2-40": _K.NAME,
    "IN2-44": _K.DATE,
    "IN2-45": _K.DATE,
    "IN2-46": _K.FREETEXT,
    "IN2-47": _K.FREETEXT,
    "IN2-49": _K.NAME,
    "IN2-50": _K.PHONE,
    "IN2-52": _K.NAME,
    "IN2-53": _K.PHONE,
    "IN2-55": _K.DATE,
    "IN2-56": _K.DATE,
    "IN2-58": _K.PHONE,
    "IN2-61": _K.ID,
    "IN2-63": _K.PHONE,
    "IN2-64": _K.PHONE,
    "IN2-69": _K.FREETEXT,
    "IN2-70": _K.FREETEXT,
}
_DATES = frozenset(address for address, kind in _NEW_DEFAULTS.items() if kind is _K.DATE)

# A distinct made-up value in every listed field. Each date has its own month and day, found
# nowhere else in the message, and the date kind keeps only the year 2019. Every other value's
# first component is a token found nowhere else, so its absence from the output is a reading
# about that field alone. The phone numbers sit in the 555-01XX fiction range.
_VALUES = {
    "NK1-11": "NKJOBCODEWELD^NKCLASSFT^NKJOBDESCRIPTION",
    "GT1-50": "GTJOBCODEPILOT^GTCLASSFT^GTJOBDESCRIPTION",
    "EVN-3": "20190201101500",
    "EVN-5": "OPERATORXCN77^OPERATORSURNAME^OPAL",
    "PD1-10": "DUPPATIENT55^^^HOSP^MR",
    "PD1-13": "20190203",
    "PD1-14": "WORSHIPPLACENAME^L^991",
    "PD1-17": "20190205",
    "PD1-18": "20190207",
    "IN1-9": "INGROUPNAMEACME^L^992",
    "IN1-10": "INGROUPEMPID10^^^EMPR^EI",
    "IN1-12": "20190209",
    "IN1-13": "20190211",
    "IN1-24": "20190213",
    "IN1-26": "20190215",
    "IN1-28": "PREADMITCERTAB28",
    "IN1-29": "20190217083000",
    "IN1-30": "VERIFIERXCN30^VERIFIERSURNAME^VERA",
    "IN1-51": "20190219",
    "IN1-52": "INSUREDBIRTHTOWN",
    "IN2-1": "INSEMPLOYEEID01^^^EMPR^EI",
    "IN2-6": "MEDICARECARDAB06",
    "IN2-7": "MEDICAIDCASESURNAME^CASEY",
    "IN2-8": "MEDICAIDCASENO08",
    "IN2-9": "MILSPONSORSURNAME^SAM",
    "IN2-10": "MILITARYIDNO10",
    "IN2-12": "MILITARYORGUNITNAME",
    "IN2-13": "MILITARYSTATIONNAME",
    "IN2-17": "20190221",
    "IN2-22": "APPROVERSURNAME^APRIL",
    "IN2-26": "PAYORSUBSCRIBER26^^^PAYR^SN",
    "IN2-40": "INSMAIDENSURNAME^MAE",
    "IN2-44": "20190223",
    "IN2-45": "20190225",
    "IN2-46": "INSUREDJOBTITLECOOK",
    "IN2-47": "INJOBCODEBAKE^INCLASSFT^INJOBDESCRIPTION",
    "IN2-49": "EMPCONTACTSURNAME^EMMA",
    "IN2-50": "000-555-0150",
    "IN2-52": "INSCONTACTSURNAME^IVY",
    "IN2-53": "000-555-0153",
    "IN2-55": "20190227",
    "IN2-56": "20190301",
    "IN2-58": "000-555-0158",
    "IN2-61": "PATMEMBERNO61^^^PLAN^MB",
    "IN2-63": "000-555-0163",
    "IN2-64": "000-555-0164",
    "IN2-69": "INSUREDORGNAME^L^993",
    "IN2-70": "INSEMPLOYERORGNAME^L^994",
}


def _segment(seg_id: str, **known: str) -> str:
    """One segment with field 1 set to ``1`` (``A04`` for EVN) unless a listed value is there,
    each listed value in place, and ``known`` (a field number written ``f3``) filled in too."""
    fields = {int(a.split("-")[1]): v for a, v in _VALUES.items() if a.startswith(seg_id + "-")}
    fields.update({int(key[1:]): value for key, value in known.items()})
    fields.setdefault(1, "A04" if seg_id == "EVN" else "1")
    return "|".join([seg_id] + [fields.get(i, "") for i in range(1, max(fields) + 1)])


_MESSAGE = "\r".join(
    (
        r"MSH|^~\&|SAPP|SFAC|RAPP|RFAC|20260315142233||ADT^A04|MSGCTRL|P|2.5.1",
        _segment("EVN", f2="20260315142233"),
        _segment("PID", f3="12345^^^HOSP^MR", f5="DOE^JOHN"),
        _segment("PD1"),
        _segment("NK1"),
        _segment("GT1"),
        _segment("IN1", f2="PLAN1^PLAN"),
        _segment("IN2"),
    )
)


def _field_of(message: str, address: str) -> str:
    seg_id, num = address.split("-")
    line = next(seg for seg in message.split("\r") if seg.startswith(seg_id + "|"))
    fields = line.split("|")
    return fields[int(num)] if int(num) < len(fields) else ""


def _secret_part(address: str) -> str:
    """The part of a value that must not survive: a date's MMDD, else its first component."""
    value = _VALUES[address]
    return value[4:8] if address in _DATES else value.split("^")[0]


@functools.cache
def _out(adapter: Callable[..., str]) -> str:
    return adapter(_MESSAGE, salt=_SALT)


@functools.cache
def _out_without_new_rules(adapter: Callable[..., str]) -> str:
    """Each adapter runs on its own copy of the defaults, less the fields this pass mapped."""
    module: Any = tee_rules if adapter is tee_anonymize else engine_rules
    rules = tuple(r for r in module.DEFAULT_RULES if r.path not in _NEW_DEFAULTS)
    return adapter(_MESSAGE, salt=_SALT, rules=rules)


def test_the_tables_name_the_same_fields() -> None:
    """A guard on this file: a field with a kind and no value would be checked nowhere."""
    assert sorted(_NEW_DEFAULTS) == sorted(_VALUES)


def test_every_secret_part_is_found_once_in_the_message() -> None:
    """A secret part found elsewhere in the message would make its absence a reading about more
    than its own field."""
    for address in _VALUES:
        assert _MESSAGE.count(_secret_part(address)) == 1, address


@_EACH_RULES
def test_the_default_rules_map_every_field_on_the_list(module: Any) -> None:
    kinds = {rule.path: rule.kind for rule in module.DEFAULT_RULES}
    for address, kind in _NEW_DEFAULTS.items():
        assert kinds.get(address) == kind, address


@pytest.mark.parametrize("address", sorted(_VALUES))
def test_the_control_message_carries_a_value_in_every_listed_field(address: str) -> None:
    """Without this, a field the control never populated would read as scrubbed."""
    assert _field_of(_MESSAGE, address) == _VALUES[address] != ""


@pytest.mark.parametrize("address", sorted(_VALUES))
@_EACH_ADAPTER
def test_without_its_rule_the_value_passes_as_captured(
    adapter: Callable[..., str], address: str
) -> None:
    """The negative control: the rule is what removes the value, not something else in the run."""
    assert _field_of(_out_without_new_rules(adapter), address) == _VALUES[address]


@pytest.mark.parametrize("address", sorted(_VALUES))
@_EACH_ADAPTER
def test_every_listed_value_is_replaced(adapter: Callable[..., str], address: str) -> None:
    replaced = _field_of(_out(adapter), address)
    assert replaced != _VALUES[address]
    assert _secret_part(address) not in replaced


def test_both_adapters_agree_on_the_message() -> None:
    assert _out(engine_anonymize) == _out(tee_anonymize)
