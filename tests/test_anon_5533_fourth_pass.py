# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The default rules map the person fields of EVN, PD1, IN1 and IN2, the job codes NK1-11 and
GT1-50 and the v2.7 telecoms PID-40 and NK1-40/41, that BACKLOG #5533's third pass left unmapped.

After the third pass (``tests/test_anon_5533_third_pass.py``) the rules comment named NK1-11 and
GT1-50 as fields of the class with no rule, and the EVN, PD1, IN1 and IN2 segments, which the
default map already scrubs, still carried unmapped ids, names, phones, birth places and job codes,
so plain ``anonymize`` passed them through as captured. This pins each to a kind, checks on both
adapters that a made-up value in each is gone, whole, and keeps a control that shows the value
survives when its rule is taken away.

Every kind this pass uses writes the whole value afresh, so it is at least as strict as leaving
the field unmapped was under ``require_full_coverage``, which refused any value in it: no kind
here keeps a component the sender wrote (``id`` and ``mrn`` keep CX.3 to CX.6, CX.9 and CX.10)
or part of a date (``date`` keeps the year, and its field is exempt from the site-code scrub).
Every message here is synthetic (CLAUDE.md section 9), and no test prints a message body.
"""

from __future__ import annotations

import functools
import re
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
    "PID-40": _K.PHONE,
    "NK1-11": _K.FREETEXT,
    "NK1-40": _K.PHONE,
    "NK1-41": _K.PHONE,
    "GT1-50": _K.FREETEXT,
    "EVN-5": _K.PROVIDER,
    "PD1-10": _K.FREETEXT,
    "PD1-14": _K.FREETEXT,
    "IN1-9": _K.FREETEXT,
    "IN1-14": _K.FREETEXT,
    "IN1-28": _K.FREETEXT,
    "IN1-30": _K.PROVIDER,
    "IN1-52": _K.FREETEXT,
    "IN2-1": _K.FREETEXT,
    "IN2-6": _K.FREETEXT,
    "IN2-7": _K.NAME,
    "IN2-8": _K.FREETEXT,
    "IN2-9": _K.NAME,
    "IN2-10": _K.FREETEXT,
    "IN2-12": _K.FREETEXT,
    "IN2-13": _K.FREETEXT,
    "IN2-22": _K.NAME,
    "IN2-23": _K.FREETEXT,
    "IN2-26": _K.FREETEXT,
    "IN2-40": _K.NAME,
    "IN2-46": _K.FREETEXT,
    "IN2-47": _K.FREETEXT,
    "IN2-49": _K.NAME,
    "IN2-50": _K.PHONE,
    "IN2-52": _K.NAME,
    "IN2-53": _K.PHONE,
    "IN2-58": _K.PHONE,
    "IN2-61": _K.FREETEXT,
    "IN2-63": _K.PHONE,
    "IN2-64": _K.PHONE,
    "IN2-69": _K.FREETEXT,
    "IN2-70": _K.FREETEXT,
}

# A distinct made-up value in every listed field. Every token of four characters or more is found
# nowhere else in the message, so its absence from the output is a reading about that field alone.
# An id field carries a name in a component an identifier kind would keep, so a kind that kept
# one would fail here. The phone numbers use an exchange no phone surrogate writes (it writes 555).
_VALUES = {
    "PID-40": "^PRN^PH^^1^000^3210140",
    "NK1-11": "NKJOBCODEWELD^NKCLASSFT^NKJOBDESCRIPTION",
    "NK1-40": "^PRN^PH^^1^000^3210240",
    "NK1-41": "000-321-0241",
    "GT1-50": "GTJOBCODEPILOT^GTCLASSFT^GTJOBDESCRIPTION",
    "EVN-5": "OPERATORXCN77^OPERATORSURNAME^OPAL",
    "PD1-10": "DUPPATIENT55^^^DUPAUTHORITYNAME^MR^DUPFACILITYNAME",
    "PD1-14": "WORSHIPPLACENAME^L^991",
    "IN1-9": "INGROUPNAMEACME^L^992",
    "IN1-14": "AUTHNUMBERAB14^20190314^AUTHSOURCENAME",
    "IN1-28": "PREADMITCERTAB28",
    "IN1-30": "VERIFIERXCN30^VERIFIERSURNAME^VERA",
    "IN1-52": "INSUREDBIRTHTOWN",
    "IN2-1": "INSEMPLOYEEID01^^^EMPLOYERSURNAME^EI",
    "IN2-6": "MEDICARECARDAB06^^^CARDHOLDERSURNAME",
    "IN2-7": "MEDICAIDCASESURNAME^CASEY",
    "IN2-8": "MEDICAIDCASENO08",
    "IN2-9": "MILSPONSORSURNAME^SAMM",
    "IN2-10": "MILITARYIDNO10",
    "IN2-12": "MILITARYORGUNITNAME",
    "IN2-13": "MILITARYSTATIONNAME",
    "IN2-22": "APPROVERSURNAME^APRIL",
    "IN2-23": "APPROVERJOBTITLE",
    "IN2-26": "PAYORSUBSCRIBER26^^^SUBSCRIBERPLANNAME^SN",
    "IN2-40": "INSMAIDENSURNAME^MAEB",
    "IN2-46": "INSUREDJOBTITLECOOK",
    "IN2-47": "INJOBCODEBAKE^INCLASSFT^INJOBDESCRIPTION",
    "IN2-49": "EMPCONTACTSURNAME^EMMA",
    "IN2-50": "000-321-0150",
    "IN2-52": "INSCONTACTSURNAME^IVYB",
    "IN2-53": "000-321-0153",
    "IN2-58": "000-321-0158",
    "IN2-61": "PATMEMBERNO61^^^MEMBERPLANNAME^MB",
    "IN2-63": "000-321-0163",
    "IN2-64": "000-321-0164",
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
        r"MSH|^~\&|SAPP|SFAC|RAPP|RFAC|20260315142233||ADT^A04|MSGCTRL|P|2.7",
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


def _secret_parts(address: str) -> list[str]:
    """The parts of a value that must not survive: every token of four characters or more, and of
    a phone number its exchange and line digits as written."""
    value = _VALUES[address]
    if _NEW_DEFAULTS[address] is _K.PHONE:
        return [value[-8:] if "-" in value else value.split("^")[-1]]
    return [token for token in re.split(r"[\^&~]", value) if len(token) >= 4]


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
        for part in _secret_parts(address):
            assert _MESSAGE.count(part) == 1, (address, part)


def test_no_kind_this_pass_uses_keeps_part_of_the_value() -> None:
    """The kinds that keep part of a value, the identifier kinds' issuer components and the date
    kind's year, would let through what ``require_full_coverage`` refused before (BACKLOG #5533)."""
    keeping = {_K.ID, _K.MRN, _K.SSN, _K.DLN, _K.DATE, _K.DOB, _K.KEEP}
    assert not keeping & set(_NEW_DEFAULTS.values())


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
    for part in _secret_parts(address):
        assert part not in replaced, part


def test_both_adapters_agree_on_the_message() -> None:
    assert _out(engine_anonymize) == _out(tee_anonymize)
