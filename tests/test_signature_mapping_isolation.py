"""Regression tests for ATT&CK and MBC isolation in CAPE signature instances."""

from functools import cached_property

import pytest

from lib.cuckoo.common.abstracts import Signature
from lib.cuckoo.common.mapTTPs import mapTTP, ttpDict


@pytest.fixture(autouse=True)
def reset_defaults(monkeypatch):
    for code in ("T1033", "T1071"):
        monkeypatch.setitem(ttpDict, code, code)
    monkeypatch.setattr(Signature, "ttps", [])
    monkeypatch.setattr(Signature, "mbcs", [])


def test_unmatched_rule_cannot_donate_metadata():
    class Writer(Signature):
        def run(self):
            self.ttps += ["T1071", "T1071.001"]
            self.mbcs += ["OC0006", "C0002"]
            return False

    class Recipient(Signature):
        pass

    before = Recipient({})
    assert not Writer({}).run()
    after = Recipient({})
    for sig in (before, after):
        assert sig.ttps == []
        assert sig.mbcs == []


def test_real_own_tags_are_preserved_and_not_retroactively_mutated():
    class Owner(Signature):
        ttps = ["T1033"]
        mbcs = ["C0002"]

    owner, other = Owner({}), Owner({})
    owner.ttps += ["T1071"]
    owner.mbcs.append("OC0006")
    rows = mapTTP([{"signature": "owner", "ttp": x} for x in owner.ttps], {"owner": owner.mbcs})
    other.mbcs.extend(["C0005.001"])
    assert rows == [{"signature": "owner", "ttps": ["T1033", "T1071"], "mbcs": ["C0002", "OC0006"]}]
    assert other.ttps == ["T1033"]
    assert Owner.ttps == ["T1033"] and Owner.mbcs == ["C0002"]


def test_late_event_cannot_change_another_rules_saved_mbcs():
    class Declared(Signature):
        ttps = ["T1033"]

    match = Declared({})
    saved = {"matched": match.mbcs}
    unrelated = Signature({})
    unrelated.mbcs += ["OC0006", "C0005.001"]
    assert mapTTP([{"signature": "matched", "ttp": "T1033"}], saved)[0]["mbcs"] == []


def test_nested_mbc_values_belong_to_one_instance():
    class Rule(Signature):
        mbcs = {"OB0004": ["B0030"]}

    first, second = Rule({}), Rule({})
    first.mbcs["OB0004"].append("B0031")
    assert second.mbcs == Rule.mbcs == {"OB0004": ["B0030"]}


def test_overlay_does_not_reintroduce_shared_state():
    from lib.cuckoo.core.plugins import RunSignatures

    class Rule(Signature):
        name = "rule"

    overlay = {"rule": {"ttps": ["T1033"], "mbcs": {"OB0004": ["B0030"]}}}
    first, second = Rule({}), Rule({})
    for rule in (first, second):
        RunSignatures._apply_overlay(None, rule, overlay)
    first.ttps.append("T1071")
    first.mbcs["OB0004"].append("B0031")
    assert second.ttps == overlay["rule"]["ttps"] == ["T1033"]
    assert second.mbcs == overlay["rule"]["mbcs"] == {"OB0004": ["B0030"]}


@pytest.mark.parametrize("descriptor", [property, cached_property])
def test_computed_metadata_is_not_read_during_base_initialization(descriptor):
    class Computed(Signature):
        @descriptor
        def ttps(self):
            return self.results["techniques"]

        @descriptor
        def mbcs(self):
            return ["C0002"]

    rule = Computed({"techniques": ["T1033"]})
    assert rule.ttps == ["T1033"]
    assert rule.mbcs == ["C0002"]
