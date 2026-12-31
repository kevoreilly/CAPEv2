from types import SimpleNamespace

import pytest

from lib.cuckoo.common.mapTTPs import mapTTP, ttpDict
from modules.reporting.maec5 import MaecReport
from modules.reporting.mitre import MITRE_TTPS


def test_mbc_only_rows_follow_mapped_signatures(monkeypatch):
    monkeypatch.setitem(ttpDict, "T1033", "T1033")
    monkeypatch.delitem(ttpDict, "U1225", raising=False)
    monkeypatch.delitem(ttpDict, "INVALID", raising=False)
    rows = mapTTP(
        [
            {"signature": "unknown", "ttp": "INVALID"},
            {"signature": "mapped", "ttp": "T1033"},
            {"signature": "subtechnique", "ttp": "T1071.001"},
            {"signature": "unprotect", "ttp": "U1225"},
        ],
        {
            "only": ["C0002"],
            "empty": [],
            "subtechnique": ["C0003"],
            "mapped": ["C0004"],
            "unknown": ["C0005"],
            "unprotect": ["C0006"],
        },
    )
    assert rows == [
        {"signature": "mapped", "ttps": ["T1033"], "mbcs": ["C0004"]},
        {"signature": "subtechnique", "ttps": ["T1071.001"], "mbcs": ["C0003"]},
        {"signature": "only", "ttps": [], "mbcs": ["C0002"]},
        {"signature": "unknown", "ttps": [], "mbcs": ["C0005"]},
        {"signature": "unprotect", "ttps": [], "mbcs": ["C0006"]},
    ]


def test_mbc_only_does_not_require_attack_data():
    results = {"ttps": mapTTP([], {"only": ["C0002"]})}
    assert results["ttps"] == [{"signature": "only", "ttps": [], "mbcs": ["C0002"]}]
    reporter = SimpleNamespace(mitre=object(), primaryInstance={})
    MITRE_TTPS.run(reporter, results)
    MaecReport.add_mitre_attack(reporter, results)
    assert "mitre_attck" not in results
    assert "mitre_attck" not in reporter.primaryInstance


@pytest.mark.parametrize("row", [{"ttp": "T1033"}, {"ttps": ["T1082", "T1033"]}])
def test_maec_skips_empty_techniques_and_keeps_attribution(row):
    technique = SimpleNamespace(id="T1033", name="Discovery", description="Test")
    enterprise = SimpleNamespace(tactics=[SimpleNamespace(name="Discovery", techniques=[technique])])
    reporter = SimpleNamespace(mitre=SimpleNamespace(enterprise=enterprise), primaryInstance={})
    rows = [{"signature": "only", "ttps": [], "mbcs": ["C0002"]}, {"signature": "owner", **row}]
    MaecReport.add_mitre_attack(reporter, {"ttps": rows})
    assert [item["Discovery"]["signature"] for item in reporter.primaryInstance["mitre_attck"]] == ["owner"]


def test_mixed_report_does_not_attribute_a_technique_to_mbc_only_signatures():
    tactic = SimpleNamespace(name="Discovery")
    technique = SimpleNamespace(id="attack-pattern-test", technique_id="T1033", name="Discovery", description="Test", tactics=[tactic])
    tactic.techniques = [technique]
    enterprise = SimpleNamespace(tactics=[tactic], techniques=[technique])
    reporter = SimpleNamespace(mitre=SimpleNamespace(enterprise=enterprise), primaryInstance={})
    results = {"ttps": [{"signature": "only", "ttps": [], "mbcs": ["C0002"]}, {"signature": "owner", "ttps": ["T1033"]}]}
    MITRE_TTPS.run(reporter, results)
    MaecReport.add_mitre_attack(reporter, results)
    assert results["mitre_attck"]["Discovery"][0]["signature"] == ["owner"]
    assert reporter.primaryInstance["mitre_attck"][0]["Discovery"]["signature"] == "owner"
