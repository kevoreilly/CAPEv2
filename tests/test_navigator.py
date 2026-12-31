import json

from lib.cuckoo.common.integrations.mitre import mitre_navigator_layer
from modules.reporting.navigator import Navigator

RESULTS = {
    "info": {"id": 42},
    "target": {"category": "file", "file": {"name": "sample.exe"}},
    "signatures": [
        {"name": "injection_a", "description": "Injects code"},
        {"name": "injection_b", "description": "Hollows a process"},
    ],
    "ttps": [
        {"signature": "injection_a", "ttps": ["T1055", "U1225"], "mbcs": []},
        {"signature": "injection_b", "ttps": ["T1055", "T1027.002"], "mbcs": []},
        {"signature": "no_description", "ttps": ["T1071"], "mbcs": []},
    ],
}


def _techniques(layer):
    return {t["techniqueID"]: t for t in layer["techniques"]}


def test_layer_header():
    layer = mitre_navigator_layer(RESULTS)
    assert layer["name"] == "CAPE analysis 42"
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"] == {"navigator": "5.0.0", "layer": "4.5"}
    assert "sample.exe" in layer["description"]


def test_score_and_comment_come_from_signatures():
    layer = mitre_navigator_layer(RESULTS)
    techniques = _techniques(layer)
    assert techniques["T1055"]["score"] == 2
    assert techniques["T1055"]["comment"] == "injection_a: Injects code\ninjection_b: Hollows a process"
    assert techniques["T1071"]["comment"] == "no_description"
    assert layer["gradient"]["maxValue"] == 2


def test_non_attck_ids_are_skipped():
    assert "U1225" not in _techniques(mitre_navigator_layer(RESULTS))


def test_parent_of_subtechnique_is_expanded_without_score():
    techniques = _techniques(mitre_navigator_layer(RESULTS))
    assert techniques["T1027.002"]["score"] == 1
    assert techniques["T1027"] == {"techniqueID": "T1027", "showSubtechniques": True}


def test_no_techniques():
    assert mitre_navigator_layer({}) == {}
    assert mitre_navigator_layer({"ttps": [{"signature": "a", "ttps": ["U1225"]}]}) == {}


def test_url_analysis():
    layer = mitre_navigator_layer({**RESULTS, "target": {"category": "url", "url": "http://example.com"}})
    assert "http://example.com" in layer["description"]


def test_report_is_written(tmp_path):
    report = Navigator()
    report.reports_path = str(tmp_path)
    report.run(RESULTS)
    layer = json.loads((tmp_path / "navigator.json").read_text(encoding="utf-8"))
    assert layer == mitre_navigator_layer(RESULTS)


def test_no_report_without_techniques(tmp_path):
    report = Navigator()
    report.reports_path = str(tmp_path)
    report.run({"info": {"id": 1}, "ttps": []})
    assert not (tmp_path / "navigator.json").exists()


def test_parent_and_subtechnique_both_matched():
    results = {
        "info": {"id": 7},
        "signatures": [
            {"name": "sig_parent", "description": "Parent match"},
            {"name": "sig_sub", "description": "Sub match"},
        ],
        "ttps": [
            {"signature": "sig_parent", "ttps": ["T1027"]},
            {"signature": "sig_sub", "ttps": ["T1027.002"]},
        ],
    }
    techniques = _techniques(mitre_navigator_layer(results))
    assert techniques["T1027"] == {
        "techniqueID": "T1027",
        "score": 1,
        "comment": "sig_parent: Parent match",
        "showSubtechniques": True,
    }
    assert techniques["T1027.002"] == {
        "techniqueID": "T1027.002",
        "score": 1,
        "comment": "sig_sub: Sub match",
    }


def test_null_and_missing_fields_are_handled():
    results = {
        "info": None,
        "target": {"category": "file", "file": None},
        "signatures": None,
        "ttps": [
            {"signature": "sig_none_ttps", "ttps": None},
            {"signature": None, "ttps": ["T1055"]},
            {"signature": "sig_ok", "ttps": [None, 123, "T1059.001"]},
        ],
    }
    layer = mitre_navigator_layer(results)
    assert layer["name"] == "CAPE analysis"
    assert layer["description"] == "Techniques detected by CAPE"
    assert "metadata" not in layer
    assert "T1059.001" in _techniques(layer)
    assert _techniques(layer)["T1059"] == {"techniqueID": "T1059", "showSubtechniques": True}


def test_metadata_includes_task_id_and_sha256():
    sha = "a" * 64
    layer = mitre_navigator_layer({**RESULTS, "target": {"category": "file", "file": {"name": "s.exe", "sha256": sha}}})
    assert layer["metadata"] == [
        {"name": "task_id", "value": "42"},
        {"name": "sha256", "value": sha},
    ]


def test_reprocess_removes_stale_report(tmp_path):
    report = Navigator()
    report.reports_path = str(tmp_path)
    report.run(RESULTS)
    assert (tmp_path / "navigator.json").exists()

    report.run({"info": {"id": 42}, "ttps": []})
    assert not (tmp_path / "navigator.json").exists()
