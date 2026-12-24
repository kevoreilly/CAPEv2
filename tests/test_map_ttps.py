# This file is part of CAPE Sandbox - https://github.com/kevoreilly/CAPEv2
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common import mapTTPs


def test_map_ttp_preserves_subtechniques_and_remaps_legacy(monkeypatch):
    monkeypatch.setattr(mapTTPs, "ttpDict", {"T1045": "T1027.002", "T1071": "T1071"})
    raw = [
        {"ttp": "T1045", "signature": "sig_pack"},
        {"ttp": "T1027.002", "signature": "sig_pack"},
        {"ttp": "T1059.007", "signature": "sig_js"},
        {"ttp": "T1071", "signature": "sig_net"},
        {"ttp": "T1071.001", "signature": "sig_net"},
    ]
    snapshot = [dict(item) for item in raw]

    mapped = mapTTPs.mapTTP(raw, {"sig_net": ["B0030"]})

    assert raw == snapshot
    assert mapped == [
        {"signature": "sig_pack", "ttps": ["T1027.002"], "mbcs": []},
        {"signature": "sig_js", "ttps": ["T1059.007"], "mbcs": []},
        {"signature": "sig_net", "ttps": ["T1071", "T1071.001"], "mbcs": ["B0030"]},
    ]


def test_map_ttp_without_ttp_dict_keeps_valid_attck_ids_only(monkeypatch):
    monkeypatch.setattr(mapTTPs, "ttpDict", {})
    raw = [
        {"ttp": "T1055", "signature": "sig_a"},
        {"ttp": "T1562.001", "signature": "sig_a"},
        {"ttp": "U1225", "signature": "sig_a"},
        {"ttp": "C0017.002", "signature": "sig_a"},
        {"ttp": "E1055.m01", "signature": "sig_a"},
        {"ttp": None, "signature": "sig_a"},
        {"ttp": "T1055", "signature": None},
    ]

    assert mapTTPs.mapTTP(raw, {}) == [{"signature": "sig_a", "ttps": ["T1055", "T1562.001"], "mbcs": []}]
