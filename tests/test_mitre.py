# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import os

import pytest

from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.integrations.mitre import mitre_generate_attck, mitre_load
from utils.community import install

_MITRE_DATA_FILES = (
    "enterprise_attck_json.json",
    "pre_attck_json.json",
    "mobile_attck_json.json",
    "ics_attck_json.json",
    "nist_controls_json.json",
    "generated_nist_json.json",
)


def _has_mitre_data() -> bool:
    mitre_dir = os.path.join(CUCKOO_ROOT, "data", "mitre")
    return all(os.path.isfile(os.path.join(mitre_dir, name)) for name in _MITRE_DATA_FILES)


def test_mitre_attck():
    pytest.importorskip("pyattck")
    mitre, _, pyattck_version = mitre_load(True)
    assert mitre

    data = {
        "ttps": [
            {"signature": "http_request", "ttps": ["T1071"]},
            {"signature": "modify_proxy", "ttps": ["T1112"]},
            {"signature": "recon_fingerprint", "ttps": ["T1012", "T1082"]},
        ]
    }

    # Download mitre jsons only when not already staged (e.g. by CI or a local install)
    if not _has_mitre_data():
        install(
            ["mitre"],
            True,
            True,
            clean=False,
            access_token=os.environ.get("GITHUB_TOKEN") or None,
            url="https://github.com/CAPESandbox/community/archive/master.tar.gz",
        )
    assert _has_mitre_data(), "MITRE data files are missing after community install"
    attck = mitre_generate_attck(data, mitre)
    assert "Discovery" in attck
    assert len(attck["Discovery"]) == 2
    assert sorted(attck["Discovery"][0]["signature"]) == ["recon_fingerprint"]
    assert not attck["Discovery"][0]["t_id"].startswith("attack-pattern")
    assert attck["Discovery"][0]["t_id"] == "T1082"


if __name__ == "__main__":
    test_mitre_attck()
