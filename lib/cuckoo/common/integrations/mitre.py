# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import logging
import os
import re

from lib.cuckoo.common.constants import CUCKOO_ROOT

log = logging.getLogger("mitre")

# Signatures can also carry IDs of other catalogs, e.g. Unprotect (U1225)
ATTCK_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")


def mitre_generate_attck(results, mitre):
    attck = {}
    ttp_dict = {}

    if not mitre or not hasattr(mitre, "enterprise"):
        print("Missed dependency: uv pip install git+https://github.com/CAPESandbox/pyattck")
        return attck

    # [{'signature': 'http_request', 'ttps': ['T1071']}, {'signature': 'modify_proxy', 'ttps': ['T1112']}, {'signature': 'recon_fingerprint', 'ttps': ['T1012', 'T1082']}]
    for ttp_block in results["ttps"]:
        for ttp in ttp_block.get("ttps", []):
            ttp_dict.setdefault(ttp, set()).add(ttp_block["signature"])
    try:
        for technique in mitre.enterprise.techniques:
            if technique.technique_id not in list(ttp_dict.keys()):
                continue
            for tactic in technique.tactics:
                attck.setdefault(tactic.name, []).append(
                    {
                        "t_id": technique.technique_id,
                        "ttp_name": technique.name,
                        "description": technique.description,
                        "signature": list(ttp_dict[technique.technique_id]),
                    }
                )
    except FileNotFoundError:
        print("MITRE Att&ck data missed, execute: 'uv run --no-sync python utils/community.py -waf --mitre'")
    except AttributeError:
        print("Missed dependency: uv pip install git+https://github.com/CAPESandbox/pyattck")
    except Exception as e:
        # simplejson.errors.JSONDecodeError
        log.error(("Mitre", e))

    return attck


def mitre_navigator_layer(results):
    """Build a MITRE ATT&CK Navigator layer from the TTPs of an analysis.

    Each technique is scored by the number of distinct signatures that matched it, and
    lists them in its comment. It doesn't require pyattck; data/mitre/TTPs.json
    (utils/community.py --mitre-offline) is only needed to remap legacy ATT&CK IDs.
    Format: https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md

    @param results: CAPE results dict.
    @return: layer dict, or an empty dict if there are no ATT&CK techniques.
    """
    techniques = {}
    for ttp_block in results.get("ttps") or []:
        signature = ttp_block.get("signature")
        if not signature:
            continue
        for ttp in ttp_block.get("ttps") or []:
            if isinstance(ttp, str) and ATTCK_TECHNIQUE_ID.fullmatch(ttp):
                techniques.setdefault(ttp, set()).add(signature)

    if not techniques:
        return {}

    descriptions = {sig.get("name"): sig.get("description") for sig in results.get("signatures") or []}
    # Sub-techniques are collapsed by default, so their parents have to be expanded
    parents = {ttp.split(".", 1)[0] for ttp in techniques if "." in ttp}

    entries = []
    for ttp in sorted(techniques.keys() | parents):
        entry = {"techniqueID": ttp}
        if ttp in techniques:
            signatures = sorted(techniques[ttp])
            entry["score"] = len(signatures)
            entry["comment"] = "\n".join(f"{name}: {descriptions[name]}" if descriptions.get(name) else name for name in signatures)
        if ttp in parents:
            entry["showSubtechniques"] = True
        entries.append(entry)

    task_id = (results.get("info") or {}).get("id")
    target = results.get("target") or {}
    target_file = target.get("file") or {}
    target_name = target_file.get("name") or target.get("url") or ""
    sha256 = target_file.get("sha256") or ""

    layer = {
        "name": f"CAPE analysis {task_id}" if task_id is not None else "CAPE analysis",
        "versions": {"navigator": "5.0.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Techniques detected by CAPE in {target_name}" if target_name else "Techniques detected by CAPE",
        "techniques": entries,
        "gradient": {
            "colors": ["#ffe0e0", "#ff6666"],
            "minValue": 0,
            "maxValue": max(len(signatures) for signatures in techniques.values()),
        },
    }

    metadata = []
    if task_id is not None:
        metadata.append({"name": "task_id", "value": str(task_id)})
    if sha256:
        metadata.append({"name": "sha256", "value": str(sha256)})
    if metadata:
        layer["metadata"] = metadata

    return layer


def init_mitre_attck(online: bool = False):
    config = False
    mitre = False

    try:
        from pyattck import Attck

        if online:
            from pyattck.configuration import Configuration

            config = Configuration()
    except ImportError:
        print("Missed dependency: install pyattck library, see requirements for proper version")
        return

    try:
        mitre = Attck(
            nested_techniques=True,
            use_config=False,
            save_config=False,
            config_file_path=os.path.join(CUCKOO_ROOT, "data", "mitre", "config.yml"),
            data_path=os.path.join(CUCKOO_ROOT, "data", "mitre"),
            enterprise_attck_json=(
                config.enterprise_attck_json if online else os.path.join(CUCKOO_ROOT, "data", "mitre", "enterprise_attck_json.json")
            ),
            pre_attck_json=config.pre_attck_json if online else os.path.join(CUCKOO_ROOT, "data", "mitre", "pre_attck_json.json"),
            mobile_attck_json=(
                config.mobile_attck_json if online else os.path.join(CUCKOO_ROOT, "data", "mitre", "mobile_attck_json.json")
            ),
            ics_attck_json=config.ics_attck_json if online else os.path.join(CUCKOO_ROOT, "data", "mitre", "ics_attck_json.json"),
            nist_controls_json=(
                config.nist_controls_json if online else os.path.join(CUCKOO_ROOT, "data", "mitre", "nist_controls_json.json")
            ),
            generated_nist_json=(
                config.generated_nist_json if online else os.path.join(CUCKOO_ROOT, "data", "mitre", "generated_nist_json.json")
            ),
        )
    except Exception as e:
        log.error("Can't initialize mitre's Attck class: %s", str(e))

    return mitre


def mitre_update():
    """Urls might change, for proper urls see https://github.com/swimlane/pyattck"""

    mitre = init_mitre_attck(online=True)
    if mitre:
        print("[+] Updating MITRE datasets")
        mitre.update()


def mitre_load(enabled: bool = False):
    mitre = False
    HAVE_MITRE = False
    pyattck_version = ()

    if not enabled:
        return mitre, HAVE_MITRE, pyattck_version

    try:
        mitre = init_mitre_attck()
        HAVE_MITRE = True

    except ImportError:
        print("Missed pyattck dependency: check requirements.txt for exact pyattck version")

    return mitre, HAVE_MITRE, pyattck_version
