import json
import os
from collections import defaultdict

from lib.cuckoo.common.abstracts import CUCKOO_ROOT
from lib.cuckoo.common.integrations.mitre import ATTCK_TECHNIQUE_ID

ttpDict = {}
ttps_map_file = os.path.join(CUCKOO_ROOT, "data", "mitre", "TTPs.json")
if os.path.exists(ttps_map_file):
    try:
        with open(ttps_map_file, "r") as f:
            ttpDict = json.load(f)
    except Exception as e:
        print("Can't load TTPs.json file", e)


# Read the config file
def mapTTP(oldTTPs: list, mbcs: dict):
    """
    Maps old TTPs (Tactics, Techniques, and Procedures) to a new format and groups them by signature.

    Args:
        oldTTPs (list): A list of dictionaries containing old TTPs. Each dictionary should have a "ttp" key.
        mbcs (dict): Malware Behavior Catalog codes keyed by signature.

    Returns:
        list: A list of dictionaries where each dictionary contains:
            - "signature" (str): The signature of the TTP.
            - "ttps" (list): A list of unique TTPs associated with the signature.
            - "mbcs" (list): A list of MBCs associated with the signature.
    """
    grouped_ttps = defaultdict(list)

    for ttpObj in oldTTPs:
        ttp = ttpObj.get("ttp")
        signature = ttpObj.get("signature")
        if not isinstance(ttp, str) or not signature:
            continue
        mapped = ttpDict.get(ttp)
        if mapped:
            grouped_ttps[signature].append(mapped)
        elif ATTCK_TECHNIQUE_ID.fullmatch(ttp):
            grouped_ttps[signature].append(ttp)

    # Keep ATT&CK rows in their existing order, then append MBC-only signatures
    # in match order, including rules whose techniques were filtered above.
    for signature, codes in mbcs.items():
        if codes and signature not in grouped_ttps:
            grouped_ttps[signature] = []

    return [
        {"signature": signature, "ttps": list(dict.fromkeys(ttps)), "mbcs": mbcs.get(signature, [])}
        for signature, ttps in grouped_ttps.items()
    ]
