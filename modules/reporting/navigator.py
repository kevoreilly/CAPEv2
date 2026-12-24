# This file is part of CAPE Sandbox - https://github.com/kevoreilly/CAPEv2
# See the file 'docs/LICENSE' for copying permission.

import json
import os

from lib.cuckoo.common.abstracts import Report
from lib.cuckoo.common.exceptions import CuckooReportError
from lib.cuckoo.common.integrations.mitre import mitre_navigator_layer


class Navigator(Report):
    """Export the detected TTPs as a MITRE ATT&CK Navigator layer."""

    def run(self, results):
        """Writes the layer.
        @param results: CAPE results dict.
        @raise CuckooReportError: if fails to write the layer.
        """
        layer = mitre_navigator_layer(results)
        if not layer:
            return

        try:
            with open(os.path.join(self.reports_path, "navigator.json"), "w", encoding="utf-8") as f:
                json.dump(layer, f, indent=4)
        except (UnicodeError, TypeError, OSError) as e:
            raise CuckooReportError(f"Failed to generate ATT&CK Navigator layer: {e}") from e
