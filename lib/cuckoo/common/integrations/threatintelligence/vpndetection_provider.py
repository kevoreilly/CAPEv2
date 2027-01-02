# Copyright (C) 2010-2015 Cuckoo Foundation, 2016-2026 CAPE developers.
# This file is part of CAPE Sandbox - http://www.capesandbox.com
# See the file 'docs/LICENSE' for copying permission.

"""VPNDetection indicator provider: tags contacted IPs that are a VPN, Tor or a proxy.

API (https://docs.vpndetection.io/api), one GET per IP:
    GET https://api.vpndetection.io/<ip>
    headers: Authorization: Bearer <key>
Response: {"ip": "...", "is_vpn": bool, "is_tor": bool, "is_pubproxy": bool, ...}

A hit is context about the infrastructure, not an attribution, so a match
carries no malware family: it never yields a card or a CAPE detection.
"""

import logging
from urllib.parse import quote

from lib.cuckoo.common.integrations.threatintelligence.base import IND_IP, IndicatorProvider, IntelMatch, ProviderResult

log = logging.getLogger(__name__)

DEFAULT_HOST = "https://api.vpndetection.io"

# The proxy flags are only in a paid plan's answer.
_KINDS = {
    "tor": ("is_tor",),
    "vpn": ("is_vpn",),
    "proxy": ("is_pubproxy", "is_resproxy", "is_dcproxy", "is_mobproxy", "is_ispproxy"),
}


class VPNDetectionProvider(IndicatorProvider):
    name = "vpndetection"
    supported_indicators = {IND_IP}

    def __init__(self, options):
        super().__init__(options)
        self.host = (self.options.get("host") or DEFAULT_HOST).strip().rstrip("/")
        self.apikey = (self.options.get("api_key") or "").strip() or None

    def available(self) -> bool:
        if not self.apikey:
            log.warning(
                "VPNDetection enabled but api_key is empty in the [vpndetection] section of threat_intel.conf. Provider skipped."
            )
            return False
        return True

    def lookup(self, indicator, indicator_type, ports=None) -> ProviderResult:
        if not self.apikey:
            return ProviderResult(status="disabled")
        try:
            data = self._get(indicator)
        except TimeoutError as err:
            return ProviderResult(status="timeout", error=str(err))
        except Exception as err:
            log.warning("VPNDetection lookup failed for %s: %s", indicator, err)
            return ProviderResult(status="error", error=str(err))

        matches = [
            IntelMatch(
                source=self.name, indicator=indicator, indicator_type=indicator_type, tag_category="anonymizer", tag_value=kind
            )
            for kind, flags in _KINDS.items()
            if any(data.get(flag) is True for flag in flags)
        ]
        if not matches and "is_vpn" not in data:
            # Unknown is not clean: "error" keeps it out of the cache.
            return ProviderResult(status="error", error="the answer has no is_vpn")
        out = ProviderResult(status="ok" if matches else "no_match")
        out.matches = self._select(matches)
        return out

    def _get(self, ip) -> dict:
        import requests

        try:
            resp = requests.get(
                f"{self.host}/{quote(ip, safe=':')}",
                headers={"Authorization": f"Bearer {self.apikey}", "Accept": "application/json", "User-Agent": "CAPEv2"},
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout as err:
            raise TimeoutError(f"VPNDetection request exceeded {self.timeout}s") from err
        # 401 is a wrong key and 429 a spent quota: neither passes on a retry.
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code}")
        data = resp.json()
        if not isinstance(data, dict):
            raise RuntimeError("unexpected response")
        return data
