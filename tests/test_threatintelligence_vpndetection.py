from unittest.mock import Mock, patch

import pytest
import requests

from lib.cuckoo.common.integrations.threatintelligence.base import IND_IP
from lib.cuckoo.common.integrations.threatintelligence.vpndetection_provider import VPNDetectionProvider
from modules.processing.threatintelligence import ThreatIntelligence


def lookup(answer, status=200, ip="203.0.113.7"):
    provider = VPNDetectionProvider({"api_key": "k1"})
    with patch("requests.get", return_value=Mock(status_code=status, json=lambda: answer)) as get:
        return provider.lookup(ip, IND_IP), get


@pytest.mark.parametrize(
    "answer, status, tags",
    [
        ({"is_vpn": True, "is_tor": False}, "ok", ["anonymizer:vpn"]),
        ({"is_vpn": True, "is_tor": True}, "ok", ["anonymizer:tor", "anonymizer:vpn"]),
        ({"is_vpn": False, "is_resproxy": True, "is_dcproxy": True}, "ok", ["anonymizer:proxy"]),
        ({"is_vpn": False, "is_tor": False, "is_relay": True}, "no_match", []),
        # An answer without the flag is unknown, so it isn't cached as clean.
        ({"is_tor": False}, "error", []),
        ({"is_tor": True}, "ok", ["anonymizer:tor"]),
    ],
)
def test_flags_become_tags(answer, status, tags):
    result, _ = lookup(answer)
    assert result.status == status
    assert [m.tag for m in result.matches] == tags


@pytest.mark.parametrize("status", [401, 429, 503])
def test_refused_lookup_is_an_error(status):
    result, get = lookup({"error": "refused"}, status=status)
    assert (result.status, result.matches) == ("error", [])
    assert get.call_count == 1


def test_timeout_and_request():
    provider = VPNDetectionProvider({"api_key": " k1 ", "timeout": 3})
    with patch("requests.get", side_effect=requests.exceptions.Timeout) as get:
        assert provider.lookup("2001:db8::1", IND_IP).status == "timeout"
    assert get.call_args.args == ("https://api.vpndetection.io/2001:db8::1",)
    assert get.call_args.kwargs["headers"]["Authorization"] == "Bearer k1"
    assert get.call_args.kwargs["timeout"] == 3


def test_no_key_sends_nothing():
    provider = VPNDetectionProvider({"api_key": ""})
    assert not provider.available()
    with patch("requests.get") as get:
        assert provider.lookup("203.0.113.7", IND_IP).status == "disabled"
    get.assert_not_called()


def test_a_match_is_never_promoted_to_a_detection():
    result, _ = lookup({"is_vpn": True})
    processing = ThreatIntelligence()
    processing.results = {}
    by_indicator = {"203.0.113.7": [m.to_dict() for m in result.matches]}
    assert not processing._promote_detections(by_indicator, {"promote_c2_only": False, "promote_minimum_confidence": 0})
    assert not processing.results.get("detections")
