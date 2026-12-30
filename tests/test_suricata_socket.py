"""Tests for Suricata 8 Unix socket mode, DNS v3 passlist filtering, and CLI error handling."""

import json
import os

from modules.processing import suricata as suri_mod
from modules.processing.suricata import Suricata


def _make_processor(tmp_path, options):
    analysis_dir = tmp_path / "analysis"
    logs_dir = analysis_dir / "logs"
    logs_dir.mkdir(parents=True)
    pcap_path = analysis_dir / "dump.pcap"
    pcap_path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    conf_path = tmp_path / "suricata.yaml"
    conf_path.write_text("%YAML 1.1\n---\n")

    proc = Suricata()
    proc.analysis_path = str(analysis_dir)
    proc.logs_path = str(logs_dir)
    proc.pcap_path = str(pcap_path)
    proc.results = {}
    base_opts = {
        "conf": str(conf_path),
        "bin": str(tmp_path / "missing-suricata"),
        "evelog": "eve.json",
        "alertlog": "alert.json",
        "tlslog": "tls.json",
        "httplog": "http.json",
        "sshlog": "ssh.json",
        "dnslog": "dns.json",
        "fileslog": "files-json.log",
        "filesdir": "files",
        "buffer": 8192,
        "7zbin": "",
        "zippass": "infected",
        "runmode": "socket",
        "socket_file": "/run/suricata/suricata-command.socket",
        "socket_timeout": 2,
        "socket_poll_interval": 0.01,
    }
    base_opts.update(options)
    proc.options = base_opts
    return proc, logs_dir, pcap_path


def test_socket_mode_submits_abs_paths_closes_socket_and_filters_dns_v3(tmp_path, monkeypatch):
    proc, logs_dir, pcap_path = _make_processor(tmp_path, {})
    events = [
        # Suricata 8 DNS v3 event matching passlist -> should be filtered out
        {
            "timestamp": "2026-12-17T11:49:53.435088+0000",
            "event_type": "dns",
            "src_ip": "10.0.0.2",
            "src_port": 50000,
            "dest_ip": "8.8.8.8",
            "dest_port": 53,
            "proto": "UDP",
            "dns": {
                "version": 3,
                "type": "request",
                "queries": [{"rrname": "settings-win.data.microsoft.com", "rrtype": "A"}],
            },
        },
        # Suricata 8 DNS v3 event for non-passlisted domain -> should be kept
        {
            "timestamp": "2026-12-17T11:49:54.435088+0000",
            "event_type": "dns",
            "src_ip": "10.0.0.2",
            "src_port": 50001,
            "dest_ip": "8.8.8.8",
            "dest_port": 53,
            "proto": "UDP",
            "dns": {
                "version": 3,
                "type": "request",
                "queries": [{"rrname": "c2.example.invalid", "rrtype": "A"}],
            },
        },
        {
            "timestamp": "2026-12-17T11:49:55.123456+0000",
            "event_type": "alert",
            "src_ip": "10.0.0.2",
            "src_port": 50002,
            "dest_ip": "198.51.100.10",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "gid": 1,
                "rev": 1,
                "severity": 1,
                "signature_id": 2000001,
                "category": "A Network Trojan was detected",
                "signature": "ET MALWARE Example Beacon",
            },
        },
    ]

    calls = []
    closed = []

    class _FakeSC:
        def __init__(self, path):
            self.path = path
            self._polls = 0

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            closed.append(True)
            return False

        def connect(self):
            calls.append(("connect", self.path))

        def send_command(self, cmd, arguments=None):
            calls.append((cmd, arguments))
            if cmd == "pcap-file":
                (logs_dir / "eve.json").write_text("\n".join(json.dumps(e) for e in events) + "\n")
                return {"return": "OK", "message": "Successfully added file to list"}
            if cmd == "pcap-file-list":
                self._polls += 1
                files = [os.path.abspath(str(pcap_path))] if self._polls == 1 else []
                return {"return": "OK", "message": {"count": len(files), "files": files}}
            if cmd == "pcap-current":
                return {"return": "OK", "message": "None"}
            raise AssertionError(f"Unexpected command: {cmd}")

    import lib.cuckoo.common.suricatasc as sc_mod

    monkeypatch.setattr(sc_mod, "SuricataSC", _FakeSC)
    monkeypatch.setattr(suri_mod.processing_cfg.network, "dnswhitelist", True, raising=False)
    monkeypatch.setattr(suri_mod.processing_cfg.network, "dnswhitelist_file", "", raising=False)
    monkeypatch.setattr(suri_mod.processing_cfg.detections, "suricata", False, raising=False)

    result = proc.run()

    assert len(closed) == 1
    assert calls[0] == ("connect", "/run/suricata/suricata-command.socket")
    assert calls[1] == (
        "pcap-file",
        {"filename": os.path.abspath(str(pcap_path)), "output-dir": os.path.abspath(str(logs_dir))},
    )
    # Verify pcap-file-list is always queried before pcap-current
    poll_cmds = [c[0] for c in calls[2:]]
    assert poll_cmds == ["pcap-file-list", "pcap-current", "pcap-file-list", "pcap-current"]
    # Suricata 8 DNS v3 passlist filtered microsoft.com and kept c2.example.invalid
    assert [d["dns"]["queries"][0]["rrname"] for d in result["dns"]] == ["c2.example.invalid"]
    assert len(result["alerts"]) == 1
    assert result["alerts"][0]["sid"] == 2000001


def test_socket_mode_rejects_nok_and_closes_socket(tmp_path, monkeypatch):
    proc, _, _ = _make_processor(tmp_path, {})
    closed = []
    sent = []

    class _RejectingSC:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            closed.append(True)
            return False

        def connect(self):
            pass

        def send_command(self, cmd, arguments=None):
            sent.append(cmd)
            return {"return": "NOK", "message": "filename does not exist"}

    import lib.cuckoo.common.suricatasc as sc_mod

    monkeypatch.setattr(sc_mod, "SuricataSC", _RejectingSC)

    result = proc.run()
    assert isinstance(result, dict)
    assert result["alerts"] == []
    assert sent == ["pcap-file"]
    assert len(closed) == 1


def test_socket_mode_timeout_returns_dict_and_closes_socket(tmp_path, monkeypatch):
    proc, _, pcap_path = _make_processor(tmp_path, {"socket_timeout": 0.02, "socket_poll_interval": 0.01})
    closed = []

    class _SlowSC:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            closed.append(True)
            return False

        def connect(self):
            pass

        def send_command(self, cmd, arguments=None):
            if cmd == "pcap-file":
                return {"return": "OK", "message": "Successfully added file to list"}
            if cmd == "pcap-file-list":
                return {"return": "OK", "message": {"count": 1, "files": [os.path.abspath(str(pcap_path))]}}
            if cmd == "pcap-current":
                return {"return": "OK", "message": os.path.abspath(str(pcap_path))}
            raise AssertionError(f"Unexpected command: {cmd}")

    import lib.cuckoo.common.suricatasc as sc_mod

    monkeypatch.setattr(sc_mod, "SuricataSC", _SlowSC)
    result = proc.run()
    assert isinstance(result, dict)
    assert result["alerts"] == []
    assert len(closed) == 1


def test_cli_mode_missing_binary_returns_suricata_dict(tmp_path):
    proc, _, _ = _make_processor(tmp_path, {"runmode": "cli"})
    result = proc.run()
    assert isinstance(result, dict)
    assert result["alerts"] == []
