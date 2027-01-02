# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from contextlib import closing
from pathlib import Path

import bson
import pytest

from lib.cuckoo.common.config import Config
from lib.cuckoo.common.dictionary import Dictionary
from modules.processing.behavior import Enhanced, ParseProcessLog, Summary

cfg = Config("processing")


class TestParseProcessLog:
    @pytest.mark.parametrize("ram_boost", [False, True])
    def test_mmap_bson_calls(self, tmp_path, ram_boost):
        path = tmp_path / "calls.bson"
        path.write_bytes(
            Path(__file__).with_name("test_bson.bson").read_bytes()
            + bson.encode({"type": "info", "I": 42, "name": "TestCall", "category": "test", "args": ["Value"]})
            + bson.encode({"I": 42, "args": ["example"]})
        )
        options = Dictionary(dict(cfg.behavior))
        options.ram_boost = ram_boost
        options.ram_mmap = True
        with closing(ParseProcessLog(str(path), options)) as log:
            assert log.use_mmap
            assert log.process_id == 1976
            call = next(log)
            assert call["api"] == "TestCall"
            assert call["arguments"][0]["value"] == "example"

    def test_init(self):
        assert (
            str(ParseProcessLog("CAPEv2/tests/test_bson.bson", cfg.behavior))
            == "<ParseProcessLog log-path: CAPEv2/tests/test_bson.bson>"
        )


class TestSummaryAndEnhanced:
    def test_summary_read_files_and_file_activities(self):
        options = Dictionary({"replace_patterns": False, "file_activities": True})
        summary = Summary(options=options)
        process = {
            "process_id": 2256,
            "file_activities": {
                "read_files": [],
                "write_files": [],
                "delete_files": [],
            },
        }
        call = {
            "api": "NtOpenFile",
            "category": "filesystem",
            "status": True,
            "arguments": [
                {"name": "FileHandle", "value": "0x000002cc"},
                {"name": "DesiredAccess", "value": "0x00100021"},
                {"name": "FileName", "value": r"C:\Users\Bruno\AppData\Local\Temp\data.bin"},
                {"name": "ShareAccess", "value": "5"},
            ],
        }
        summary.event_apicall(call, process)
        result = summary.run()
        assert r"C:\Users\Bruno\AppData\Local\Temp\data.bin" in result["read_files"]
        assert r"C:\Users\Bruno\AppData\Local\Temp\data.bin" in process["file_activities"]["read_files"]

    def test_enhanced_registry_writes_and_disposition(self):
        enhanced = Enhanced()

        nt_set_call = {
            "api": "NtSetValueKey",
            "category": "registry",
            "timestamp": "2026-09-29 13:42:00,360",
            "arguments": [
                {
                    "name": "FullName",
                    "value": r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\5.0\Cache\Cookies\CachePrefix",
                },
                {"name": "Buffer", "value": "Cookie:"},
            ],
        }
        ev = enhanced._process_call(nt_set_call)
        assert ev is not None
        assert ev["event"] == "write"
        assert ev["object"] == "registry"
        assert ev["data"]["content"] == "Cookie:"

        # RegCreateKeyExW with Disposition=2 (REG_OPENED_EXISTING_KEY) should not be treated as a write
        open_existing_call = {
            "api": "RegCreateKeyExW",
            "category": "registry",
            "timestamp": "2026-09-29 13:42:00,400",
            "arguments": [
                {"name": "FullName", "value": r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel"},
                {"name": "Disposition", "value": "2"},
            ],
        }
        assert enhanced._process_call(open_existing_call) is None

        # RegCreateKeyExW with Disposition=1 (REG_CREATED_NEW_KEY) is recorded as a write
        create_new_call = {
            "api": "RegCreateKeyExW",
            "category": "registry",
            "timestamp": "2026-09-29 13:42:00,410",
            "arguments": [
                {"name": "FullName", "value": r"HKEY_CURRENT_USER\Software\NewMalwareKey"},
                {"name": "Disposition", "value": "1"},
            ],
        }
        ev_create = enhanced._process_call(create_new_call)
        assert ev_create is not None
        assert ev_create["event"] == "write"
        assert ev_create["data"]["regkey"] == r"HKEY_CURRENT_USER\Software\NewMalwareKey"

    def test_summary_api_spam_detection_and_options_merging(self):
        # 1. Missing keys on Dictionary should default safely to detect_apispam=True, apispam_limit=2000
        empty_opts = Dictionary({})
        task = {"options": "exclude-apis=NtQueryValueKey:NtOpenFile"}
        summary = Summary(options=empty_opts, task=task)
        assert summary.detect_apispam is True
        assert summary.apispam_limit == 2000

        # Simulate 2000 calls to NtDelayExecution and 50 to NtClose in a single process
        process = {"process_id": 1000}
        call_delay = {"api": "NtDelayExecution", "category": "system"}
        call_close = {"api": "NtClose", "category": "system"}
        for _ in range(2000):
            summary.event_apicall(call_delay, process)
        for _ in range(50):
            summary.event_apicall(call_close, process)

        res = summary.run()
        assert res["apispam"] == ["NtDelayExecution"]
        # Merged exclude-apis should be a deduplicated, deterministically sorted list
        assert res["apispam_exclude_apis"] == ["NtDelayExecution", "NtOpenFile", "NtQueryValueKey"]

    def test_summary_api_spam_per_process_isolation(self):
        opts = Dictionary({"detect_apispam": True, "apispam_limit": 100})
        summary = Summary(options=opts)

        proc1 = {"process_id": 1001}
        proc2 = {"process_id": 1002}
        call = {"api": "NtQueryValueKey", "category": "registry", "arguments": [{"name": "FullName", "value": ""}]}

        # 60 calls in each of two processes (120 total >= 100) must not trigger spam
        for _ in range(60):
            summary.event_apicall(call, proc1)
            summary.event_apicall(call, proc2)

        res = summary.run()
        assert res["apispam"] == []
        assert res["apispam_exclude_apis"] == []

        # Pushing a single process to >= 100 triggers spam
        for _ in range(40):
            summary.event_apicall(call, proc1)

        res = summary.run()
        assert res["apispam"] == ["NtQueryValueKey"]
        assert res["apispam_exclude_apis"] == ["NtQueryValueKey"]

    def test_summary_api_spam_disabled(self):
        opts = Dictionary({"detect_apispam": "no", "apispam_limit": "100"})
        summary = Summary(options=opts)
        assert summary.detect_apispam is False
        assert summary.apispam_limit == 100

        process = {"process_id": 1000}
        call = {"api": "NtDelayExecution", "category": "system"}
        for _ in range(200):
            summary.event_apicall(call, process)

        assert len(summary.api_counts) == 0
        res = summary.run()
        assert res["apispam"] == []
        assert res["apispam_exclude_apis"] == []

    def test_summary_api_spam_repeated_and_anomaly_handling(self):
        empty_opts = Dictionary({})
        process = {"process_id": 1000}

        # 1. Anomaly records with empty/missing api are ignored
        summary = Summary(options=empty_opts, task=None)
        summary.event_apicall({"api": "", "category": "anomaly"}, process)
        summary.event_apicall({"category": "anomaly"}, process)
        assert len(summary.api_counts) == 0

        # 2. Collapsed calls with repeated count (e.g. repeated=2000) are accounted for accurately
        call_repeated = {"api": "NtDelayExecution", "category": "system", "repeated": 2000}
        summary.event_apicall(call_repeated, process)
        # 1 initial call + 2000 repeated = 2001 total calls
        assert summary.api_counts[1000]["NtDelayExecution"] == 2001

        # 3. task=None still populates apispam and apispam_exclude_apis
        res_none = summary.run()
        assert res_none["apispam"] == ["NtDelayExecution"]
        assert res_none["apispam_exclude_apis"] == ["NtDelayExecution"]

        # 4. task={} still populates apispam and apispam_exclude_apis
        summary_empty_task = Summary(options=empty_opts, task={})
        summary_empty_task.event_apicall(call_repeated, process)
        res_empty = summary_empty_task.run()
        assert res_empty["apispam"] == ["NtDelayExecution"]
        assert res_empty["apispam_exclude_apis"] == ["NtDelayExecution"]

    def test_summary_api_spam_nonpositive_limit_disabled(self):
        process = {"process_id": 1000}
        call = {"api": "NtDelayExecution", "category": "system"}
        for limit in (0, -10):
            summary = Summary(options=Dictionary({"detect_apispam": True, "apispam_limit": limit}))
            summary.event_apicall(call, process)
            assert len(summary.api_counts) == 0
            res = summary.run()
            assert res["apispam"] == []
            assert res["apispam_exclude_apis"] == []


