import json

import pytest

from lib.cuckoo.common.config import Config
from lib.cuckoo.common.exceptions import CuckooOperationalError
from lib.cuckoo.core.resultserver import is_replaceable_result_upload, netlog_sanitize_fname
from modules.processing.js_log_processing import JsLogProcessing


def _write_log(directory, name, events, extra=""):
    with open(directory / name, "w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event) + "\n")
        f.write(extra)


def _run(tmp_path, results=None, **options):
    module = JsLogProcessing(results)
    module.set_path(str(tmp_path))
    module.set_options(options)
    return module.run()


@pytest.fixture
def log_dir(tmp_path):
    path = tmp_path / "aux" / "js_console"
    path.mkdir(parents=True)
    return path


def test_resultserver_accepts_replaceable_js_console_uploads():
    assert netlog_sanitize_fname(b"aux/js_console/js_console_12_ab3.log") == b"aux/js_console/js_console_12_ab3.log"
    assert is_replaceable_result_upload(b"aux/js_console/js_console_12_ab3.log")
    assert is_replaceable_result_upload(b"aux/js_console/js_buffers.json")
    with pytest.raises(CuckooOperationalError):
        netlog_sanitize_fname(b"aux/js_console/sub/x.log")


def test_js_console_is_off_by_default():
    assert Config("auxiliary").auxiliary_modules.js_console is False
    assert Config("processing").get("js_log_processing").enabled is False


def test_no_logs_gives_empty_section(tmp_path):
    assert _run(tmp_path) == {}
    (tmp_path / "aux" / "js_console").mkdir(parents=True)
    assert _run(tmp_path) == {}


def test_logs_merge_in_time_order_and_link_buffers(tmp_path, log_dir):
    _write_log(
        log_dir,
        "js_console_10_aaa.log",
        [
            {"ts": "2026-01-01T00:00:00.000Z", "pid": 10, "event": "init", "runtime": "node"},
            {
                "ts": "2026-01-01T00:00:02.000Z",
                "pid": 10,
                "event": "tcp_send",
                "body": {"stream": "sock_10_aaa_1_send", "bytes": 5},
            },
        ],
        extra='{"ts": "2026-01-01T00:00:09.000Z", "pid": 10, "ev',  # still being written when uploaded
    )
    _write_log(
        log_dir,
        "js_console_11_bbb.log",
        [
            {"ts": "2026-01-01T00:00:01.000Z", "pid": 11, "event": "init", "runtime": "bun"},
            {"ts": "2026-01-01T00:00:03.000Z", "pid": 11, "event": "console", "message": "hi"},
        ],
    )
    (log_dir / "js_buffers.json").write_text(json.dumps([{"stream": "sock_10_aaa_1_send", "sha256": "ab" * 32, "bytes": 5}]))
    (log_dir / "unrelated.log").write_text("not json\n")

    result = _run(tmp_path)

    assert [p["log"] for p in result["processes"]] == ["js_console_10_aaa", "js_console_11_bbb"]
    assert [(e["pid"], e["event"]) for e in result["events"]] == [(10, "tcp_send"), (11, "console")]
    assert result["events"][0]["body"]["sha256"] == "ab" * 32
    assert result["buffers"] == [{"stream": "sock_10_aaa_1_send", "sha256": "ab" * 32, "bytes": 5}]
    assert result["total_events"] == 4
    assert result["malformed_lines"] == 1
    assert result["truncated"] is False


def _loop_logs(log_dir):
    events = [{"ts": "2026-01-01T00:00:00.000Z", "pid": 1, "event": "init"}]
    events += [{"ts": f"2026-01-01T00:00:0{i}.000Z", "pid": 1, "event": "console", "message": str(i)} for i in range(1, 8)]
    _write_log(log_dir, "js_console_1_a.log", events)
    _write_log(log_dir, "js_console_2_b.log", [{"ts": "2026-01-01T00:00:09.000Z", "pid": 2, "event": "init"}])


# Each console event is 80 bytes and the first init 85. max_size 800: 600 for the first events,
# so the entry cap applies; 200 for the last, which holds two.
@pytest.mark.parametrize(
    "options, first, last",
    [
        ({"max_entries": "2", "max_size": "800"}, ["1", "2"], ["6", "7"]),
        ({"max_entries": "2", "max_size": "800", "tail_entries": "1"}, ["1", "2"], ["7"]),
        ({"max_entries": "2", "tail_entries": "0"}, ["1", "2"], []),
        # Without an entry cap, 360 bytes: 270 for the first events (the init and two), 90 for one last.
        ({"max_size": "360"}, ["1", "2"], ["7"]),
    ],
)
def test_caps_keep_first_and_last_events_and_every_process(tmp_path, log_dir, options, first, last):
    _loop_logs(log_dir)

    result = _run(tmp_path, **options)

    assert [e["message"] for e in result["events"]] == first
    assert [e["message"] for e in result["last_events"]] == last
    assert [p["pid"] for p in result["processes"]] == [1, 2]
    assert result["event_counts"] == [{"event": "console", "count": 7}]
    assert result["total_events"] == 9
    assert result["truncated"] is True


def test_event_counts_cap_distinct_names(tmp_path, log_dir):
    events = [{"ts": "0", "pid": 1, "event": "init"}]
    events += [{"ts": "1", "pid": 1, "event": f"e{i}"} for i in range(150)]
    events += [{"ts": "2", "pid": 1, "event": "$x.y"}]
    _write_log(log_dir, "js_console_1_a.log", events)

    counts = {c["event"]: c["count"] for c in _run(tmp_path)["event_counts"]}

    assert len(counts) == 101
    assert counts["_other"] == 51
    assert "e0" in counts and "e99" in counts and "e100" not in counts


def test_hostile_logs_are_contained(tmp_path, log_dir):
    deep = "[" * 5000 + "]" * 5000
    _write_log(
        log_dir,
        "js_console_7_x.log",
        [
            {"ts": "1", "pid": 7, "event": "init"},
            {"ts": "1", "pid": 7, "event": "init", "log": "js_console_1_forged"},
            {
                "ts": "2",
                "pid": 7,
                "event": "console",
                "headers": {"$where": 1, "a.b\u0000": 2},
                "n": 2**70,
                "body": {"stream": ["unhashable"]},
            },
        ],
        extra=deep + "\n",
    )
    _write_log(log_dir, "js_console_1-2.log", [{"ts": "0", "event": "init"}])  # not a name the interceptor writes
    (log_dir / "js_buffers.json").write_text(
        json.dumps([{"stream": "s", "sha256": "../../x", "bytes": 1}, {"stream": ["s"], "sha256": "a" * 64, "bytes": 1}, "junk"])
    )

    result = _run(tmp_path)

    assert [p["log"] for p in result["processes"]] == ["js_console_7_x"]
    forged, event = result["events"]
    assert forged["event"] == "init" and "log" not in forged
    assert event["headers"] == {"_where": 1, "a_b": 2}
    assert event["n"] == str(2**70)
    assert result["buffers"] == []
    assert result["malformed_lines"] == 1


def _network_logs(log_dir):
    """Two processes; request_id 1 in each, the second process's request answered."""
    init = {"event": "init", "exec_path": r"C:\node\node.exe"}
    _write_log(
        log_dir,
        "js_console_10_a.log",
        [
            {"ts": "1", **init},
            {"ts": "2", "event": "dns_query", "host": "Evil.Example."},
            {
                "ts": "3",
                "event": "dns_result",
                "host": "evil.example",
                "result": {"text": '[[{"address":"203.0.113.5","family":4}]]'},
            },
            {
                "ts": "4",
                "event": "http_request",
                "request_id": 1,
                "method": "post",
                "url": "https://evil.example/gate?x=1#frag",
                "headers": {"user-agent": "a\r\nX-Injected: 1"},
            },
            {"ts": "5", "event": "tcp_endpoints", "remote_address": "203.0.113.5", "remote_port": 443},
            {"ts": "6", "event": "http_request", "request_id": 2, "url": "http://seen.example/known"},
            {"ts": "7", "event": "ws_connect", "url": "wss://ws.example:8443/s"},
        ],
    )
    _write_log(
        log_dir,
        "js_console_11_b.log",
        [
            {"ts": "1", "event": "init", "exec_path": r"C:\bun\bun.exe"},
            {"ts": "8", "event": "http_request", "request_id": 1, "url": "http://198.51.100.7:8080/p"},
            {"ts": "9", "event": "http_response", "request_id": 1, "status": 200, "status_text": "OK", "headers": {"server": "x"}},
            {"ts": "9", "event": "tcp_connect", "host": "198.51.100.9", "port": "25"},
        ],
    )


def _pcap_network():
    return {
        "dns": [{"request": "known.example", "answers": []}],
        "domains": [{"domain": "known.example", "ip": "192.0.2.1"}, {"domain": "seen.example", "ip": "192.0.2.2"}],
        "http": [{"host": "seen.example", "uri": "http://seen.example/known", "path": "/known"}],
        "http_ex": [{"host": "seen.example", "uri": "/known", "protocol": "http"}],
        "tcp": [{"dst": "203.0.113.5", "dport": 443}],
    }


def test_merge_network_is_off_by_default(tmp_path, log_dir):
    _network_logs(log_dir)
    results = {"network": _pcap_network()}
    _run(tmp_path, results)
    assert results["network"] == _pcap_network()
    # No PCAP, no network section to add to.
    results = {}
    _run(tmp_path, results, merge_network=True)
    assert results == {}


def test_merge_network_adds_what_the_pcap_lacks(tmp_path, log_dir):
    _network_logs(log_dir)
    results = {"network": _pcap_network()}

    # The caps on js_log don't limit what is merged.
    _run(tmp_path, results, merge_network=True, max_entries=1)
    network = results["network"]

    js = {key: [e for e in network[key] if e.get("source") == "js_log"] for key in network}
    assert js["dns"] == [
        {
            "request": "evil.example",
            "type": "A",
            "answers": [{"type": "A", "data": "203.0.113.5"}],
            "source": "js_log",
            "process_id": 10,
            "process_name": "node.exe",
        }
    ]
    assert [(d["domain"], d["ip"]) for d in js["domains"]] == [("evil.example", "203.0.113.5"), ("ws.example", "")]
    assert [(h["uri"], h["method"], h["process_id"]) for h in js["http"]] == [
        ("https://evil.example/gate?x=1", "POST", 10),
        ("http://198.51.100.7:8080/p", "GET", 11),
    ]
    # A header value can't add lines of its own.
    assert js["http"][0]["data"] == "POST /gate?x=1 HTTP/1.1\r\nHost: evil.example\r\nuser-agent: a X-Injected: 1\r\n"
    # The PCAP has *_ex lists, so the page shows those: the requests go there too, with the response
    # of the request with the same id in the same process only.
    (https,) = js["https_ex"]
    assert (https["host"], https["uri"], https["status"], https["response"]) == ("evil.example", "/gate?x=1", 0, "")
    (http,) = js["http_ex"]
    assert (http["host"], http["dport"], http["status"]) == ("198.51.100.7", 8080, 200)
    assert http["response"] == "HTTP/1.1 200 OK\r\nserver: x\r\n"
    assert sorted((t["dst"], t["dport"]) for t in js["tcp"]) == [("198.51.100.7", 8080), ("198.51.100.9", 25)]


def test_merge_network_skips_hostile_values(tmp_path, log_dir):
    _write_log(
        log_dir,
        "js_console_5_x.log",
        [
            {"ts": "1", "event": "init", "exec_path": {"not": "a str"}},
            {"ts": "2", "event": "dns_query", "host": "a" * 300},
            {"ts": "2", "event": "dns_query", "host": "bad host/../x"},
            {"ts": "2", "event": "dns_query", "host": "10.0.0.1"},
            {"ts": "3", "event": "http_request", "request_id": "1", "url": "http://ok.example/"},
            {"ts": "3", "event": "http_request", "request_id": 2, "url": "http://bad.example:99999/"},
            {"ts": "3", "event": "http_request", "request_id": 3, "url": ["x"]},
            {"ts": "4", "event": "tcp_connect", "host": "999.1.1.1", "port": 80},
            {"ts": "4", "event": "tcp_endpoints", "remote_address": "192.0.2.9", "remote_port": "70000"},
            {"ts": "5", "event": "http_response", "request_id": [1], "status": 200},
        ],
    )
    results = {"network": {}}
    _run(tmp_path, results, merge_network=True)
    network = results["network"]
    assert "dns" not in network and "http" not in network and "tcp" not in network
    # The string request_id isn't joined, but its host still counts as contacted.
    assert [d["domain"] for d in network["domains"]] == ["ok.example"]
    assert network["domains"][0]["process_name"] is None


def test_merge_network_bounds_what_a_sample_can_add(tmp_path, log_dir, monkeypatch):
    import modules.processing.js_log_processing as jlp

    monkeypatch.setattr(jlp, "MAX_MERGED", 3)
    monkeypatch.setattr(jlp, "MAX_HTTP_TEXT", 400)
    events = [{"ts": "0", "event": "init"}]
    # Polling one URL takes one entry, so later URLs still get in; the first poll's response is kept.
    events += [{"ts": "1", "event": "http_request", "request_id": i, "url": "http://poll.example/"} for i in range(50)]
    events += [{"ts": "1", "event": "http_response", "request_id": 0, "status": 200, "headers": {}}]
    events += [{"ts": "2", "event": "http_request", "request_id": 100, "url": "http://new.example/"}]
    # 300 bytes of header: past the text budget, so not added.
    events += [{"ts": "3", "event": "http_request", "request_id": 101, "url": "http://big.example/", "headers": {"h": "x" * 300}}]
    _write_log(log_dir, "js_console_" + "9" * 30 + "_x.log", events)
    results = {"network": {}}

    _run(tmp_path, results, merge_network=True)

    http = results["network"]["http"]
    assert [h["host"] for h in http] == ["poll.example", "new.example"]
    # A pid BSON can't store is dropped.
    assert http[0]["process_id"] is None
    ex = _run_ex(tmp_path)
    assert [(h["host"], h["status"]) for h in ex] == [("poll.example", 200), ("new.example", 0)]


def _run_ex(tmp_path):
    results = {"network": {"http_ex": [{"host": "other", "uri": "/"}]}}
    _run(tmp_path, results, merge_network=True)
    return [h for h in results["network"]["http_ex"] if h.get("source") == "js_log"]
