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


def _run(tmp_path, **options):
    module = JsLogProcessing()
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
