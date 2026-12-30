import os
from unittest.mock import patch

import pytest
from django.test import SimpleTestCase

from analysis.templatetags.analysis_tags import format_js_event


def test_format_js_event_renders_body_headers_and_lists():
    text = format_js_event(
        {
            "ts": "T",
            "source": "js_interceptor",
            "pid": 7,
            "event": "http_response",
            "request_id": 3,
            "status": 200,
            "headers": {"content-type": "text/html"},
            "body": {"text": "<b>hi</b>", "truncated": True, "unreadable": False},
            "args": ["-e", "x"],
            "error": None,
        }
    )
    assert (
        text
        == "[T] pid 7 http_response #3\nstatus: 200\nheaders:\n  content-type: text/html\nbody: [truncated=True]\n<b>hi</b>\nargs: -e x"
    )
    # Plain str: the template autoescapes it.
    assert type(text) is str


def test_format_js_event_stream_body_without_text():
    text = format_js_event(
        {"ts": "T", "pid": 1, "event": "tcp_send", "body": {"stream": "sock_1", "bytes": 9, "offset": 0, "sha256": "ab"}}
    )
    assert text == "[T] pid 1 tcp_send\nbody: [stream=sock_1, bytes=9, offset=0, sha256=ab]"


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestJsLogDownload(SimpleTestCase):
    def test_download_validates_name(self):
        import tempfile

        root = tempfile.mkdtemp()
        log_dir = os.path.join(root, "storage", "analyses", "5", "aux", "js_console")
        os.makedirs(log_dir)
        with open(os.path.join(log_dir, "js_console_12_ab3.log"), "wb") as f:
            f.write(b'{"event": "init"}\n')

        # path_safe() only allows the real storage directory.
        with patch("analysis.views.CUCKOO_ROOT", root), patch("analysis.views._path_safe", return_value=True):
            ok = self.client.get("/file/js_log/5/js_console_12_ab3/")
            bad = self.client.get("/file/js_log/5/js_buffers/")

        assert ok.status_code == 200
        assert b"".join(ok.streaming_content if ok.streaming else [ok.content]) == b'{"event": "init"}\n'
        assert b"Invalid JS log name" in bad.content


def test_js_log_panel_renders_counts_and_last_events():
    from django.template.loader import render_to_string

    js_log = {
        "processes": [{"pid": 1, "log": "js_console_1_a", "runtime": "node", "argv": ["node", "x.js"]}],
        "events": [{"ts": "T1", "pid": 1, "event": "console", "message": "first"}],
        "last_events": [{"ts": "T9", "pid": 1, "event": "items", "message": "<last>"}],
        "event_counts": [{"event": "items", "count": 3}, {"event": "console", "count": 1}],
        "buffers": [],
        "total_events": 4,
        "truncated": True,
    }
    html = render_to_string("analysis/overview/_js_log.html", {"analysis": {"info": {"id": 5}, "js_log": js_log}})

    assert "items: 3" in html and "console: 1" in html
    assert "the last 1" in html
    assert "&lt;last&gt;" in html


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestJsLogApi(SimpleTestCase):
    js_log = {
        "events": [{"event": "console"}, {"event": "http_request", "url": "http://a/"}],
        "last_events": [{"event": "http_request", "url": "http://b/"}, "junk"],
    }

    def test_disabled_by_default(self):
        resp = self.client.get("/apiv2/tasks/get/jslog/1/")
        assert resp.json() == {"error": True, "error_value": "JS log API is disabled"}

    def test_reads_only_js_log_from_mongo_and_filters_by_event(self):
        with (
            patch.dict("apiv2.views.apiconf.taskjslog", {"enabled": True}),
            patch.dict("apiv2.views.repconf.mongodb", {"enabled": True}),
            patch.dict("apiv2.views.repconf.jsondump", {"enabled": False}),
            patch("apiv2.views.validate_task", return_value={"error": False}),
            patch("apiv2.views.mongo_find_one", return_value={"js_log": dict(self.js_log)}, create=True) as find,
        ):
            resp = self.client.get("/apiv2/tasks/get/jslog/1/?event=http_request")
            assert find.call_args.args[2] == {"js_log": 1}
            body = resp.json()
            assert body["error"] is False
            assert [e["url"] for e in body["js_log"]["events"] + body["js_log"]["last_events"]] == ["http://a/", "http://b/"]

            find.return_value = {}
            assert self.client.get("/apiv2/tasks/get/jslog/1/").json()["error"] is True


def test_network_http_marks_js_log_entries():
    from django.template.loader import render_to_string

    entry = {"protocol": "https", "host": "evil.example", "uri": "/gate", "request": "GET /gate HTTP/1.1", "source": "js_log"}
    html = render_to_string("analysis/network/_http.html", {"network": {"http_ex": [], "https_ex": [entry]}, "id": 1})
    assert "https://evil.example/gate" in html and ">js</span>" in html
    html = render_to_string(
        "analysis/network/_http.html", {"network": {"http": [{"uri": "http://a/", "source": "js_log"}]}, "id": 1}
    )
    assert ">js</span>" in html
