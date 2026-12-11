"""Exercise retries at the guest HTTP transport boundary."""

from collections import Counter
import datetime
from email import message_from_bytes
from email.policy import default as email_policy
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import socket
from threading import Event, Lock, Thread
import time

import pytest
import requests
from urllib3.exceptions import ProtocolError
from urllib3.util import connection

from lib.cuckoo.common.exceptions import CuckooGuestError
from lib.cuckoo.core import guest as guest_mod
from lib.cuckoo.core.guest import GuestManager


@pytest.fixture
def guest_endpoint():
    received = Counter()
    lock = Lock()
    release = Event()

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            key = (self.command, self.path)
            with lock:
                received[key] += 1
                first_request = received[key] == 1
            # The agent has accepted the request, but its response is delayed.
            if first_request and self.path != "/store":
                release.wait(5)
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ready")
            except (BrokenPipeError, ConnectionResetError):
                pass

        do_GET = handle_request
        do_POST = handle_request

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    worker.start()
    manager = GuestManager("test", "127.0.0.1", "windows", 1, None)
    manager.port = server.server_port
    try:
        yield manager, received
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_post_does_not_replay_accepted_execution(guest_endpoint):
    manager, received = guest_endpoint

    with pytest.raises(CuckooGuestError, match="timed out") as exc_info:
        manager.post("/execute", data={"command": "analyzer", "async": "yes"}, timeout=(1, 0.25))

    assert isinstance(exc_info.value.__cause__, requests.ReadTimeout)
    assert "agent.py (>= 0.10)" not in str(exc_info.value)
    assert received[("POST", "/execute")] == 1


def test_get_retries_a_delayed_response(guest_endpoint):
    manager, received = guest_endpoint

    response = manager.get("/status", timeout=(1, 0.25))

    assert response.status_code == 200
    assert response.content == b"ready"
    assert received[("GET", "/status")] == 2


def test_post_retries_before_a_connection_is_established(guest_endpoint, monkeypatch):
    manager, received = guest_endpoint
    create_connection = connection.create_connection
    attempts = []

    def refuse_first_connection(*args, **kwargs):
        attempts.append(args[0])
        if len(attempts) == 1:
            raise ConnectionRefusedError("guest agent is not listening yet")
        return create_connection(*args, **kwargs)

    monkeypatch.setattr(connection, "create_connection", refuse_first_connection)

    response = manager.post("/store", data=b"analyzer", timeout=(1, 0.25))

    assert response.status_code == 200
    assert response.content == b"ready"
    assert len(attempts) == 2
    assert received[("POST", "/store")] == 1


def test_post_distinguishes_nested_socket_timeout_from_legacy_agent_error(monkeypatch):
    manager = GuestManager("test", "127.0.0.1", "windows", 1, None)

    class DummySession:
        def __init__(self, exc):
            self._exc = exc

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, *args, **kwargs):
            raise self._exc

    timeout_Abort = requests.ConnectionError(ProtocolError("Connection aborted.", TimeoutError("timed out")))
    monkeypatch.setattr(manager, "_guest_http_session", lambda: DummySession(timeout_Abort))
    with pytest.raises(CuckooGuestError, match="HTTP request to /store timed out"):
        manager.post("/store", data=b"x")

    reset_abort = requests.ConnectionError(
        ProtocolError("Connection aborted.", ConnectionResetError(104, "Connection reset by peer"))
    )
    monkeypatch.setattr(manager, "_guest_http_session", lambda: DummySession(reset_abort))
    with pytest.raises(CuckooGuestError, match=r"agent\.py \(>= 0\.10\)"):
        manager.post("/store", data=b"x")


def test_upload_timeout_scales_with_payload_size(monkeypatch):
    monkeypatch.setitem(guest_mod.cfg.timeouts, "guest_upload", 300)
    assert GuestManager._upload_timeout(1024) == (30, 300)
    # 250 MiB -> 60 + 512000 / 512 = 560s > 300s base timeout
    assert GuestManager._upload_timeout(250 * 1024 * 1024) == (30, 560)


def test_store_file_streams_with_content_length_and_rewinds_on_connect_retry(tmp_path, monkeypatch):
    payload = (b"MZ\x90\x00line1\r\nline2\nline3\r\x00\xff" * 24000)[: 384 * 1024]
    sample_file = tmp_path / "sample.run"
    sample_file.write_bytes(payload)

    captured = {}

    class SlowServer(ThreadingHTTPServer):
        def server_bind(self):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            super().server_bind()

    class SlowStoreHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            captured["transfer_encoding"] = self.headers.get("Transfer-Encoding")
            content_type = self.headers.get("Content-Type", "")
            captured["content_type"] = content_type
            content_length = int(self.headers.get("Content-Length", "0"))
            captured["content_length"] = content_length

            chunks = []
            remaining = content_length
            while remaining > 0:
                piece = self.rfile.read(min(32 * 1024, remaining))
                if not piece:
                    break
                chunks.append(piece)
                remaining -= len(piece)
                time.sleep(0.04)

            raw_body = b"".join(chunks)
            ct_msg = message_from_bytes(
                b"Content-Type: " + content_type.encode("utf-8") + b"\r\n\r\n",
                policy=email_policy,
            )
            boundary = ct_msg.get_param("boundary").encode("ascii")
            for raw_part in raw_body.split(b"--" + boundary):
                if not raw_part or raw_part.startswith(b"--"):
                    continue
                part = raw_part.lstrip(b"\r\n")
                if part.endswith(b"\r\n"):
                    part = part[:-2]
                hdr_bytes, body_bytes = part.split(b"\r\n\r\n", 1)
                hdr_msg = message_from_bytes(hdr_bytes + b"\r\n\r\n", policy=email_policy)
                name = hdr_msg.get_param("name", header="content-disposition")
                if hdr_msg.get_filename():
                    captured["filename"] = hdr_msg.get_filename()
                    captured["file_bytes"] = body_bytes
                elif name:
                    captured[name] = body_bytes.decode("utf-8")

            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"message": "Successfully stored file"}')

        def log_message(self, *args):
            pass

    server = SlowServer(("127.0.0.1", 0), SlowStoreHandler)
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    worker.start()

    create_connection = connection.create_connection
    attempts = []

    def refuse_first_connection(*args, **kwargs):
        attempts.append(args[0])
        if len(attempts) == 1:
            raise ConnectionRefusedError("guest agent starting")
        sock = create_connection(*args, **kwargs)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        return sock

    monkeypatch.setattr(connection, "create_connection", refuse_first_connection)
    # With 4 KiB socket buffers, total upload sleeps ~0.48s across 12 chunks while each chunk completes
    # well under the 0.25s socket timeout.
    monkeypatch.setattr(GuestManager, "_upload_timeout", staticmethod(lambda _size: (1, 0.25)))

    manager = GuestManager("test", "127.0.0.1", "linux", 42, None)
    manager.port = server.server_port
    try:
        t0 = time.monotonic()
        resp = manager._store_file(str(sample_file), "/tmp/42/test.run", filename="sample.bin")
        elapsed = time.monotonic() - t0
        assert resp.status_code == 200
        assert elapsed >= 0.40
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)

    assert len(attempts) == 2
    assert captured["transfer_encoding"] is None
    assert captured["content_length"] > len(payload)
    assert captured["filepath"] == "/tmp/42/test.run"
    assert captured["filename"] == "sample.bin"
    assert captured["file_bytes"] == payload


def test_wait_for_completion_resets_consecutive_failures_on_success(monkeypatch, caplog):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    gm = GuestManager("vm0", "127.0.0.1", "windows", 7, None)
    gm.timeout = 60

    db_statuses = []
    monkeypatch.setattr(gm, "get_status_from_db", lambda: "running")
    monkeypatch.setattr(gm, "set_status_in_db", db_statuses.append)

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    # 6 transient failures, 1 healthy response (resets counter), 6 more failures, then complete.
    # Total errors = 12 (> 10), but max consecutive failures = 6 (<= 10).
    responses = (
        [CuckooGuestError("timeout")] * 6
        + [_FakeResp({"status": "running"})]
        + [CuckooGuestError("timeout")] * 6
        + [_FakeResp({"status": "complete"})]
    )
    calls = iter(responses)

    def fake_get(_method, **_kwargs):
        item = next(calls)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(gm, "get", fake_get)

    with caplog.at_level(logging.ERROR):
        gm.wait_for_completion()

    assert db_statuses == ["complete"]
    assert "Agent is dead" not in caplog.text


def test_wait_for_completion_resets_consecutive_failures_after_recovery(monkeypatch, caplog):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    gm = GuestManager("win10", "192.168.122.20", "windows", 8, None)
    gm.timeout = 300
    monkeypatch.setattr(gm, "get_status_from_db", lambda: "running")

    set_statuses = []
    monkeypatch.setattr(gm, "set_status_in_db", lambda status: set_statuses.append(status))

    observed_timeouts = []
    # 6 transient failures, 1 running recovery, 6 more transient failures, then complete (12 total failures, max 6 consecutive).
    outcomes = (
        [CuckooGuestError("Connection refused")] * 6
        + [{"status": "running"}]
        + [requests.exceptions.ReadTimeout("Read timed out")] * 6
        + [{"status": "complete"}]
    )
    outcomes_iter = iter(outcomes)

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(method, **kwargs):
        observed_timeouts.append(kwargs.get("timeout"))
        item = next(outcomes_iter)
        if isinstance(item, Exception):
            raise item
        return _FakeResp(item)

    monkeypatch.setattr(gm, "get", fake_get)

    with caplog.at_level(logging.WARNING):
        gm.wait_for_completion()

    assert set_statuses == ["complete"]
    assert all(t == 10 for t in observed_timeouts)
    assert "Agent is dead" not in caplog.text
    assert "Agent unreachable (6/10)" in caplog.text
    assert "Agent unreachable (7/10)" not in caplog.text


def test_wait_for_completion_marks_guest_failed_when_agent_dead(monkeypatch, caplog):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    gm = GuestManager("vm0", "127.0.0.1", "windows", 8, None)
    gm.timeout = 60

    db_statuses = []
    monkeypatch.setattr(gm, "get_status_from_db", lambda: "running")
    monkeypatch.setattr(gm, "set_status_in_db", db_statuses.append)

    attempts = 0

    def always_fail(_method, **_kwargs):
        nonlocal attempts
        attempts += 1
        raise CuckooGuestError("connection lost")

    monkeypatch.setattr(gm, "get", always_fail)

    with caplog.at_level(logging.ERROR):
        gm.wait_for_completion()

    assert attempts == 11
    assert db_statuses == ["failed"]
    assert "Agent is dead" in caplog.text


@pytest.mark.parametrize(
    ("agent_status", "expected_db_status"),
    [("complete", "complete"), ("failed", "failed")],
)
def test_wait_for_completion_propagates_agent_terminal_status(monkeypatch, agent_status, expected_db_status):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    gm = GuestManager("vm0", "127.0.0.1", "windows", 9, None)
    gm.timeout = 60

    db_statuses = []
    monkeypatch.setattr(gm, "get_status_from_db", lambda: "running")
    monkeypatch.setattr(gm, "set_status_in_db", db_statuses.append)
    monkeypatch.setattr(
        gm,
        "get",
        lambda _method, **_kwargs: type("_R", (), {"json": staticmethod(lambda: {"status": agent_status})})(),
    )

    gm.wait_for_completion()
    assert db_statuses == [expected_db_status]


@pytest.mark.parametrize(
    "inner_exc",
    [
        ConnectionRefusedError(errno.ECONNREFUSED, "Verbindung abgelehnt"),
        OSError(errno.ECONNREFUSED, "Connexion refusée"),
        OSError(10061, "No connection could be made because the target machine actively refused it"),
    ],
)
def test_raise_guest_http_error_detects_connection_refused_without_locale_string(inner_exc):
    wrapped = requests.ConnectionError(ProtocolError("Connection aborted.", inner_exc))
    with pytest.raises(CuckooGuestError, match="refused connection") as exc_info:
        guest_mod._raise_guest_http_error("/status", wrapped)

    assert exc_info.value.__cause__ is wrapped
    assert "agent.py (>= 0.10)" not in str(exc_info.value)


@pytest.mark.parametrize(
    ("tz_name", "clock_value", "expected"),
    [
        ("utc", datetime.datetime(2026, 12, 11, 14, 30, 0), "20261211T14:30:00"),
        ("Europe/Paris", datetime.datetime(2026, 12, 11, 15, 30, 0), "20261211T14:30:00"),
        ("Europe/Paris", datetime.datetime(2026, 7, 11, 16, 30, 0), "20260711T14:30:00"),
        (
            "Europe/Paris",
            datetime.datetime(2026, 12, 11, 9, 30, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=-5))),
            "20261211T14:30:00",
        ),
    ],
)
def test_add_config_normalizes_clock_to_utc(monkeypatch, tz_name, clock_value, expected):
    from lib.cuckoo.core.data import db_common

    monkeypatch.setattr(db_common, "tz_name", tz_name)
    gm = GuestManager("vm0", "127.0.0.1", "windows", 42, None)
    gm.analyzer_path = "C:\\analyzer"

    captured = {}

    def fake_post(method, files=None, data=None, **_kwargs):
        captured["method"] = method
        captured["file"] = files["file"]
        captured["data"] = data

    monkeypatch.setattr(gm, "post", fake_post)
    gm.add_config({"clock": clock_value, "timeout": 120})

    assert captured["method"] == "/store"
    assert f"clock = {expected}" in captured["file"].splitlines()
    assert "timeout = 120" in captured["file"].splitlines()
