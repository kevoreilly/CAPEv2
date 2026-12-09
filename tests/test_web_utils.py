# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
import tempfile
import unittest
from pathlib import Path

import pytest

from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.path_utils import path_delete, path_write_file
from lib.cuckoo.common.web_utils import (
    _download_file,
    _parse_dlnexec_headers,
    _validate_dlnexec_url,
    download_file,
    download_from_3rdparty,
    force_int,
    get_file_content,
    get_running_commit,
    parse_request_arguments,
    url_defang,
)


@pytest.fixture
def paths():
    path_list = []
    for i in range(3):
        path_list += [tempfile.NamedTemporaryFile(delete=False).name]
        _ = path_write_file(path_list[i], str(i + 10), mode="text")
    yield path_list
    try:
        for i in path_list:
            path_delete(i)
    except Exception as e:
        print(("Error cleaning up, probably fine:" + str(e)))


@pytest.fixture
def path():
    onepath = tempfile.NamedTemporaryFile(delete=False)
    _ = path_write_file(onepath.name, "1338", mode="text")
    yield onepath.name
    try:
        path_delete(onepath.name)
    except Exception as e:
        print(("Error cleaning up, probably fine:" + str(e)))


def test_get_file_content(paths):
    assert get_file_content(paths) == b"10"


def test_get_file_contents_path(path):
    assert get_file_content(path) == b"1338"


def _make_fake_http_transport(routes):
    """Return (create_connection_fn, recorded_calls) backed by in-memory HTTP responses.

    ``routes`` maps ``(host_header, path)`` to raw HTTP response bytes.
    """
    import io

    recorded = []

    class _FakeSocket:
        def __init__(self, address):
            self._address = address
            self._req = bytearray()
            self._resp_bytes = None

        def settimeout(self, timeout):
            pass

        def sendall(self, data):
            self._req.extend(data)

        def makefile(self, mode="r", buffering=-1):
            raw_req = bytes(self._req).decode("latin1")
            head = raw_req.split("\r\n\r\n", 1)[0]
            lines = head.split("\r\n")
            path = lines[0].split(" ", 2)[1]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            recorded.append({"address": self._address, "path": path, "headers": headers})
            key = (headers.get("host", ""), path)
            payload = routes.get(key, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return io.BytesIO(payload)

        def close(self):
            pass

    def _create_connection(address, *args, **kwargs):
        return _FakeSocket(address)

    return _create_connection, recorded


def test__download_file(monkeypatch):
    import socket

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    fake_conn, recorded = _make_fake_http_transport(
        {
            ("mordor.eye", "/onering"): b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfrodo",
        }
    )
    monkeypatch.setattr("lib.cuckoo.common.web_utils.urllib3.util.connection.create_connection", fake_conn)

    result = _download_file(
        route=None,
        url="http://mordor.eye/onering",
        options="dne_abc=123,dne_Authorization=Bearer secret,dne_Metadata-Flavor=Google,dne_Referer=https://ref.example/,dne_user-agent=CustomUA=1",
    )
    assert result == b"frodo"
    assert len(recorded) == 1
    assert recorded[0]["address"] == ("93.184.216.34", 80)
    req_headers = recorded[0]["headers"]
    assert req_headers.get("referer") == "https://ref.example/"
    assert req_headers.get("user-agent") == "CustomUA=1"
    assert "authorization" not in req_headers
    assert "metadata-flavor" not in req_headers
    assert "abc" not in req_headers


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/secret",
        "http://127.1/secret",
        "http://2130706433/secret",
        "http://0x7f000001/secret",
        "http://0177.0.0.1/secret",
        "http://169.254.169.254/latest/meta-data/",
        "hxxp://169[.]254[.]169[.]254/computeMetadata/v1/",
        "http://10.0.0.1/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.1/internal",
        "http://100.64.0.1/cgnat",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://localhost/admin",
        "http://sub.localhost/admin",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://service.internal/api",
        "http://printer.local/",
        "file:///etc/passwd",
        "ftp://example.com/sample.bin",
        "gopher://127.0.0.1:6379/_INFO",
    ],
)
def test__download_file_blocks_ssrf_targets(blocked_url, monkeypatch):
    def _fail_send(*args, **kwargs):
        raise AssertionError(f"Outbound HTTP request must not be issued for {blocked_url}")

    monkeypatch.setattr("lib.cuckoo.common.web_utils.requests.Session.get", _fail_send)
    assert _download_file(route=None, url=blocked_url, options="dne_Metadata-Flavor=Google") is False


def test__download_file_blocks_mixed_dns_resolution(monkeypatch):
    import socket

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
        ],
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.requests.Session.get",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Should not connect when any DNS answer is non-public")),
    )
    assert _download_file(route=None, url="http://dual.example/file.exe", options="") is False


def test__download_file_pins_resolved_ip_against_dns_rebinding(monkeypatch):
    import socket

    dns_calls = []

    def _rebinding_getaddrinfo(host, port, *args, **kwargs):
        dns_calls.append(host)
        ip = "93.184.216.34" if len(dns_calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    fake_conn, recorded = _make_fake_http_transport(
        {
            ("rebind.example", "/sample.exe"): b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nMZ",
        }
    )

    monkeypatch.setattr("lib.cuckoo.common.web_utils.socket.getaddrinfo", _rebinding_getaddrinfo)
    monkeypatch.setattr("lib.cuckoo.common.web_utils.urllib3.util.connection.create_connection", fake_conn)

    assert _download_file(route=None, url="http://rebind.example/sample.exe", options="") == b"MZ"
    assert dns_calls == ["rebind.example"]
    assert [r["address"] for r in recorded] == [("93.184.216.34", 80)]


def test__download_file_validates_redirects(monkeypatch):
    import socket

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    fake_conn, recorded = _make_fake_http_transport(
        {
            ("public.example", "/to-imds"): (
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            ("public.example", "/start"): (
                b"HTTP/1.1 302 Found\r\nLocation: /stage2.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            ("public.example", "/stage2.bin"): (
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload"
            ),
            ("public.example", "/loop"): (
                b"HTTP/1.1 302 Found\r\nLocation: http://public.example/loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        }
    )
    monkeypatch.setattr("lib.cuckoo.common.web_utils.urllib3.util.connection.create_connection", fake_conn)

    # Redirect to metadata IP must be blocked before connecting to the redirect target
    assert _download_file(route=None, url="http://public.example/to-imds", options="") is False
    assert [r["path"] for r in recorded] == ["/to-imds"]

    # Relative redirect on a public host is validated and followed
    recorded.clear()
    assert _download_file(route=None, url="http://public.example/start", options="") == b"payload"
    assert [r["path"] for r in recorded] == ["/start", "/stage2.bin"]

    # Excess redirect hops are aborted
    recorded.clear()
    assert _download_file(route=None, url="http://public.example/loop", options="") is False
    assert len(recorded) == 6


def test__download_file_enforces_max_size_and_non_200(monkeypatch):
    import socket
    from lib.cuckoo.common import web_utils

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    fake_conn, recorded = _make_fake_http_transport(
        {
            ("public.example", "/ok"): b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
            ("public.example", "/big-cl"): b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
            ("public.example", "/big-stream"): b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789",
            ("public.example", "/notfound"): b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope",
            ("public.example", "/nocontent"): b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        }
    )
    monkeypatch.setattr("lib.cuckoo.common.web_utils.urllib3.util.connection.create_connection", fake_conn)

    orig_max = web_utils.web_cfg.general.get("max_sample_size")
    web_utils.web_cfg.general.max_sample_size = 8
    try:
        assert _download_file(route=None, url="http://public.example/ok", options="") == b"good"
        assert _download_file(route=None, url="http://public.example/big-cl", options="") is False
        assert _download_file(route=None, url="http://public.example/big-stream", options="") is False
        assert _download_file(route=None, url="http://public.example/notfound", options="") is False
        assert _download_file(route=None, url="http://public.example/nocontent", options="") is False
        assert len(recorded) == 5
    finally:
        web_utils.web_cfg.general.max_sample_size = orig_max


def test__download_file_socks5h_proxy_and_blocks_internal_literals(monkeypatch):
    captured = {}

    class _FakeResp:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_content(self, chunk_size=65536):
            yield b"ok"

    def _fake_get(self, url, **kwargs):
        captured["url"] = url
        captured["proxies"] = kwargs.get("proxies")
        captured["trust_env"] = self.trust_env
        captured["allow_redirects"] = kwargs.get("allow_redirects")
        return _FakeResp()

    monkeypatch.setattr("lib.cuckoo.common.web_utils.requests.Session.get", _fake_get)
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.socket.getaddrinfo",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Proxy route must not issue local DNS lookups")),
    )

    assert _download_file(route="tor", url="http://example.onion/file.exe", options="") == b"ok"
    assert captured["proxies"] == {"http": "socks5h://127.0.0.1:9050", "https": "socks5h://127.0.0.1:9050"}
    assert captured["trust_env"] is False
    assert captured["allow_redirects"] is False

    # Even over Tor/SOCKS5, literal internal IPs and metadata hostnames must be blocked
    assert _download_file(route="tor", url="http://169.254.169.254/latest/meta-data/", options="") is False
    assert _download_file(route="tor", url="http://2130706433/", options="") is False
    assert _download_file(route="tor", url="http://metadata.google.internal/", options="") is False


def test__parse_dlnexec_headers_and_url_defang():
    headers = _parse_dlnexec_headers(
        "dne_Authorization=Bearer tok,dne_Host=evil.internal,dne_Cookie=a=b,dne_User-Agent=Good=UA,dne_Referer=https://ok.test/,dne_Accept=bad\r\nX-Injected: 1,dne_noequals"
    )
    assert headers == {"User-Agent": "Good=UA", "Referer": "https://ok.test/"}
    assert url_defang("hxxps://evil[.]example/a.exe") == "https://evil.example/a.exe"
    assert url_defang("file:///etc/passwd") == "file:///etc/passwd"
    with pytest.raises(ValueError):
        _validate_dlnexec_url("file:///etc/passwd")


@pytest.fixture
def mock_request():
    class MockReq:
        POST = {"clock": "03-31-2021 14:24:36"}

    yield MockReq()


def test_parse_request_arguments(mock_request):
    ret = parse_request_arguments(mock_request)

    assert ret == (
        "",
        "",
        0,
        0,
        "",
        "",
        "",
        None,
        "",
        False,
        "03-31-2021 14:24:36",
        False,
        False,
        None,
        None,
        None,
        "",
        "",
    )


def test_force_int():
    assert force_int(value="1") == 1
    assert force_int(value="$") == 0


class SubmissionRequest:
    def __init__(self, *, machine="", platform=""):
        self.POST = {
            "machine": machine,
            "platform": platform,
        }
        self.FILES = [object()]


@pytest.mark.parametrize(
    "archive_name,magic_type",
    (
        ("sample.zip", "Zip archive data, at least v2.0 to extract"),
        ("sample.tar", "POSIX tar archive"),
        ("sample.gz", "gzip compressed data, was"),
    ),
)
def test_archive_reaches_demux_without_inferred_platform(
    tmp_path,
    monkeypatch,
    archive_name,
    magic_type,
):
    """A container must not be assigned a platform before its contents are inspected."""
    archive = tmp_path / archive_name
    archive.write_bytes(b"harmless test container")

    request = SubmissionRequest()
    observed = {}

    class FakeDatabase:
        def identify_submission_package(self, *_args, **_kwargs):
            return "", "container", True

        def demux_sample_and_add_to_db(self, **kwargs):
            observed.update(kwargs)
            return [101], {}

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.DYNAMIC_PLATFORM_DETERMINATION",
        True,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.get_magic_type",
        lambda _path: magic_type,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.load_vms_exits",
        lambda: {},
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.save_script_to_storage",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.db",
        FakeDatabase(),
    )

    status, result = download_file(
        request=request,
        content=archive.read_bytes(),
        path=str(archive),
        service="regression-test",
        options="",
        task_ids=[],
        errors=[],
        url=False,
        fhash=False,
    )

    assert status == "ok"
    assert result["task_ids"] == [101]
    assert observed["platform"] == ""


@pytest.mark.parametrize(
    "archive_name,magic_type",
    (
        ("linux-payload.zip", "Zip archive data, at least v2.0 to extract"),
        ("linux-payload.tar", "POSIX tar archive"),
        ("linux-payload.gz", "gzip compressed data, was"),
    ),
)
def test_archive_with_linux_machine_is_not_rejected_before_demux(
    tmp_path,
    monkeypatch,
    archive_name,
    magic_type,
):
    """A container must reach demux before machine compatibility is evaluated."""
    archive = tmp_path / archive_name
    archive.write_bytes(b"harmless test container")

    request = SubmissionRequest(machine="linux-vm")
    observed = {}

    class LinuxMachine:
        platform = "linux"

    class FakeDatabase:
        def identify_submission_package(self, *_args, **_kwargs):
            return "", "container", True

        def view_machine(self, machine):
            assert machine == "linux-vm"
            return LinuxMachine()

        def demux_sample_and_add_to_db(self, **kwargs):
            observed.update(kwargs)
            return [102], {}

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.DYNAMIC_PLATFORM_DETERMINATION",
        True,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.get_magic_type",
        lambda _path: magic_type,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.load_vms_exits",
        lambda: {},
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.save_script_to_storage",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.db",
        FakeDatabase(),
    )

    status, result = download_file(
        request=request,
        content=archive.read_bytes(),
        path=str(archive),
        service="regression-test",
        options="",
        task_ids=[],
        errors=[],
        url=False,
        fhash=False,
    )

    assert status == "ok"
    assert result["task_ids"] == [102]
    assert observed["machine"] == "linux-vm"
    assert observed["platform"] == ""


@pytest.mark.parametrize(
    "magic_type,detected_platform",
    (
        ("PE32 executable, for MS Windows", "windows"),
        ("ELF 64-bit LSB executable", "linux"),
    ),
)
def test_direct_executable_reaches_demux_with_inferred_platform(
    tmp_path,
    monkeypatch,
    magic_type,
    detected_platform,
):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"harmless executable fixture")

    request = SubmissionRequest()
    observed = {}

    class FakeFile:
        def __init__(self, _path):
            pass

        def get_platform(self):
            return detected_platform

    class FakeDatabase:
        def identify_submission_package(self, *_args, **_kwargs):
            return "", detected_platform, False

        def demux_sample_and_add_to_db(self, **kwargs):
            observed.update(kwargs)
            return [103], {}

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.DYNAMIC_PLATFORM_DETERMINATION",
        True,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.linux_enabled",
        True,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.File",
        FakeFile,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.get_magic_type",
        lambda _path: magic_type,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.load_vms_exits",
        lambda: {},
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.save_script_to_storage",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.db",
        FakeDatabase(),
    )

    status, result = download_file(
        request=request,
        content=sample.read_bytes(),
        path=str(sample),
        service="regression-test",
        options="",
        task_ids=[],
        errors=[],
        url=False,
        fhash=False,
    )

    assert status == "ok"
    assert result["task_ids"] == [103]
    assert observed["platform"] == detected_platform


def test_generic_demux_preserves_machine_all_until_platform_is_known(
    tmp_path,
    monkeypatch,
):
    archive = tmp_path / "payload.container"
    archive.write_bytes(b"harmless test container")

    request = SubmissionRequest(machine="all")
    observed = {}

    class FakeDatabase:
        def identify_submission_package(self, *_args, **_kwargs):
            return "", "container", True

        def list_machines(self, **_kwargs):
            raise AssertionError(
                "Machines must not be expanded before generic demux"
            )

        def demux_sample_and_add_to_db(self, **kwargs):
            observed.update(kwargs)
            return [104], {}

    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.DYNAMIC_PLATFORM_DETERMINATION",
        True,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.get_magic_type",
        lambda _path: "generic container",
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.load_vms_exits",
        lambda: {},
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.save_script_to_storage",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        "lib.cuckoo.common.web_utils.db",
        FakeDatabase(),
    )

    status, result = download_file(
        request=request,
        content=archive.read_bytes(),
        path=str(archive),
        service="regression-test",
        options="",
        task_ids=[],
        errors=[],
        url=False,
        fhash=False,
    )

    assert status == "ok"
    assert result["task_ids"] == [104]
    assert observed["machine"] == "all"
    assert observed["platform"] == ""


def test_download_from_3rdparty_sanitizes_filenames_and_rejects_dot_hashes(tmp_path, monkeypatch):
    import os

    sample_hash = "a" * 64
    cached_sample = tmp_path / "cached.bin"
    cached_sample.write_bytes(b"MZ-cached")

    observed_paths = []

    class FakeDatabase:
        def sample_path_by_hash(self, h, **_kwargs):
            return [str(cached_sample)] if h == sample_hash else []

    def fake_download_file(**kwargs):
        observed_paths.append(kwargs["path"])
        return "ok", {"task_ids": [201], "errors": []}

    monkeypatch.setattr("lib.cuckoo.common.web_utils.cfg.cuckoo.tmppath", str(tmp_path))
    monkeypatch.setattr("lib.cuckoo.common.web_utils.db", FakeDatabase())
    monkeypatch.setattr("lib.cuckoo.common.web_utils.download_file", fake_download_file)

    details = {"errors": []}
    res = download_from_3rdparty(sample_hash, "../../etc/passwd", details)
    assert res["task_ids"] == [201]
    assert len(observed_paths) == 1
    assert os.path.basename(observed_paths[0]) == "passwd"
    assert os.path.realpath(observed_paths[0]).startswith(os.path.realpath(str(tmp_path / "cape-external")) + os.sep)

    # "." or ".." opt_filename must fall back to the sanitized hash, never to base_dir itself.
    observed_paths.clear()
    for dot_name in (".", ".."):
        details = {"errors": []}
        download_from_3rdparty(sample_hash, dot_name, details)
        assert len(observed_paths) == 1
        assert os.path.dirname(os.path.realpath(observed_paths[0])) != os.path.realpath(str(tmp_path / "cape-external"))
        assert os.path.basename(observed_paths[0]) != dot_name
        observed_paths.clear()

    # "." or ".." hash entries must be rejected before creating a temp dir.
    details = {"errors": []}
    download_from_3rdparty(".,..", ".", details)
    assert details["errors"] == [{".": "Invalid hash"}, {"..": "Invalid hash"}]
    assert observed_paths == []


def test_top_detections_and_top_asn_handle_execution_timeout(monkeypatch):
    from datetime import datetime
    from pymongo.errors import ExecutionTimeout
    import lib.cuckoo.common.web_utils as wu

    monkeypatch.setattr(wu.repconf.mongodb, "enabled", True, raising=False)
    monkeypatch.setitem(wu.web_cfg.general, "top_detections", True)
    monkeypatch.setitem(wu.web_cfg.general, "top_asn", True)
    monkeypatch.delattr(wu.top_detections, "cache", raising=False)
    monkeypatch.delattr(wu.top_asn, "cache", raising=False)

    calls = []

    def fail_aggregate(collection, pipeline, *args, **kwargs):
        calls.append((collection, pipeline))
        raise ExecutionTimeout(
            "PlanExecutor error during aggregation :: caused by :: operation exceeded time limit",
            50,
            {"ok": 0.0, "code": 50, "codeName": "MaxTimeMSExpired"},
        )

    monkeypatch.setattr(wu, "mongo_aggregate", fail_aggregate, raising=False)

    assert wu.top_detections() == []
    assert len(calls) == 1
    assert calls[0][1][0] == {"$match": {"detections.family": {"$gt": ""}}}
    # Subsequent call within cache window returns cached [] without re-querying MongoDB.
    assert wu.top_detections() == []
    assert len(calls) == 1

    assert wu.top_asn() == []
    assert len(calls) == 2
    assert calls[1][1][0] == {"$match": {"network.hosts.asn": {"$gt": ""}}}
    assert wu.top_asn() == []
    assert len(calls) == 2

    assert wu.get_stats_per_category("statistics.processing", datetime(2026, 1, 1)) == []
    assert len(calls) == 3


def test_get_magic_type_memfd_fallback_for_zip_buffer(monkeypatch):
    import io
    import zipfile

    import lib.cuckoo.common.web_utils as wu

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("payload.bin", b"test payload")
    zip_bytes = buf.getvalue()

    monkeypatch.setattr(wu.magic, "from_buffer", lambda _data: "data")
    res = wu.get_magic_type(zip_bytes)
    assert isinstance(res, str)
    assert "Zip archive data" in res


def test_download_from_3rdparty_uses_cape_external_and_removes_empty_dir(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    import lib.cuckoo.common.web_utils as wu

    monkeypatch.setitem(wu.cfg.cuckoo, "tmppath", str(tmp_path))
    monkeypatch.setattr(wu, "db", MagicMock(sample_path_by_hash=MagicMock(return_value=[])))
    monkeypatch.setattr(wu, "downloader_services", MagicMock(download=MagicMock(return_value=(None, None))))

    sha256 = "a" * 64
    details = wu.download_from_3rdparty(sha256, "", {"errors": []})
    assert details["errors"] == [{sha256: "Can't download sample from external services"}]
    ext_dir = tmp_path / "cape-external"
    assert ext_dir.is_dir()
    assert details["path"].startswith(str(ext_dir))
    assert list(ext_dir.iterdir()) == []


def test_get_running_commit_real_repo():
    if not (Path(CUCKOO_ROOT) / ".git").is_dir():
        pytest.skip("Repository does not have a standard .git directory")
    commit = get_running_commit()
    assert len(commit) == 40
    assert all(c in "0123456789abcdef" for c in commit.lower())


def test_get_running_commit_missing_git_returns_empty(tmp_path):
    assert get_running_commit(tmp_path) == ""


def test_get_running_commit_symbolic_loose_ref(tmp_path):
    sha = "a" * 40
    git_dir = tmp_path / ".git"
    (git_dir / "refs" / "heads").mkdir(parents=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/master\n", encoding="utf-8")
    (git_dir / "refs" / "heads" / "master").write_text(f"{sha}\n", encoding="utf-8")

    assert get_running_commit(tmp_path) == sha


def test_get_running_commit_detached_head(tmp_path):
    sha = "b" * 40
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "HEAD").write_text(f"{sha}\n", encoding="utf-8")

    assert get_running_commit(tmp_path) == sha


def test_get_running_commit_packed_refs(tmp_path):
    sha = "c" * 40
    tag_sha = "d" * 40
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "HEAD").write_text("ref: refs/heads/feature\n", encoding="utf-8")
    (git_dir / "packed-refs").write_text(
        "# pack-refs with: peeled fully-peeled sorted\n"
        f"{tag_sha} refs/tags/v2.5\n"
        f"^{'e' * 40}\n"
        f"{sha} refs/heads/feature\n",
        encoding="utf-8",
    )

    assert get_running_commit(tmp_path) == sha


def test_get_running_commit_handles_head_read_exception(tmp_path):
    git_dir = tmp_path / ".git"
    (git_dir / "HEAD").mkdir(parents=True)

    assert get_running_commit(tmp_path) == ""


def test_get_running_commit_packed_refs_non_utf8_comment(tmp_path):
    sha = "e" * 40
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "HEAD").write_text("ref: refs/heads/master\n", encoding="utf-8")
    (git_dir / "packed-refs").write_bytes(b"# invalid utf8 \xff\xfe\n" + f"{sha} refs/heads/master\n".encode("ascii"))

    assert get_running_commit(tmp_path) == sha


def test_process_new_task_files_streams_without_full_read(tmp_path, monkeypatch):
    """process_new_task_files must stream uploads in chunks without calling read() on the whole file."""
    import hashlib
    import io
    from types import SimpleNamespace

    from lib.cuckoo.common.web_utils import process_new_task_files

    payload = b"ABCD" * 2048
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    class ChunkOnlyUpload:
        name = "big_sample.run"
        size = len(payload)

        def __init__(self, data: bytes):
            self._buf = io.BytesIO(data)
            self.read_sizes = []

        def seek(self, pos: int):
            return self._buf.seek(pos)

        def read(self, size: int = -1) -> bytes:
            if size is None or size < 0:
                raise AssertionError("Unbounded sample.read() must not be called")
            self.read_sizes.append(size)
            return self._buf.read(size)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            self._buf.close()
            return False

    monkeypatch.setattr("lib.cuckoo.common.utils.config.cuckoo.tmppath", str(tmp_path))
    monkeypatch.setattr("lib.cuckoo.common.web_utils.web_cfg.general.max_sample_size", len(payload) + 1024)
    monkeypatch.setattr("lib.cuckoo.common.web_utils.web_cfg.uniq_submission.enabled", False)

    upload = ChunkOnlyUpload(payload)
    request = SimpleNamespace(user=SimpleNamespace(is_staff=True))
    details = {"errors": [], "options": ""}

    files_out, details_out = process_new_task_files(request, [upload], details, opt_filename="", unique=False)
    assert details_out["errors"] == []
    assert len(files_out) == 1
    content, stored_path, sha256 = files_out[0]
    assert content is None
    assert sha256 == expected_sha256
    stored_path_str = stored_path.decode()
    assert Path(stored_path_str).read_bytes() == payload
    assert upload.read_sizes and all(s > 0 for s in upload.read_sizes)
    precomputed = details_out["precomputed_hashes"][stored_path_str]
    assert set(precomputed.keys()) == {"crc32", "md5", "sha1", "sha256", "sha512"}
    assert precomputed["sha256"] == expected_sha256
    assert precomputed["md5"] == hashlib.md5(payload).hexdigest()
    assert precomputed["sha1"] == hashlib.sha1(payload).hexdigest()
    assert precomputed["sha512"] == hashlib.sha512(payload).hexdigest()


def test_download_file_accepts_streamed_path_without_content_and_verifies_fhash(tmp_path, monkeypatch):
    """download_file must accept an already-stored file on disk when content=None and verify fhash via streaming."""
    import hashlib

    sample = tmp_path / "streamed.run"
    payload = b"streamed-archive-payload" * 64
    sample.write_bytes(payload)
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    observed = {}

    class FakeDatabase:
        def identify_submission_package(self, *_args, **_kwargs):
            return "archive", False, False

        def demux_sample_and_add_to_db(self, **kwargs):
            observed.update(kwargs)
            return [301], {}

    monkeypatch.setattr("lib.cuckoo.common.web_utils.DYNAMIC_PLATFORM_DETERMINATION", False)
    monkeypatch.setattr("lib.cuckoo.common.web_utils.get_magic_type", lambda _path: "data")
    monkeypatch.setattr("lib.cuckoo.common.web_utils.load_vms_exits", lambda: {})
    monkeypatch.setattr("lib.cuckoo.common.web_utils.save_script_to_storage", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("lib.cuckoo.common.web_utils.db", FakeDatabase())

    request = SubmissionRequest()
    precomputed = {str(sample): {"sha256": expected_sha256}}
    status, result = download_file(
        request=request,
        content=None,
        path=str(sample),
        service="tasks_create_file_API",
        options="",
        task_ids=[],
        errors=[],
        url=False,
        fhash=expected_sha256,
        precomputed_hashes=precomputed,
    )
    assert status == "ok"
    assert result["task_ids"] == [301]
    assert observed["file_path"] == str(sample)
    assert observed["precomputed_hashes"] == precomputed

    # Missing or empty file with content=None must still fail.
    empty_file = tmp_path / "empty.run"
    empty_file.write_bytes(b"")
    err_status, _ = download_file(
        request=request,
        content=None,
        path=str(empty_file),
        service="tasks_create_file_API",
        options="",
        task_ids=[],
        errors=[],
        url=False,
        fhash=False,
    )
    assert err_status == "error"


if __name__ == "__main__":
    unittest.main()
