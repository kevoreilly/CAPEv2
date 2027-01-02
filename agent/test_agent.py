"""Tests for the agent."""

import base64
import datetime
import io
import json
import multiprocessing
import os
import pathlib
import random
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
import zipfile
from typing import Optional
from unittest import mock
from urllib.parse import urljoin

import pytest
import requests

import agent


def _pick_test_port(host: str, preferred: int = 8000) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, preferred))
            return preferred
        except OSError:
            sock.bind((host, 0))
            return sock.getsockname()[1]


HOST = "127.0.0.1"
PORT = _pick_test_port(HOST)
BASE_URL = f"http://{HOST}:{PORT}"

DIRPATH = os.path.join(tempfile.gettempdir(), str(uuid.uuid4()))


def make_temp_name():
    return str(uuid.uuid4())


class TestAgentFunctions:
    @mock.patch("sys.platform", "win32")
    def test_get_subprocess_259(self):
        mock_process_id = 999998
        mock_subprocess = mock.Mock(spec=subprocess.Popen)
        mock_subprocess.poll = mock.Mock(return_value=259)
        mock_subprocess.pid = mock_process_id
        with mock.patch.dict(agent.state, {"async_subprocess": mock_subprocess}):
            actual = agent.get_subprocess_status()
        assert actual.status_code == 200
        actual_json = json.loads(actual.json())
        assert actual_json["status"] == "running"
        assert actual_json["process_id"] == mock_process_id


@mock.patch("sys.platform", "linux")
class TestMutexAPILinux(unittest.TestCase):
    def test_post_mutex_linux(self):
        """Mutex POSTs are only supported on win32"""
        mutex = self.id()
        agent.request.form["mutex"] = mutex
        response = agent.post_mutex()
        assert isinstance(response, agent.jsonify)
        assert response.status_code == 400

    def test_delete_mutex_linux(self):
        """Mutex DELETEs are only supported on win32"""
        mutex = self.id()
        agent.request.form["mutex"] = mutex
        response = agent.delete_mutex()
        assert isinstance(response, agent.jsonify)
        assert response.status_code == 400


@mock.patch("sys.platform", "win32")
class TestMutexAPIWin32(unittest.TestCase):
    def setUp(self):
        agent.agent_mutexes.clear()

    def tearDown(self):
        agent.agent_mutexes.clear()

    def test_post_mutex_win32_201(self):
        """Mutex POSTs succeed with mocked mutex APIs"""
        mutex = self.id()
        agent.request.form["mutex"] = mutex

        # fake handle mutex based on test id
        hndl_mutex = self.id()

        with mock.patch.object(agent, "open_mutex", return_value=(hndl_mutex, None)) as open_mutex_mock, \
             mock.patch.object(agent, "wait_mutex", return_value=(True, None)) as wait_mutex_mock, \
             mock.patch.object(agent, "close_mutex") as close_mutex_mock:
            response = agent.post_mutex()
            open_mutex_mock.assert_called_once_with(mutex)
            wait_mutex_mock.assert_called_once_with(hndl_mutex)
            close_mutex_mock.assert_not_called()
            assert isinstance(response, agent.jsonify)
            assert response.status_code == 201
            assert agent.agent_mutexes.get(mutex) == hndl_mutex

    def test_post_mutex_win32_error_mutex_doesnt_exist(self):
        """Mutex POSTs fail gracefully when mutexes won't open"""
        mutex = self.id()
        agent.request.form["mutex"] = mutex

        mock_error = mock.MagicMock()
        with mock.patch.object(agent, "open_mutex", return_value=(None, mock_error)) as open_mutex_mock, \
             mock.patch.object(agent, "close_mutex") as close_mutex_mock:
            response = agent.post_mutex()
            open_mutex_mock.assert_called_once_with(mutex)
            close_mutex_mock.assert_not_called()
            assert response is mock_error

    def test_post_mutex_win32_error_mutex_wait_failed(self):
        """Mutex POSTs fail gracefully and close handle when mutex waiting fails"""
        mutex = self.id()
        agent.request.form["mutex"] = mutex

        # fake handle mutex based on test id
        hndl_mutex = self.id()
        mock_error = mock.MagicMock()

        with mock.patch.object(agent, "open_mutex", return_value=(hndl_mutex, None)) as open_mutex_mock, \
             mock.patch.object(agent, "wait_mutex", return_value=(None, mock_error)) as wait_mutex_mock, \
             mock.patch.object(agent, "close_mutex") as close_mutex_mock:
            response = agent.post_mutex()
            open_mutex_mock.assert_called_once_with(mutex)
            wait_mutex_mock.assert_called_once_with(hndl_mutex)
            close_mutex_mock.assert_called_once_with(hndl_mutex)
            assert response is mock_error
            assert mutex not in agent.agent_mutexes

    def test_delete_mutex_win32_404(self):
        """Mutex DELETEs 404 when not held"""
        mutex = self.id()
        agent.request.form["mutex"] = mutex
        self.assertNotIn(mutex, agent.agent_mutexes)
        response = agent.delete_mutex()
        assert isinstance(response, agent.jsonify)
        assert response.status_code == 404

    def test_delete_mutex_win32_error_releasing(self):
        mutex = self.id()
        agent.request.form["mutex"] = mutex

        # inject a previously acquired mutex
        hndl_mutex_mock = mock.MagicMock()
        agent.agent_mutexes[mutex] = hndl_mutex_mock

        mock_error = mock.MagicMock()
        with mock.patch.object(agent, "release_mutex", return_value=(None, mock_error)) as release_mutex_mock, \
             mock.patch.object(agent, "close_mutex") as close_mutex_mock:
            response = agent.delete_mutex()
            release_mutex_mock.assert_called_once_with(hndl_mutex_mock)
            close_mutex_mock.assert_called_once_with(hndl_mutex_mock)
            assert response is mock_error

    def test_delete_mutex_win32_200(self):
        mutex = self.id()
        agent.request.form["mutex"] = mutex

        # inject a previously acquired mutex
        hndl_mutex_mock = mock.MagicMock()
        agent.agent_mutexes[mutex] = hndl_mutex_mock

        with mock.patch.object(agent, "release_mutex", return_value=(True, None)) as release_mutex_mock, \
             mock.patch.object(agent, "close_mutex") as close_mutex_mock:
            response = agent.delete_mutex()
            release_mutex_mock.assert_called_once_with(hndl_mutex_mock)
            close_mutex_mock.assert_called_once_with(hndl_mutex_mock)
            assert isinstance(response, agent.jsonify)
            assert response.status_code == 200


class TestAgent:
    """Test the agent API."""

    agent_process: Optional[multiprocessing.Process] = None
    agent_subprocess: Optional[subprocess.Popen] = None

    def setup_method(self):
        agent_bin = os.environ.get("CAPE_AGENT_BIN")
        if agent_bin:
            self.agent_process = None
            self.agent_subprocess = subprocess.Popen(
                [agent_bin, "-python", sys.executable, HOST, str(PORT)],
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if self.agent_subprocess.poll() is not None:
                    raise RuntimeError(
                        f"External agent exited prematurely with code {self.agent_subprocess.returncode}"
                    )
                try:
                    with socket.create_connection((HOST, PORT), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.agent_subprocess.kill()
                self.agent_subprocess.wait(timeout=2.0)
                raise TimeoutError("Failed to start external agent HTTP server")
        else:
            self.agent_subprocess = None
            agent.state = {"status": agent.Status.INIT, "description": "", "async_subprocess": None}
            ev = multiprocessing.Event()
            self.agent_process = multiprocessing.Process(
                target=agent.app.run,
                kwargs={"host": HOST, "port": PORT, "event": ev},
            )
            self.agent_process.start()

            # Wait for http server to start.
            if not ev.wait(5.0):
                raise Exception("Failed to start agent HTTP server")

        # Create temp directory for tests, as makes tidying up easier
        os.mkdir(DIRPATH, 0o777)
        assert os.path.isdir(DIRPATH)

    def teardown_method(self):
        # Remove the temporary directory and files.
        try:
            # Test the kill endpoint, which shuts down the agent service.
            r = requests.get(f"{BASE_URL}/kill")
            assert r.status_code == 200
            assert r.json()["message"] == "Quit the CAPE Agent"
        except requests.exceptions.ConnectionError:
            pass
        finally:
            shutil.rmtree(DIRPATH, ignore_errors=True)
            if self.agent_subprocess is not None:
                try:
                    self.agent_subprocess.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self.agent_subprocess.terminate()
                    try:
                        self.agent_subprocess.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        self.agent_subprocess.kill()
                        self.agent_subprocess.wait(timeout=2.0)
                self.agent_subprocess = None
            if self.agent_process is not None:
                if sys.platform == "win32":
                    # shutdown will hang on win32 without this
                    self.agent_process.terminate()

                # Ensure agent process completes; release resources.
                self.agent_process.join(timeout=5.0)
                if self.agent_process.is_alive():
                    self.agent_process.terminate()
                    self.agent_process.join(timeout=2.0)
                self.agent_process.close()
        assert not os.path.isdir(DIRPATH)

    @staticmethod
    def non_existent_directory():
        root = pathlib.Path(tempfile.gettempdir()).root
        current_pid = os.getpid()
        non_existent = pathlib.Path(root, str(current_pid), str(random.randint(10000, 99999)))
        assert not os.path.isdir(non_existent)
        assert not os.path.exists(non_existent)
        return non_existent

    @staticmethod
    def confirm_status(expected_status):
        """Do a get and check the status."""
        status_url = urljoin(BASE_URL, "status")
        r = requests.get(status_url)
        js = r.json()
        assert js["message"] == "Analysis status"
        assert js["status"] == expected_status
        assert r.status_code == 200
        return js

    @staticmethod
    def create_file(path, contents):
        """Create the named file with the supplied contents."""
        with open(path, "w") as file:
            file.write(contents)
        assert os.path.exists(path)
        assert os.path.isfile(path)

    @staticmethod
    def file_contains(path, expected_contents):
        """Examine the contents of a file."""
        with open(path) as file:
            actual_contents = file.read()
            return bool(expected_contents in actual_contents)

    @classmethod
    def store_file(cls, file_contents):
        """Store a file via the API, with the given contents. Return the filepath."""
        contents = os.linesep.join(file_contents)
        upload_file = {"file": ("name-here-matters-not", contents)}
        filepath = os.path.join(DIRPATH, make_temp_name() + ".py")
        form = {"filepath": filepath}
        js = cls.post_form("store", form, files=upload_file)
        assert js["message"] == "Successfully stored file"
        assert os.path.isfile(filepath)
        assert cls.file_contains(filepath, file_contents[0])
        assert cls.file_contains(filepath, file_contents[-1])
        return filepath

    @staticmethod
    def post_form(url_part, form_data, expected_status=200, files=None):
        """Post to the URL and return the json."""
        url = urljoin(BASE_URL, url_part)
        r = requests.post(url, data=form_data, files=files)
        assert r.status_code == expected_status
        js = r.json()
        return js

    def test_root(self):
        r = requests.get(f"{BASE_URL}/")
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "CAPE Agent!"
        assert "version" in js
        assert "features" in js
        assert "execute" in js["features"]
        assert "execpy" in js["features"]
        assert "pinning" in js["features"]

    def test_route_anchoring_rejects_prefixed_paths(self):
        """Routes must match from start of path and return 404 for prefixed paths."""
        r = requests.get(f"{BASE_URL}/prefix/status")
        assert r.status_code == 404
        assert r.json()["message"] == "Route not found"

    def test_status_write_valid_text(self):
        """Write a status of 'exception'."""
        # First, confirm the status is NOT 'exception'.
        _ = self.confirm_status(str(agent.Status.INIT))
        form = {"status": "exception"}
        url_part = "status"
        _ = self.post_form(url_part, form)
        _ = self.confirm_status(str(agent.Status.EXCEPTION))

    def test_status_write_valid_number(self):
        """Write a status of '5'."""
        # First, confirm the status is NOT 'exception'.
        _ = self.confirm_status(str(agent.Status.INIT))
        form = {"status": 5}
        url_part = "status"
        _ = self.post_form(url_part, form)
        _ = self.confirm_status(str(agent.Status.EXCEPTION))

    def test_status_write_invalid(self):
        """Fail to provide a valid status."""
        form = {"description": "Test Status"}
        js = self.post_form("status", form, 400)
        assert js["message"] == "No valid status has been provided"

        form = {"status": "unexpected value"}
        js = self.post_form("status", form, 400)
        assert js["message"] == "No valid status has been provided"
        _ = self.confirm_status(str(agent.Status.INIT))

        # Write an unexpected random number.
        form = {"status": random.randint(50, 99)}
        js = self.post_form("status", form, 400)
        assert js["message"] == "No valid status has been provided"
        _ = self.confirm_status(str(agent.Status.INIT))

    def test_logs(self):
        """Test that the agent responds to a request for the logs."""
        r = requests.get(f"{BASE_URL}/logs")
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "Agent logs"
        assert "stdout" in js
        assert "stderr" in js

    def test_system(self):
        """Test that the agent responds to a request for the system/platform."""
        r = requests.get(f"{BASE_URL}/system")
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "System"
        assert "system" in js
        if sys.platform == "win32":
            assert js["system"] == "Windows"
        else:
            assert js["system"] == "Linux"

    def test_environ(self):
        """Test that the agent responds to a request for the environment."""
        r = requests.get(f"{BASE_URL}/environ")
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "Environment variables"
        assert "environ" in js

    def test_path(self):
        """Test that the agent responds to a request for its path."""
        r = requests.get(f"{BASE_URL}/path")
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "Agent path"
        assert "filepath" in js
        assert os.path.isfile(js["filepath"])

    def test_mkdir_valid(self):
        """Test that the agent creates a directory."""
        new_dir = os.path.join(DIRPATH, make_temp_name())
        form = {
            "dirpath": new_dir,
            "mode": 0o777,
        }
        js = self.post_form("mkdir", form)
        assert js["message"] == "Successfully created directory"
        assert os.path.exists(new_dir)
        assert os.path.isdir(new_dir)

    def test_mkdir_missing(self):
        """Ensure we get an error returned when the mkdir request fails."""
        form = {}
        js = self.post_form("mkdir", form, 400)
        assert js["message"] == "No dirpath has been provided"

    @pytest.mark.skip("Not many paths are actually invalid")
    def test_mkdir_invalid(self):
        """Ensure we get an error returned when the mkdir request fails."""
        # TODO come up with an invalid directory path for windows / linux
        invalid = ""
        form = {"dirpath": invalid, "mode": 0o777}
        js = self.post_form("mkdir", form, 500)
        assert js["message"] == "Error creating directory"

    def test_mktemp_valid(self):
        form = {
            "dirpath": DIRPATH,
            "prefix": "",
            "suffix": "",
        }
        js = self.post_form("mktemp", form)
        assert js["message"] == "Successfully created temporary file"
        # tempfile.mkstemp adds random characters to suffix, so returned name
        # will be different
        assert "filepath" in js and js["filepath"].startswith(os.path.join(form["dirpath"], form["prefix"]))
        assert os.path.exists(js["filepath"])
        assert os.path.isfile(js["filepath"])

    def test_mktemp_get_query_params(self):
        """GET /mktemp should honor query parameters."""
        r = requests.get(f"{BASE_URL}/mktemp", params={"dirpath": DIRPATH, "prefix": "qpre_", "suffix": ".qsuf"})
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "Successfully created temporary file"
        assert js["filepath"].startswith(os.path.join(DIRPATH, "qpre_"))
        assert js["filepath"].endswith(".qsuf")
        assert os.path.isfile(js["filepath"])

    def test_mktemp_invalid(self):
        """Ensure we get an error returned when the mktemp request fails."""
        dirpath = self.non_existent_directory()
        form = {
            "dirpath": dirpath,
            "prefix": "",
            "suffix": "",
        }
        js = self.post_form("mktemp", form, 500)
        assert js["message"] == "Error creating temporary file"

    def test_mkdtemp_valid(self):
        """Ensure we can use the mkdtemp endpoint."""
        form = {
            "dirpath": DIRPATH,
            "prefix": "",
            "suffix": "",
        }
        js = self.post_form("mkdtemp", form)
        assert js["message"] == "Successfully created temporary directory"
        # tempfile.mkdtemp adds random characters to suffix, so returned name
        # will be different
        assert "dirpath" in js and js["dirpath"].startswith(os.path.join(form["dirpath"], form["prefix"]))
        assert os.path.exists(js["dirpath"])
        assert os.path.isdir(js["dirpath"])

    def test_mkdtemp_get_query_params(self):
        """GET /mkdtemp should honor query parameters."""
        r = requests.get(f"{BASE_URL}/mkdtemp", params={"dirpath": DIRPATH, "prefix": "qdpre_", "suffix": "_qdsuf"})
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "Successfully created temporary directory"
        assert js["dirpath"].startswith(os.path.join(DIRPATH, "qdpre_"))
        assert js["dirpath"].endswith("_qdsuf")
        assert os.path.isdir(js["dirpath"])

    def test_mkdtemp_invalid(self):
        """Ensure we get an error returned when the mkdtemp request fails."""
        dirpath = self.non_existent_directory()
        assert not dirpath.exists()
        form = {
            "dirpath": dirpath,
            "prefix": "",
            "suffix": "",
        }
        js = self.post_form("mkdtemp", form, 500)
        assert js["message"] == "Error creating temporary directory"

    def test_store(self):
        sample_text = make_temp_name()
        upload_file = {"file": ("ignored", os.linesep.join(("test data", sample_text, "test data")))}
        form = {"filepath": os.path.join(DIRPATH, make_temp_name() + ".tmp")}

        js = self.post_form("store", form, files=upload_file)
        assert js["message"] == "Successfully stored file"
        assert os.path.exists(form["filepath"])
        assert os.path.isfile(form["filepath"])
        assert self.file_contains(form["filepath"], sample_text)

    def test_store_invalid(self):
        # missing file
        form = {"filepath": os.path.join(DIRPATH, make_temp_name() + ".tmp")}
        js = self.post_form("store", form, 400)
        assert js["message"] == "No file has been provided"

        # missing filepath
        upload_file = {"file": ("test_data.txt", "test data\ntest data\n")}
        js = self.post_form("store", {}, 400, files=upload_file)
        assert js["message"] == "No filepath has been provided"

        # destination file path is invalid
        upload_file = {"file": ("test_data.txt", "test data\ntest data\n")}
        form = {"filepath": os.path.join(DIRPATH, make_temp_name(), "")}
        js = self.post_form("store", form, 500, files=upload_file)
        assert js["message"].startswith("Error storing file")

    def test_store_large_binary_spills_to_tempfile_and_preserves_bytes(self):
        """Ensure payloads larger than the in-memory limit stream cleanly without corruption."""
        block = b"#!/bin/sh\r\necho start\npayload\r\x00\xff--not-a-boundary\r\n"
        payload = (block * 48000)[: int(2.2 * 1024 * 1024)] + b"\r"
        dest_path = os.path.join(DIRPATH, make_temp_name() + ".run")

        js = self.post_form(
            "store",
            {"filepath": dest_path},
            files={"file": ("sample.bin", payload, "application/octet-stream")},
        )
        assert js["message"] == "Successfully stored file"
        with open(dest_path, "rb") as stored_fp:
            assert stored_fp.read() == payload

    def test_store_rejects_truncated_multipart_body(self):
        """Ensure an incomplete multipart body returns 400 and does not write a partial file."""
        dest_path = os.path.join(DIRPATH, make_temp_name() + ".trunc")
        boundary = "----capeTestBoundary9911"
        partial_body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="filepath"\r\n\r\n'
            f"{dest_path}\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="sample.bin"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8") + (b"A" * 4096)

        r = requests.post(
            f"{BASE_URL}/store",
            data=partial_body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        assert r.status_code == 400
        assert not os.path.exists(dest_path)

    def test_retrieve(self):
        """Create a file, then try to retrieve it."""
        first_line = make_temp_name()
        last_line = make_temp_name()
        file_contents = os.linesep.join((first_line, "test data", last_line))
        file_path = os.path.join(DIRPATH, make_temp_name() + ".tmp")
        self.create_file(file_path, file_contents)

        form = {"filepath": file_path}
        # Can't use self.post_form here as no json will be returned.
        r = requests.post(f"{BASE_URL}/retrieve", data=form)
        assert r.status_code == 200
        assert first_line in r.text
        assert last_line in r.text
        # Also test the base64-encoded retrieval.
        form["encoding"] = "base64"
        r = requests.post(f"{BASE_URL}/retrieve", data=form)
        assert r.status_code == 200
        decoded = base64.b64decode(r.text).decode()
        assert "test data" in decoded
        assert first_line in decoded
        assert last_line in decoded

    def test_retrieve_large_file_base64_integrity(self):
        """Files larger than one chunk must decode cleanly without mid-stream base64 padding."""
        payload = os.urandom(3 * 1024 * 1024 + 137)
        file_path = os.path.join(DIRPATH, make_temp_name() + ".bin")
        with open(file_path, "wb") as fp:
            fp.write(payload)

        r = requests.post(f"{BASE_URL}/retrieve", data={"filepath": file_path, "encoding": "base64"})
        assert r.status_code == 200
        assert base64.b64decode(r.content) == payload

    def test_retrieve_invalid(self):
        js = self.post_form("retrieve", {}, 400)
        assert js["message"].startswith("No filepath has been provided")

        # request to retrieve non existent file
        form = {"filepath": os.path.join(DIRPATH, make_temp_name() + ".tmp")}
        # Can't use self.post_form here as no json will be returned.
        r = requests.post(f"{BASE_URL}/retrieve", data=form)
        assert r.status_code == 404

    def test_extract(self):
        """Create a file zip file, then upload and extract the contents."""
        file_dir = make_temp_name()
        file_name = make_temp_name()
        file_contents = make_temp_name()
        zfile = io.BytesIO()
        zf = zipfile.ZipFile(zfile, "w", zipfile.ZIP_DEFLATED, False)
        zf.writestr(os.path.join(file_dir, file_name), file_contents)
        zf.close()
        zfile.seek(0)

        upload_file = {"zipfile": ("test_file.zip", zfile.read())}
        form = {"dirpath": DIRPATH}

        js = self.post_form("extract", form, files=upload_file)
        assert js["message"] == "Successfully extracted zip file"
        expected_path = os.path.join(DIRPATH, file_dir, file_name)
        assert os.path.exists(expected_path)
        assert self.file_contains(expected_path, file_contents)

        # todo should I check the filesytem for the file?

    def test_extract_large_zip_spills_to_tempfile(self):
        """Ensure zip uploads larger than 1 MiB extract cleanly from TemporaryFile."""
        file_dir = make_temp_name()
        file_name = make_temp_name() + ".bin"
        payload = os.urandom(1200 * 1024)
        zfile = io.BytesIO()
        with zipfile.ZipFile(zfile, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr(os.path.join(file_dir, file_name), payload)

        js = self.post_form(
            "extract",
            {"dirpath": DIRPATH},
            files={"zipfile": ("analyzer.zip", zfile.getvalue())},
        )
        assert js["message"] == "Successfully extracted zip file"
        expected_path = os.path.join(DIRPATH, file_dir, file_name)
        with open(expected_path, "rb") as extracted_fp:
            assert extracted_fp.read() == payload

    def test_extract_invalid(self):
        form = {"dirpath": DIRPATH}
        js = self.post_form("extract", form, 400)
        assert js["message"] == "No zip file has been provided"

        upload_file = {"zipfile": ("test_file.zip", "dummy data")}
        js = self.post_form("extract", {}, 400, files=upload_file)
        assert js["message"] == "No dirpath has been provided"

    def test_remove(self):
        tempdir = os.path.join(DIRPATH, make_temp_name())
        tempfile_path = os.path.join(tempdir, make_temp_name())
        os.mkdir(tempdir, 0o777)
        self.create_file(tempfile_path, "test data\ntest data\n")

        # delete temp file
        form = {"path": tempfile_path}
        js = self.post_form("remove", form)
        assert js["message"] == "Successfully deleted file"

        # delete temp directory
        form = {"path": tempdir}
        js = self.post_form("remove", form)
        assert js["message"] == "Successfully deleted directory"

    def test_remove_readonly_nested_dir_and_broken_symlink(self):
        """Ensure read-only nested directories and broken symlinks can be removed."""
        parent = os.path.join(DIRPATH, make_temp_name())
        nested = os.path.join(parent, "readonly_sub")
        nested_file = os.path.join(nested, "locked.txt")
        os.makedirs(nested, exist_ok=True)
        self.create_file(nested_file, "locked")
        os.chmod(nested_file, stat.S_IREAD)
        os.chmod(nested, stat.S_IREAD | stat.S_IEXEC)

        js = self.post_form("remove", {"path": parent})
        assert js["message"] == "Successfully deleted directory"
        assert not os.path.exists(parent)

        if hasattr(os, "symlink"):
            broken_link = os.path.join(DIRPATH, make_temp_name() + "_link")
            try:
                os.symlink(os.path.join(DIRPATH, "does_not_exist"), broken_link)
            except (OSError, NotImplementedError):
                pass
            else:
                js = self.post_form("remove", {"path": broken_link})
                assert js["message"] == "Successfully deleted symlink"
                assert not os.path.lexists(broken_link)

    def test_remove_invalid(self):
        tempdir = os.path.join(DIRPATH, make_temp_name())

        # missing parameter
        form = {}
        js = self.post_form("remove", form, 400)
        assert js["message"] == "No path has been provided"

        # path doesn't exist
        form = {"path": tempdir}
        js = self.post_form("remove", form, 404)
        assert js["message"] == "Path provided does not exist"

    @pytest.mark.skipif(agent.isAdmin(), reason="Test fails if privileges are elevated.")
    def test_remove_system_temp_dir(self):
        # error removing file or dir (permission)
        form = {"path": tempfile.gettempdir()}
        js = self.post_form("remove", form, 500)
        assert js["message"] == "Error removing file or directory"

    def test_async_running(self):
        """Test async execution shows as running after starting."""
        # upload test python file
        file_contents = (
            f"# Comment a random number {random.randint(1000, 9999)}'",
            "import sys",
            "import time",
            "print('hello world')",
            "print('goodbye world', file=sys.stderr)",
            "time.sleep(1)",
            "sys.exit(0)",
        )
        filepath = self.store_file(file_contents)
        form = {"filepath": filepath, "async": 1}

        js = self.post_form("execpy", form)
        assert js["message"] == "Successfully spawned command"
        assert "stdout" not in js
        assert "stderr" not in js
        assert "process_id" in js
        _ = self.confirm_status(str(agent.Status.RUNNING))

    def test_async_complete(self):
        """Test async execution shows as complete after exiting."""
        # upload test python file
        file_contents = (
            f"# Comment a random number {random.randint(1000, 9999)}'",
            "import sys",
            "print('hello world')",
            "sys.exit(0)",
        )
        filepath = self.store_file(file_contents)
        form = {"filepath": filepath, "async": 1}

        js = self.post_form("execpy", form)
        assert js["message"] == "Successfully spawned command"
        # sleep a moment to let it finish
        time.sleep(1)
        _ = self.confirm_status(str(agent.Status.COMPLETE))

    def test_async_failure(self):
        """Test that an unsuccessful script gets a status of 'failed'."""
        # upload test python file. It will sleep, then try to import a nonexistent module.
        file_contents = (
            f"# Comment a random number {random.randint(1000, 9999)}'",
            "import sys",
            "import time",
            "time.sleep(1)",
            "import nonexistent",
            "print('hello world')",
            "print('goodbye world', file=sys.stderr)",
            "sys.exit(0)",
        )

        filepath = self.store_file(file_contents)
        form = {"filepath": filepath, "async": 1}

        js = self.post_form("execpy", form)
        assert js["message"] == "Successfully spawned command"
        assert "stdout" not in js
        assert "stderr" not in js
        assert "process_id" in js
        js = self.confirm_status(str(agent.Status.RUNNING))
        assert "process_id" in js
        time.sleep(2)

        js = self.confirm_status(str(agent.Status.FAILED))
        assert "process_id" not in js

    def test_async_manual_status_override(self):
        """Test that a manual status update overrides an in-progress async process."""
        # Upload a Python file that sleeps for a short period, to ensure the
        # async subprocess is running while we override the status.
        file_contents = (
            "import time",
            "time.sleep(10)",
        )

        filepath = self.store_file(file_contents)
        form = {"filepath": filepath, "async": 1}

        execpy_resp = self.post_form("execpy", form)
        assert execpy_resp.get("message") == "Successfully spawned command"

        # While the subprocess is running, the status should initially be RUNNING.
        self.confirm_status(str(agent.Status.RUNNING))

        # Manually override the status to COMPLETE via POST /status.
        override_form = {
            "status": str(agent.Status.COMPLETE),
            "description": "beep boop"
        }
        status_resp = self.post_form("status", override_form)
        assert status_resp.get("message") == "Analysis status updated"

        self.confirm_status(str(agent.Status.COMPLETE))

    def test_execute(self):
        """Test executing the 'date' command."""
        if sys.platform == "win32":
            form = {"command": "cmd /c date /t"}
        else:
            form = {"command": "date"}
        js = self.post_form("execute", form)
        assert js["message"] == "Successfully executed command"
        assert "stdout" in js
        assert "stderr" in js
        current_year = datetime.date.today().isoformat()
        assert current_year[:4] in js["stdout"]

    def test_execute_error(self):
        """Expect an error on invalid command to execute."""
        js = self.post_form("execute", {}, 400)
        assert js["message"] == "No command has been provided"

        form = {"command": "ls"}
        js = self.post_form("execute", form, 500)
        assert js["message"] == "Not allowed to execute commands"

    def test_execute_py(self):
        """Test we can execute a simple python script."""
        # The output line endings are different between linux and Windows.
        file_contents = (
            f"# Comment a random number {random.randint(1000, 9999)}'",
            "import sys",
            "print('hello world')",
            "print('goodbye world', file=sys.stderr)",
        )
        filepath = self.store_file(file_contents)

        form = {"filepath": filepath}
        js = self.post_form("execpy", form)
        assert js["message"] == "Successfully executed command"
        assert "stdout" in js and "hello world" in js["stdout"]
        assert "stderr" in js and "goodbye world" in js["stderr"]

    def test_execute_py_error_no_file(self):
        """Ensure we get a 400 back when there's no file provided."""
        # The agent used to return 200 even in various failure scenarios.
        js = self.post_form("execpy", {}, expected_status=400)
        assert js["message"] == "No Python file has been provided"

    def test_execute_py_error_nonexistent_file(self):
        """Ensure we get a 400 back when a nonexistent filename is provided."""
        filepath = os.path.join(DIRPATH, make_temp_name() + ".py")
        form = {"filepath": filepath}
        js = self.post_form("execpy", form, expected_status=400)
        assert js["message"] == "Error executing python command."
        assert "stderr" in js and "No such file or directory" in js["stderr"]
        _ = self.confirm_status(str(agent.Status.FAILED))

    def test_execute_py_error_non_zero_exit_code(self):
        """Ensure we get a 400 back when there's a non-zero exit code."""
        # Run a python script that exits non-zero.
        file_contents = (
            f"# Comment a random number {random.randint(1000, 9999)}'",
            "import sys",
            "print('hello world')",
            "sys.exit(3)",
        )
        filepath = self.store_file(file_contents)
        form = {"filepath": filepath}
        js = self.post_form("execpy", form, expected_status=400)
        assert js["message"] == "Error executing python command."
        assert "hello world" in js["stdout"]
        _ = self.confirm_status(str(agent.Status.FAILED))

    def test_pinning(self):
        r = requests.get(f"{BASE_URL}/pinning")
        assert r.status_code == 200
        js = r.json()
        assert js["message"] == "Successfully pinned Agent"
        assert "client_ip" in js

        # Pinning again causes an error.
        r = requests.get(f"{BASE_URL}/pinning")
        assert r.status_code == 500
        js = r.json()
        assert js["message"] == "Agent has already been pinned to an IP!"

    def test_pinning_token_guards_status(self):
        token = "a" * 64
        r = requests.get(f"{BASE_URL}/pinning", headers={"X-CAPE-Auth-Token": token})
        assert r.status_code == 200

        # Without the task token, or with the wrong one, the status can't be set.
        r = requests.post(f"{BASE_URL}/status", data={"status": "complete"})
        assert r.status_code == 403
        r = requests.post(f"{BASE_URL}/status", data={"status": "complete"}, headers={"X-CAPE-Auth-Token": "b" * 64})
        assert r.status_code == 403
        _ = self.confirm_status(str(agent.Status.INIT))

        r = requests.post(f"{BASE_URL}/status", data={"status": "exception"}, headers={"X-CAPE-Auth-Token": token})
        assert r.status_code == 200
        _ = self.confirm_status(str(agent.Status.EXCEPTION))

        # The token stays out of the environment that /environ returns and child processes inherit.
        assert token not in json.dumps(requests.get(f"{BASE_URL}/environ").json())


class TestBrowserExtension:
    """Test the /browser_extension handler, which stores the requests logged by the browser extension."""

    @pytest.fixture(autouse=True)
    def ext_dir(self, tmp_path, monkeypatch):
        real_mkdtemp = tempfile.mkdtemp
        monkeypatch.setattr(agent, "AGENT_BROWSER_EXT_PATH", "")
        monkeypatch.setattr(agent.tempfile, "mkdtemp", lambda prefix="": real_mkdtemp(prefix=prefix, dir=tmp_path))
        yield tmp_path
        assert not agent.AGENT_BROWSER_LOCK.locked()

    @staticmethod
    def post(monkeypatch, network_data):
        monkeypatch.setattr(agent.request, "form", {"networkData": network_data})
        return agent.do_browser_ext()

    def test_writes_utf8_log(self, ext_dir, monkeypatch):
        network_data = json.dumps([{"url": "http://example.com/caf\u00e9", "method": "GET"}], ensure_ascii=False)
        assert self.post(monkeypatch, network_data).status_code == 200
        log_path = pathlib.Path(agent.AGENT_BROWSER_EXT_PATH)
        assert log_path.parent.parent == ext_dir
        assert log_path.name.startswith("bext_") and log_path.suffix == ".json"
        assert log_path.read_text(encoding="utf-8") == network_data

        # Every POST rewrites the whole log, without leaving temporary files behind.
        assert self.post(monkeypatch, "[]").status_code == 200
        assert log_path.read_text(encoding="utf-8") == "[]"
        assert os.listdir(log_path.parent) == [log_path.name]

    def test_lock_released_on_write_error(self, monkeypatch):
        monkeypatch.setattr(agent, "write_file_atomic", mock.Mock(side_effect=OSError("disk full")))
        assert self.post(monkeypatch, "[]").status_code == 500
        assert not agent.AGENT_BROWSER_LOCK.locked()

    def test_recreates_deleted_folder(self, monkeypatch):
        assert self.post(monkeypatch, "[1]").status_code == 200
        first_path = agent.AGENT_BROWSER_EXT_PATH
        shutil.rmtree(os.path.dirname(first_path))
        assert self.post(monkeypatch, "[2]").status_code == 200
        assert agent.AGENT_BROWSER_EXT_PATH != first_path
        assert pathlib.Path(agent.AGENT_BROWSER_EXT_PATH).read_text(encoding="utf-8") == "[2]"

    def test_retries_replace_while_log_is_read(self, monkeypatch):
        real_replace = os.replace
        calls = []

        def flaky_replace(src, dst):
            calls.append(src)
            if len(calls) == 1:
                raise PermissionError("The process cannot access the file")
            real_replace(src, dst)

        monkeypatch.setattr(agent.os, "replace", flaky_replace)
        monkeypatch.setattr(agent.time, "sleep", mock.Mock())
        assert self.post(monkeypatch, "[]").status_code == 200
        assert len(calls) == 2
        assert pathlib.Path(agent.AGENT_BROWSER_EXT_PATH).read_text(encoding="utf-8") == "[]"


class TestMultipartStreamParser:
    """Unit tests for chunk-split boundaries, false boundary prefixes, and tempfile cleanup."""

    def test_chunk_split_boundaries_and_false_prefixes(self):
        boundary = b"boundary-7f3a9c"
        payload = (
            b"\x00\r\n--boundary-7f3a9cNOT_A_BOUNDARY\r\n"
            + b"line1\r\nline2\nline3\r"
            + (b"X" * 200)
            + b"\r"
        )
        raw = (
            b"--" + boundary + b"\r\n"
            b'Content-Disposition: form-data; name="filepath"\r\n\r\n'
            b"/tmp/sample.run\r\n"
            b"--" + boundary + b"\r\n"
            b'Content-Disposition: form-data; name="file"; filename="sample.bin"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n"
            + payload
            + b"\r\n--" + boundary + b"--\r\n"
        )
        reader = agent._BoundedReader(io.BytesIO(raw), len(raw))
        # Tiny chunk_size (11 bytes) forces every boundary across multiple read() calls;
        # spool_max_bytes=64 forces _PartFileSink to spill from BytesIO to TemporaryFile.
        form, files = agent._parse_multipart_stream(
            reader,
            boundary,
            chunk_size=11,
            spool_max_bytes=64,
        )
        try:
            assert form == {"filepath": "/tmp/sample.run"}
            assert "file" in files
            assert not isinstance(files["file"], io.BytesIO)
            assert files["file"].read() == payload
            assert reader.remaining == 0
        finally:
            for fp in files.values():
                fp.close()

    def test_aborted_stream_closes_spilled_tempfiles(self, monkeypatch):
        created_files = []
        real_spilled = agent._SpilledTempFile

        def tracking_spilled(*args, **kwargs):
            fp = real_spilled(*args, **kwargs)
            created_files.append(fp)
            return fp

        monkeypatch.setattr(agent, "_SpilledTempFile", tracking_spilled)

        boundary = b"bndry123"
        truncated = (
            b"--" + boundary + b"\r\n"
            b'Content-Disposition: form-data; name="first"; filename="a.bin"\r\n\r\n'
            + (b"A" * 128)
            + b"\r\n--" + boundary + b"\r\n"
            b'Content-Disposition: form-data; name="second"; filename="b.bin"\r\n\r\n'
            + (b"B" * 128)
            # Missing closing boundary
        )
        reader = agent._BoundedReader(io.BytesIO(truncated), len(truncated))
        with pytest.raises(agent._FormParseError):
            agent._parse_multipart_stream(reader, boundary, chunk_size=17, spool_max_bytes=32)

        assert len(created_files) == 2
        assert all(fp.closed for fp in created_files)
        assert all(not os.path.exists(fp.name) for fp in created_files)

    def test_do_store_moves_spilled_tempfile_without_second_copy(self, tmp_path, monkeypatch):
        sink = agent._PartFileSink(max_mem_bytes=16)
        payload = b"Z" * 64
        sink.write(payload)
        spilled = sink.finish()
        temp_path = spilled.name
        assert os.path.exists(temp_path)

        dest_path = tmp_path / "stored" / "sample.run"
        monkeypatch.setattr(agent.request, "form", {"filepath": str(dest_path)})
        monkeypatch.setattr(agent.request, "files", {"file": spilled})
        try:
            resp = agent.do_store()
            assert resp.status_code == 200
            assert dest_path.read_bytes() == payload
            assert not os.path.exists(temp_path)
        finally:
            spilled.close()
        assert dest_path.read_bytes() == payload


class TestServerResilienceAndConcurrency:
    """Tests for TCP listen backlog, thread-local request isolation, and disconnect suppression."""

    def test_agent_tcp_server_config_and_disconnect_handling(self):
        assert agent._AgentTCPServer.request_queue_size >= 128
        assert agent._AgentTCPServer.daemon_threads is True
        assert agent._AgentTCPServer.allow_reuse_address is True

        srv = agent.MiniHTTPServer()

        @srv.route("/status")
        def _status():
            return agent.json_success("Analysis status", status="running")

        handler_obj = mock.MagicMock()
        handler_obj.path = "/status"
        handler_obj.command = "GET"
        handler_obj.wfile.write.side_effect = ConnectionResetError(104, "Connection reset by peer")

        agent.request.client_ip = "127.0.0.1"
        agent.request.method = "GET"
        # Should suppress ConnectionResetError without raising
        srv.handle(handler_obj)

    def test_request_context_thread_local_isolation(self, monkeypatch):
        import threading

        monkeypatch.setitem(agent.state, "client_ip", "192.168.122.1")
        monkeypatch.setitem(agent.state, "status", agent.Status.RUNNING)
        monkeypatch.setitem(agent.state, "description", "")
        monkeypatch.setitem(agent.state, "async_subprocess", None)

        barrier = threading.Barrier(2)
        results: dict = {}

        def host_get_status():
            agent.request.client_ip = "192.168.122.1"
            agent.request.method = "GET"
            agent.request.form = {}
            barrier.wait(timeout=5)
            # Even after loopback thread mutates agent.request on its own thread,
            # this thread must still see client_ip == "192.168.122.1" and method == "GET".
            allowed = agent.app.is_client_allowed("/status", agent.request.method)
            resp = agent.get_status()
            results["host_allowed"] = allowed
            results["host_status_code"] = resp.status_code

        def local_post_browser_ext():
            agent.request.client_ip = "127.0.0.1"
            agent.request.method = "POST"
            agent.request.form = {"status": "complete", "description": "done"}
            barrier.wait(timeout=5)
            allowed = agent.app.is_client_allowed("/status", agent.request.method)
            resp = agent.put_status()
            results["local_allowed"] = allowed
            results["local_status_code"] = resp.status_code

        t1 = threading.Thread(target=host_get_status)
        t2 = threading.Thread(target=local_post_browser_ext)
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        assert results["host_allowed"] is True
        assert results["host_status_code"] == 200
        assert results["local_allowed"] is True
        assert results["local_status_code"] == 200
        assert agent.state["status"] == agent.Status.COMPLETE

    def test_shutdown_uses_public_server_shutdown_api(self):
        import threading

        srv = agent.MiniHTTPServer()
        shutdown_called = threading.Event()
        fake_server = mock.MagicMock()
        fake_server.shutdown.side_effect = shutdown_called.set
        srv.s = fake_server

        @srv.route("/kill")
        def _kill():
            srv.shutdown()
            return agent.json_success("Quit the CAPE Agent")

        handler_obj = mock.MagicMock()
        handler_obj.path = "/kill"
        handler_obj.command = "GET"

        agent.request.client_ip = "127.0.0.1"
        agent.request.method = "GET"
        srv.handle(handler_obj)

        assert shutdown_called.wait(timeout=5.0)
        fake_server.shutdown.assert_called_once_with()
        assert handler_obj.close_connection is True
        assert not hasattr(fake_server, "_BaseServer__shutdown_request") or not isinstance(
            fake_server.__dict__.get("_BaseServer__shutdown_request"), bool
        )

    def test_mini_http_server_is_picklable_for_spawn_and_forkserver(self):
        import pickle

        restored = pickle.loads(pickle.dumps(agent.app))
        assert isinstance(restored, agent.MiniHTTPServer)

    def test_multipart_boundary_lwsp_crlf_split_across_chunks(self):
        boundary = "BOUNDARY123"
        payload = b"hello world binary\x00\x01\x02"
        # Trailing LWSP on opening and closing boundaries splits CRLF across small chunks.
        body = (
            f"--{boundary}      \r\n"
            'Content-Disposition: form-data; name="file"; filename="sample.bin"\r\n'
            "Content-Type: application/octet-stream\r\n"
            "\r\n"
        ).encode() + payload + f"\r\n--{boundary}      \r\n".encode() + (
            'Content-Disposition: form-data; name="field"\r\n\r\nvalue123'
            f"\r\n--{boundary}--\r\n"
        ).encode()

        for chunk_size in (1, 2, 3, 5, 7, 13):
            reader = agent._BoundedReader(io.BytesIO(body), len(body))
            form, files = agent._parse_multipart_stream(
                reader,
                boundary.encode(),
                chunk_size=chunk_size,
                spool_max_bytes=1024,
            )
            try:
                assert form == {"field": "value123"}
                assert files["file"].read() == payload
            finally:
                for sink in files.values():
                    sink.close()

        # Excess trailing LWSP after a boundary is rejected instead of growing buf unboundedly.
        huge_lwsp = f"--{boundary}" + (" " * (agent._MAX_BOUNDARY_LWSP + 1)) + "\r\n"
        reader_bad = agent._BoundedReader(io.BytesIO(huge_lwsp.encode()), len(huge_lwsp))
        with pytest.raises(agent._FormParseError, match="whitespace"):
            agent._parse_multipart_stream(reader_bad, boundary.encode(), chunk_size=64, spool_max_bytes=1024)

    def test_spilled_temp_file_move_to_overwrite_and_exdev(self, tmp_path, monkeypatch):
        import errno

        # 1. Overwrite existing file cleanly without nesting; match POSIX umask mode.
        dest = tmp_path / "target.bin"
        dest.write_bytes(b"old")
        spilled = agent._SpilledTempFile()
        spilled.write(b"new-content")
        spilled.move_to(str(dest))
        spilled.close()
        assert dest.read_bytes() == b"new-content"
        if os.name != "nt":
            assert stat.S_IMODE(dest.stat().st_mode) == agent._DEFAULT_FILE_MODE

        # 2. EXDEV fallback copies atomically and removes source temp file.
        real_replace = os.replace
        calls = {"n": 0}

        def fake_replace(src, dst):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            return real_replace(src, dst)

        dest2 = tmp_path / "cross_dev.bin"
        spilled2 = agent._SpilledTempFile()
        src_name = spilled2.name
        spilled2.write(b"exdev-payload")
        monkeypatch.setattr(os, "replace", fake_replace)
        spilled2.move_to(str(dest2))
        spilled2.close()
        assert dest2.read_bytes() == b"exdev-payload"
        assert not os.path.exists(src_name)

    def test_terminal_put_not_clobbered_by_concurrent_get(self, monkeypatch):
        import threading

        in_poll = threading.Event()
        putter_started = threading.Event()
        put_done = threading.Event()
        errors = []

        class _RunningProc:
            pid = 9999

            def poll(self):
                in_poll.set()
                putter_started.wait(timeout=5)
                # Without _STATE_LOCK the terminal PUT lands here; with it, the PUT waits for this GET.
                put_done.wait(timeout=0.2)
                return None

        monkeypatch.setitem(agent.state, "status", agent.Status.RUNNING)
        monkeypatch.setitem(agent.state, "description", "")
        monkeypatch.setitem(agent.state, "async_subprocess", _RunningProc())

        def _get():
            try:
                agent.get_status()
            except BaseException as exc:
                errors.append(exc)

        def _put():
            try:
                agent.request.form = {"status": "complete", "description": "done"}
                putter_started.set()
                resp = agent.put_status()
                assert resp.status_code == 200
            except BaseException as exc:
                errors.append(exc)
            finally:
                put_done.set()

        getter = threading.Thread(target=_get)
        getter.start()
        assert in_poll.wait(timeout=5)

        putter = threading.Thread(target=_put)
        putter.start()
        getter.join(timeout=5)
        putter.join(timeout=5)

        assert not getter.is_alive()
        assert not putter.is_alive()
        assert errors == []

        payload = json.loads(agent.get_status().json())
        assert payload["status"] == "complete"
        assert payload["description"] == "done"

    def test_thread_safe_stringio_concurrent_operations(self):
        import threading

        buf = agent.ThreadSafeStringIO()
        assert isinstance(buf, io.StringIO)
        errors = []
        n_threads = 8
        n_writes = 200

        def _writer(tid: int):
            try:
                for i in range(n_writes):
                    buf.write(f"t{tid}:{i}\n")
                    if i % 25 == 0:
                        buf.writelines([f"w{tid}:{i}\n"])
                        buf.flush()
                        _ = buf.getvalue()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_writer, args=(tid,)) for tid in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
            assert not t.is_alive()

        assert errors == []
        lines = buf.getvalue().splitlines()
        assert len(lines) == n_threads * (n_writes + n_writes // 25)

    def test_thread_safe_stringio_spills_to_disk_without_losing_logs(self):
        buf = agent.ThreadSafeStringIO(max_mem_bytes=64)
        try:
            with mock.patch.object(buf._spool, "rollover", wraps=buf._spool.rollover) as rollover_spy:
                expected_lines = [f"log-entry-{i}-{'x' * 32}\n" for i in range(100)]
                for line in expected_lines:
                    buf.write(line)

                rollover_spy.assert_called_once()
                assert buf.getvalue() == "".join(expected_lines)
        finally:
            buf.close()

    def test_handler_sets_socket_timeout_on_setup(self):
        handler = agent.MiniHTTPRequestHandler.__new__(agent.MiniHTTPRequestHandler)
        fake_sock = mock.MagicMock()
        fake_sock.makefile.return_value = io.BytesIO()
        handler.request = fake_sock
        handler.client_address = ("127.0.0.1", 54321)
        handler.server = mock.MagicMock()

        handler.setup()
        fake_sock.settimeout.assert_called_once_with(agent.MiniHTTPRequestHandler.socket_timeout)

    def test_async_execute_reaps_finished_processes(self, monkeypatch):
        finished_proc = mock.MagicMock()
        finished_proc.poll.return_value = 0

        running_proc = mock.MagicMock()
        running_proc.poll.return_value = None

        new_proc = mock.MagicMock()
        new_proc.poll.return_value = None

        agent._ASYNC_EXEC_PROCS[:] = [finished_proc, running_proc]
        monkeypatch.setattr(agent.subprocess, "Popen", mock.Mock(return_value=new_proc))
        monkeypatch.setattr(agent.request, "client_ip", "192.168.122.1")
        monkeypatch.setattr(agent.request, "form", {"command": "echo hi", "async": "1"})

        try:
            resp = agent.do_execute()
            assert resp.status_code == 200
            assert finished_proc not in agent._ASYNC_EXEC_PROCS
            assert running_proc in agent._ASYNC_EXEC_PROCS
            assert new_proc in agent._ASYNC_EXEC_PROCS
        finally:
            agent._ASYNC_EXEC_PROCS.clear()

    def test_log_message_swallows_stderr_and_format_errors(self, monkeypatch):
        handler = agent.MiniHTTPRequestHandler.__new__(agent.MiniHTTPRequestHandler)
        handler.client_address = ("127.0.0.1", 12345)

        # Missing sys.stderr (e.g. pythonw.exe) must not raise.
        monkeypatch.setattr(sys, "stderr", None)
        handler.log_message("GET %s", "/status")

        # Broken stderr stream and unescaped '%' in format string must not raise.
        class _BrokenStream:
            def write(self, _data):
                raise OSError("broken pipe")

        monkeypatch.setattr(sys, "stderr", _BrokenStream())
        handler.log_message("GET %s", "/status")

        capture = io.StringIO()
        monkeypatch.setattr(sys, "stderr", capture)
        handler.log_message("Client disconnected while reading /tmp/100%20file")
        handler.log_message("Client disconnected while reading %s", "/tmp/100%20file")
        assert "/tmp/100%20file" in capture.getvalue()

    def test_thread_safe_stringio_passes_spool_dir(self, tmp_path):
        target_dir = tmp_path / "custom_agent_spool"
        with mock.patch("tempfile.SpooledTemporaryFile", wraps=tempfile.SpooledTemporaryFile) as mock_spool:
            buf = agent.ThreadSafeStringIO(max_mem_bytes=32, spool_dir=str(target_dir))
            try:
                assert target_dir.is_dir()
                mock_spool.assert_called_once_with(
                    max_size=32,
                    mode="w+b",
                    dir=str(target_dir),
                )
                buf.write("x" * 128)
                assert getattr(buf._spool, "_rolled", False) is True
                assert buf.getvalue() == "x" * 128
            finally:
                buf.close()

    def test_do_execute_windows_passes_raw_command_string(self, monkeypatch):
        raw_cmd = r'"C:\Program Files\Python312\python.exe" "C:\Temp\my script.py"'
        fake_proc = mock.MagicMock()
        fake_proc.communicate.return_value = (b"ok", b"")
        popen_mock = mock.Mock(return_value=fake_proc)

        monkeypatch.setattr(agent.os, "name", "nt")
        monkeypatch.setattr(agent.subprocess, "Popen", popen_mock)
        monkeypatch.setattr(agent.request, "client_ip", "192.168.122.1")
        monkeypatch.setattr(agent.request, "form", {"command": raw_cmd})

        resp = agent.do_execute()
        assert resp.status_code == 200
        popen_mock.assert_called_once_with(raw_cmd, shell=False, cwd=None, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_do_post_timeout_closes_connection_and_returns_408(self, monkeypatch):
        handler = agent.MiniHTTPRequestHandler.__new__(agent.MiniHTTPRequestHandler)
        handler.client_address = ("192.168.122.1", 54321)
        handler.path = "/store"
        handler.close_connection = False
        handler.httpd = mock.MagicMock()
        handler.httpd.is_client_allowed.return_value = True
        monkeypatch.setattr(handler, "_parse_form_and_files", mock.Mock(side_effect=socket.timeout("timed out")))
        sent = []
        monkeypatch.setattr(handler, "_send_json_response", sent.append)

        handler.do_POST()
        assert handler.close_connection is True
        assert len(sent) == 1
        assert sent[0].status_code == 408
        assert agent.request.form == {}
        assert agent.request.files == {}

    def test_remove_readonly_root_dir_and_preserves_symlink_target_mode(self, tmp_path, monkeypatch):
        external = tmp_path / "external_ro.txt"
        external.write_text("keep")
        os.chmod(external, stat.S_IREAD)

        ro_root = tmp_path / "ro_root"
        ro_root.mkdir()
        (ro_root / "inner.txt").write_text("inner")
        link_created = False
        if hasattr(os, "symlink"):
            try:
                os.symlink(external, ro_root / "ext_link.txt")
                link_created = True
            except (OSError, NotImplementedError):
                pass
        os.chmod(ro_root, stat.S_IREAD | stat.S_IEXEC)

        monkeypatch.setattr(agent.request, "form", {"path": str(ro_root)})
        try:
            resp = agent.do_remove()
            assert resp.status_code == 200
            assert not ro_root.exists()
            assert external.exists()
            if link_created and sys.platform != "win32":
                assert not (os.stat(external).st_mode & stat.S_IWUSR)
        finally:
            if ro_root.exists():
                os.chmod(ro_root, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            if external.exists():
                os.chmod(external, stat.S_IWRITE | stat.S_IREAD)

    def test_default_spool_dir_falls_back_when_unwritable(self, monkeypatch):
        monkeypatch.setattr(agent.os, "makedirs", mock.Mock(side_effect=PermissionError("denied")))
        assert agent._default_spool_dir() is None

        monkeypatch.setattr(agent.os, "makedirs", mock.Mock())
        monkeypatch.setattr(agent.os, "access", mock.Mock(return_value=False))
        assert agent._default_spool_dir() is None

    def test_get_status_reaps_finished_async_exec_procs(self):
        finished_proc = mock.MagicMock()
        finished_proc.poll.return_value = 0
        running_proc = mock.MagicMock()
        running_proc.poll.return_value = None

        agent._ASYNC_EXEC_PROCS[:] = [finished_proc, running_proc]
        try:
            resp = agent.get_status()
            assert resp.status_code == 200
            assert finished_proc not in agent._ASYNC_EXEC_PROCS
            assert running_proc in agent._ASYNC_EXEC_PROCS
        finally:
            agent._ASYNC_EXEC_PROCS.clear()
