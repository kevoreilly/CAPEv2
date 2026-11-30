import pathlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.test import SimpleTestCase
from django.core.files.uploadedfile import SimpleUploadedFile

from lib.cuckoo.common.config import ConfigMeta
from lib.cuckoo.core.data.task import (
    TASK_BANNED,
    TASK_COMPLETED,
    TASK_DISTRIBUTED,
    TASK_DISTRIBUTED_COMPLETED,
    TASK_FAILED_ANALYSIS,
    TASK_FAILED_PROCESSING,
    TASK_FAILED_REPORTING,
    TASK_PENDING,
    TASK_RECOVERED,
    TASK_REPORTED,
    TASK_RUNNING,
    Task,
)

@pytest.fixture
def taskreprocess_enabled(custom_conf_path: pathlib.Path):
    with open(custom_conf_path / "api.conf", "wt") as fil:
        print("[taskreprocess]\nenabled = yes", file=fil)
    ConfigMeta.refresh()
    yield


@pytest.fixture
def taskstatus_enabled(custom_conf_path: pathlib.Path):
    with open(custom_conf_path / "api.conf", "wt") as fil:
        print("[taskstatus]\nenabled = yes", file=fil)
    ConfigMeta.refresh()
    yield


@pytest.fixture
def dlnexeccreate_enabled(custom_conf_path: pathlib.Path):
    with open(custom_conf_path / "api.conf", "wt") as fil:
        print(
            "[dlnexeccreate]\n"
            "enabled = yes\n"
            "allmachines = no\n"
            "status = yes",
            file=fil,
        )
    ConfigMeta.refresh()
    yield


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class ReprocessTask(SimpleTestCase):
    taskprocess_config = "lib.cuckoo.common.web_utils.apiconf.taskreprocess"
    """API configuration to patch in each test case."""

    def test_api_disabled(self):
        response = self.client.get("/apiv2/tasks/reprocess/1/")
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/json"
        json_body = {"error": True, "error_value": "Task Reprocess API is Disabled"}
        assert response.json() == json_body

    @pytest.mark.usefixtures("taskreprocess_enabled")
    def test_task_does_not_exist(self):
        patch_target = "lib.cuckoo.core.database._Database.view_task"
        with patch(patch_target, return_value=None):
            response = self.client.get("/apiv2/tasks/reprocess/1/")
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/json"
        json_body = {"error": True, "error_value": "Task ID does not exist in the database"}
        assert response.json() == json_body

    @pytest.mark.usefixtures("taskreprocess_enabled")
    def test_can_reprocess(self):
        task = Task()
        valid_status = (TASK_REPORTED, TASK_RECOVERED, TASK_FAILED_PROCESSING, TASK_FAILED_REPORTING)
        patch_target = "lib.cuckoo.core.database._Database.view_task"
        with patch(patch_target, return_value=task):
            for status in valid_status:
                expected_response = {"error": False, "data": f"Task ID 1 with status {status} marked for reprocessing"}
                with self.subTest(status):
                    task.status = status
                    response = self.client.get("/apiv2/tasks/reprocess/1/")
                    assert response.status_code == 200
                    assert response.headers["content-type"] == "application/json"
                    assert response.json() == expected_response

    @pytest.mark.usefixtures("taskreprocess_enabled")
    def test_cant_reprocess(self):
        task = Task()
        invalid_status = (
            TASK_COMPLETED,
            TASK_FAILED_ANALYSIS,
            TASK_DISTRIBUTED_COMPLETED,
            TASK_BANNED,
            TASK_PENDING,
            TASK_RUNNING,
            TASK_DISTRIBUTED,
        )
        patch_target = "lib.cuckoo.core.database._Database.view_task"
        with patch(patch_target, return_value=task):
            for status in invalid_status:
                expected_response = {"error": True, "error_value": f"Task ID 1 cannot be reprocessed in status {status}"}
                with self.subTest(status):
                    task.status = status
                    response = self.client.get("/apiv2/tasks/reprocess/1/")
                    assert response.status_code == 200
                    assert response.headers["content-type"] == "application/json"
                    assert response.json() == expected_response


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestReservedMachineSubmission(SimpleTestCase):
    def test_url_submission_accepts_explicit_reserved_machine(self):
        normal_machine = SimpleNamespace(label="normal-machine")
        reserved_machine = SimpleNamespace(label="reserved-machine")

        def list_machines(*args, **kwargs):
            if kwargs.get("include_reserved"):
                return [normal_machine, reserved_machine]
            return [normal_machine]

        with (
            patch(
                "apiv2.views.db.list_machines",
                side_effect=list_machines,
            ),
            patch(
                "apiv2.views.db.add_url",
                return_value=123,
            ) as add_url,
        ):
            response = self.client.post(
                "/apiv2/tasks/create/url/",
                {
                    "url": "https://example.com/",
                    "machine": "reserved-machine",
                },
            )

        assert response.status_code == 200
        assert response.json()["data"]["task_ids"] == [123]
        add_url.assert_called_once()
        assert add_url.call_args.kwargs["machine"] == "reserved-machine"

    def test_file_submission_accepts_explicit_reserved_machine(self):
        normal_machine = SimpleNamespace(label="normal-machine")
        reserved_machine = SimpleNamespace(label="reserved-machine")

        def list_machines(*args, **kwargs):
            if kwargs.get("include_reserved"):
                return [normal_machine, reserved_machine]
            return [normal_machine]

        uploaded_file = SimpleUploadedFile(
            "sample.exe",
            b"MZ-test-content",
            content_type="application/octet-stream",
        )

        processed_details = {
            "errors": [],
            "task_ids": [123],
        }

        with (
            patch(
                "apiv2.views.db.list_machines",
                side_effect=list_machines,
            ),
            patch(
                "apiv2.views.process_new_task_files",
                return_value=(
                    [(b"MZ-test-content", b"/tmp/sample.exe", "test-sha256")],
                    processed_details,
                ),
            ),
            patch(
                "apiv2.views.download_file",
                return_value=("ok", {"task_ids": [123], "errors": []}),
            ),
        ):
            response = self.client.post(
                "/apiv2/tasks/create/file/",
                {
                    "file": uploaded_file,
                    "machine": "reserved-machine",
                },
            )

        assert response.status_code == 200
        assert response.json()["data"]["task_ids"] == [123]

    @pytest.mark.usefixtures("dlnexeccreate_enabled")
    def test_dlnexec_submission_accepts_explicit_reserved_machine(self):
        normal_machine = SimpleNamespace(label="normal-machine")
        reserved_machine = SimpleNamespace(label="reserved-machine")

        def list_machines(*args, **kwargs):
            if kwargs.get("include_reserved"):
                return [normal_machine, reserved_machine]
            return [normal_machine]

        with (
            patch(
                "apiv2.views.db.list_machines",
                side_effect=list_machines,
            ),
            patch(
                "apiv2.views.process_new_dlnexec_task",
                return_value=(
                    b"/tmp/downloaded.exe",
                    b"MZ-test-content",
                    "",
                ),
            ),
            patch(
                "apiv2.views.download_file",
                return_value=("ok", {"task_ids": [123], "errors": []}),
            ),
        ):
            response = self.client.post(
                "/apiv2/tasks/create/dlnexec/",
                {
                    "dlnexec": "https://example.com/sample.exe",
                    "machine": "reserved-machine",
                },
            )

        assert response.status_code == 200
        assert response.json()["data"]["task_ids"] == [123]


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestYaraUploaderSanitization(SimpleTestCase):
    @staticmethod
    def _build_fake_plyara(parsed_rules):
        def _rebuild_yara_rule(rule):
            meta_lines = []
            for item in rule.get("metadata", []):
                for k, v in item.items():
                    meta_lines.append(f'        {k} = "{v}"')
            meta_block = "\n".join(meta_lines)
            return f"rule {rule['rule_name']} {{\n    meta:\n{meta_block}\n    condition:\n        true\n}}"

        class _FakePlyaraInstance:
            def parse_string(self, _content):
                return [
                    {
                        "rule_name": r["rule_name"],
                        "metadata": [dict(m) for m in r.get("metadata", [])],
                    }
                    for r in parsed_rules
                ]

        return SimpleNamespace(
            Plyara=_FakePlyaraInstance,
            utils=SimpleNamespace(rebuild_yara_rule=_rebuild_yara_rule),
        )

    def _post_rule(self, rule_text: str, upload_name: str = "rule.yar", category: str = "CAPE", **extra):
        uploaded_file = SimpleUploadedFile(
            upload_name,
            rule_text.encode("utf-8"),
            content_type="text/plain",
        )
        return self.client.post(
            "/apiv2/yara_uploader/",
            {"category": category, "file": uploaded_file},
            **extra,
        )

    def test_rejects_invalid_or_non_string_family_metadata(self):
        invalid_families = (
            "../../evil",
            "..\\..\\evil",
            "..",
            ".",
            ".hidden",
            "bad..name",
            123,
            True,
        )
        rule_text = 'rule test_rule { strings: $a = "test" condition: $a }'
        for bad_family in invalid_families:
            with self.subTest(bad_family=bad_family):
                fake_plyara = self._build_fake_plyara(
                    [{"rule_name": "test_rule", "metadata": [{"family": bad_family}]}]
                )
                with (
                    patch("apiv2.views.HAVE_PLYARA", True),
                    patch("apiv2.views.plyara", fake_plyara, create=True),
                    patch.dict("apiv2.views.apiconf.yara_uploader", {"enabled": True, "auth_only": False}),
                    patch("apiv2.views.DIST_ENABLED", False),
                ):
                    response = self._post_rule(rule_text)

                assert response.status_code == 400
                assert response.json()["status"] == "error"
                assert "family" in response.json()["message"].lower()

    def test_non_yar_upload_filename_falls_back_to_family_yar_and_existing_yar_appends(self):
        import tempfile

        rule_text = 'rule test_valid_family { strings: $a = "test" condition: $a }'
        fake_plyara = self._build_fake_plyara(
            [{"rule_name": "test_valid_family", "metadata": [{"family": "TestFamily"}]}]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            dest_dir = tmp_path / "data" / "yara" / "CAPE"
            dest_dir.mkdir(parents=True, exist_ok=True)
            readme = dest_dir / "README.md"
            readme.write_text("do not overwrite", encoding="utf-8")

            with (
                patch("apiv2.views.HAVE_PLYARA", True),
                patch("apiv2.views.plyara", fake_plyara, create=True),
                patch.dict("apiv2.views.apiconf.yara_uploader", {"enabled": True, "auth_only": False}),
                patch("apiv2.views.CUCKOO_ROOT", str(tmp_path)),
                patch("apiv2.views.DIST_ENABLED", False),
            ):
                resp_readme = self._post_rule(rule_text, upload_name="README.md")

            assert resp_readme.status_code == 200
            assert readme.read_text(encoding="utf-8") == "do not overwrite"
            assert (dest_dir / "TestFamily.yar").is_file()

    def test_auth_only_requires_authentication_and_accepts_api_key(self):
        import tempfile

        rule_text = 'rule test_auth_family { strings: $a = "test" condition: $a }'
        fake_plyara = self._build_fake_plyara(
            [{"rule_name": "test_auth_family", "metadata": [{"family": "AuthFamily"}]}]
        )
        fake_user = SimpleNamespace(is_authenticated=True, username="analyst")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            with (
                patch("apiv2.views.HAVE_PLYARA", True),
                patch("apiv2.views.plyara", fake_plyara, create=True),
                patch.dict("apiv2.views.apiconf.yara_uploader", {"enabled": True, "auth_only": True}),
                patch("apiv2.views.CUCKOO_ROOT", str(tmp_path)),
                patch("apiv2.views.DIST_ENABLED", False),
            ):
                unauth_resp = self._post_rule(rule_text)
                assert unauth_resp.status_code == 401

                with patch("apiv2.views.ApiKeyAuthentication") as mock_auth_cls:
                    mock_auth_cls.return_value.authenticate.return_value = (fake_user, "token")
                    auth_resp = self._post_rule(rule_text, HTTP_AUTHORIZATION="Token test-token")

            assert auth_resp.status_code == 200
            saved = (tmp_path / "data" / "yara" / "CAPE" / "AuthFamily.yar").read_text(encoding="utf-8")
            assert "analyst" in saved

    def test_yara_uploader_prefers_yara_x_and_falls_back_to_yara(self):
        class _FakeCompileError(Exception):
            pass

        compiled_sources = []

        class _FakeCompiler:
            def __init__(self, relaxed_re_syntax=False):
                self.relaxed_re_syntax = relaxed_re_syntax
                self.globals = {}

            def define_global(self, key, val):
                self.globals[key] = val

            def add_source(self, src):
                if "BROKEN" in src:
                    raise _FakeCompileError("unexpected token")
                compiled_sources.append(src)

            def build(self):
                return object()

        fake_yara_x = SimpleNamespace(Compiler=_FakeCompiler, CompileError=_FakeCompileError)
        fake_plyara = self._build_fake_plyara(
            [{"rule_name": "test_x_rule", "metadata": [{"family": "YaraXFamily"}]}]
        )

        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            with (
                patch("apiv2.views.HAVE_YARA_X", True),
                patch("apiv2.views.yara_x", fake_yara_x),
                patch("apiv2.views.HAVE_YARA", False),
                patch("apiv2.views.yara", None),
                patch("apiv2.views.HAVE_PLYARA", True),
                patch("apiv2.views.plyara", fake_plyara, create=True),
                patch.dict("apiv2.views.apiconf.yara_uploader", {"enabled": True, "auth_only": False}),
                patch("apiv2.views.CUCKOO_ROOT", str(tmp_path)),
                patch("apiv2.views.DIST_ENABLED", False),
            ):
                bad_resp = self._post_rule("rule BROKEN {")
                assert bad_resp.status_code == 400
                assert "YARA Syntax Error" in bad_resp.json()["message"]

                ok_resp = self._post_rule('rule test_x_rule { condition: filename == "a" }')
                assert ok_resp.status_code == 200
                assert len(compiled_sources) == 1

            # Fallback to legacy yara when yara-x is unavailable.
            legacy_calls = []

            class _FakeYaraSyntaxError(Exception):
                pass

            class _FakeYaraError(Exception):
                pass

            fake_yara = SimpleNamespace(
                SyntaxError=_FakeYaraSyntaxError,
                Error=_FakeYaraError,
                compile=lambda source, externals=None: legacy_calls.append((source, externals)),
            )
            with (
                patch("apiv2.views.HAVE_YARA_X", False),
                patch("apiv2.views.yara_x", None),
                patch("apiv2.views.HAVE_YARA", True),
                patch("apiv2.views.yara", fake_yara),
                patch("apiv2.views.HAVE_PLYARA", True),
                patch("apiv2.views.plyara", fake_plyara, create=True),
                patch.dict("apiv2.views.apiconf.yara_uploader", {"enabled": True, "auth_only": False}),
                patch("apiv2.views.CUCKOO_ROOT", str(tmp_path)),
                patch("apiv2.views.DIST_ENABLED", False),
            ):
                fallback_resp = self._post_rule('rule test_x_rule { condition: true }')
                assert fallback_resp.status_code == 200
                assert len(legacy_calls) == 1
                assert legacy_calls[0][1] == {"filename": ""}


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestTasksIocs(SimpleTestCase):
    def test_tasks_iocs_tolerates_missing_target_file_path_and_guest_paths(self):
        report_buf = {
            "malscore": 5.0,
            "detections": [],
            "info": {"id": 1, "custom": "", "machine": {"manager": "kvm", "label": "win10", "id": 1, "name": "win10"}},
            "target": {"category": "file", "file": {"name": "sample.exe", "sha256": "a" * 64}},
            "network": {},
            "behavior": {"summary": {}, "processtree": []},
            "dropped": [],
        }
        with (
            patch.dict("apiv2.views.apiconf.taskiocs", {"enabled": True}),
            patch.dict("apiv2.views.repconf.mongodb", {"enabled": True}),
            patch("apiv2.views.validate_task", return_value={"error": False, "rtid": 1}),
            patch("apiv2.views.mongo_find_one", return_value=report_buf, create=True),
        ):
            resp = self.client.get("/apiv2/tasks/get/iocs/1/")

        assert resp.status_code == 200
        body = resp.json()
        assert body["error"] is False
        assert body["data"]["target"]["file"] == {"name": "sample.exe", "sha256": "a" * 64}


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestEncryptedSampleDownload(SimpleTestCase):
    def test_encrypted_sample_download_uses_cape_external_dir(self):
        import subprocess
        import tempfile

        sha256 = "b" * 64
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            sample_path = root / "sample.bin"
            sample_path.write_bytes(b"MZ-encrypted-sample-test")
            ext_dir = root / "cape-external"
            ext_dir.mkdir()

            with (
                patch.dict("apiv2.views.apiconf.sampledl", {"enabled": True}),
                patch("apiv2.views.db.sample_path_by_hash", return_value=[str(sample_path)]),
                patch("apiv2.views.USE_SEVENZIP", False),
                patch("apiv2.views.get_cape_external_dir", return_value=str(ext_dir)),
            ):
                resp = self.client.get(f"/apiv2/files/get/sha256/{sha256}/?encrypted=1")
                assert resp.status_code == 200
                payload = b"".join(resp.streaming_content)
                resp.close()

                expected_zip = ext_dir / f"{sha256}.zip"
                assert expected_zip.is_file()
                assert len(payload) > 0

                # Second call hits cached zip inside cape-external without re-archiving.
                with patch("apiv2.views.pyzipper.AESZipFile", side_effect=AssertionError("unexpected re-zip")):
                    cached_resp = self.client.get(f"/apiv2/files/get/sha256/{sha256}/?encrypted=1")
                    assert cached_resp.status_code == 200
                    cached_payload = b"".join(cached_resp.streaming_content)
                    cached_resp.close()
                assert cached_payload == payload

                # Failed 7z compression cleans up temp zip and does not leave a corrupt cached archive.
                expected_zip.unlink()
                with (
                    patch("apiv2.views.USE_SEVENZIP", True),
                    patch("apiv2.views.subprocess.check_call", side_effect=subprocess.CalledProcessError(1, ["7z"])),
                ):
                    err_resp = self.client.get(f"/apiv2/files/get/sha256/{sha256}/?encrypted=1")
                    assert err_resp.status_code == 200
                    assert err_resp.json()["error"] is True
                assert list(ext_dir.iterdir()) == []

    def test_pcapng_response_uses_cape_external_and_unlinks_on_empty_output(self):
        import tempfile
        from apiv2.views import _pcapng_response

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            adir = root / "storage" / "analyses" / "99"
            adir.mkdir(parents=True)
            (adir / "dump.pcap").write_bytes(b"pcap")
            ext_dir = root / "cape-external"
            ext_dir.mkdir()

            class _EmptyPcapToNg:
                def __init__(self, *_a):
                    pass

                def generate(self, _out_path):
                    # Leave 0-byte file
                    pass

            with (
                patch("apiv2.views.CUCKOO_ROOT", str(root)),
                patch("apiv2.views.get_cape_external_dir", return_value=str(ext_dir)),
                patch("lib.cuckoo.common.pcap_utils.PcapToNg", _EmptyPcapToNg),
            ):
                resp = _pcapng_response(99)
                assert resp.data["error"] is True
            assert list(ext_dir.iterdir()) == []


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestBulkReportsDownload(SimpleTestCase):
    def test_bulk_reports_disabled_by_default_and_when_toggle_off(self):
        with patch("apiv2.views.settings.ALLOW_DL_REPORTS_TO_ALL", True):
            resp_default = self.client.get("/apiv2/tasks/get/reports/bulk/10-12/json/")
            assert resp_default.status_code == 200
            assert resp_default.json() == {"error": True, "error_value": "Bulk Report Download API is Disabled"}

            for raw_toggle in (False, "no", "0"):
                with patch.dict("apiv2.views.apiconf.taskreport", {"enabled": True, "bulk_download": raw_toggle}):
                    resp_off = self.client.get("/apiv2/tasks/get/reports/bulk/10-12/json/")
                    assert resp_off.status_code == 200
                    assert resp_off.json() == {"error": True, "error_value": "Bulk Report Download API is Disabled"}

    def test_bulk_reports_download_by_sha256_and_package_filter(self):
        from io import BytesIO
        import tempfile
        import zipfile

        sha_one = "1" * 64
        sha_two = "2" * 64
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            analyses_root = root / "storage" / "analyses"
            for tid, payload in ((10, b'{"id": 10}'), (11, b'{"id": 11}'), (12, b'{"id": 12}')):
                rdir = analyses_root / str(tid) / "reports"
                rdir.mkdir(parents=True)
                (rdir / "report.json").write_bytes(payload)

            tasks_by_id = {
                10: SimpleNamespace(id=10, package="exe", status=TASK_REPORTED, tlp=None, sample=SimpleNamespace(sha256=sha_one)),
                11: SimpleNamespace(id=11, package="exe", status=TASK_REPORTED, tlp=None, sample=SimpleNamespace(sha256=sha_one)),
                12: SimpleNamespace(id=12, package="dll", status=TASK_REPORTED, tlp=None, sample=SimpleNamespace(sha256=sha_two)),
            }

            with (
                patch.dict("apiv2.views.apiconf.taskreport", {"enabled": True, "bulk_download": True}),
                patch("apiv2.views.settings.ALLOW_DL_REPORTS_TO_ALL", True),
                patch("apiv2.views.CUCKOO_ROOT", str(root)),
                patch("apiv2.views.ANALYSIS_BASE_PATH", str(root / "storage")),
                patch("apiv2.views.validate_task", side_effect=lambda tid: {"error": tid not in tasks_by_id, "tlp": None}),
                patch("apiv2.views.db.view_task", side_effect=lambda tid, details=True: tasks_by_id.get(tid)),
            ):
                resp = self.client.get("/apiv2/tasks/get/reports/bulk/10-12/json/")
                assert resp.status_code == 200
                assert resp["Content-Type"] == "application/zip"
                raw_zip = b"".join(resp.streaming_content)
                assert int(resp["Content-Length"]) == len(raw_zip)
                with zipfile.ZipFile(BytesIO(raw_zip), "r") as zf:
                    names = sorted(zf.namelist())
                    assert names == sorted([f"{sha_one}.json", f"{sha_one}_11.json", f"{sha_two}.json"])
                    assert zf.read(f"{sha_one}.json") == b'{"id": 10}'
                    assert zf.read(f"{sha_one}_11.json") == b'{"id": 11}'
                    assert zf.read(f"{sha_two}.json") == b'{"id": 12}'

                # Filter by package=dll
                resp_dll = self.client.get("/apiv2/tasks/get/reports/bulk/?task_ids=10-12&report_format=json&package=dll")
                assert resp_dll.status_code == 200
                raw_zip_dll = b"".join(resp_dll.streaming_content)
                with zipfile.ZipFile(BytesIO(raw_zip_dll), "r") as zf:
                    assert zf.namelist() == [f"{sha_two}.json"]

    def test_bulk_reports_rejects_excessive_range_and_invalid_format(self):
        with (
            patch.dict("apiv2.views.apiconf.taskreport", {"enabled": True, "bulk_download": True}),
            patch("apiv2.views.settings.ALLOW_DL_REPORTS_TO_ALL", True),
        ):
            resp_range = self.client.get("/apiv2/tasks/get/reports/bulk/10-13/json/")
            assert resp_range.status_code == 200
            assert resp_range.json()["error"] is True
            assert "maximum of 3 reports" in resp_range.json()["error_value"]

            resp_fmt = self.client.get("/apiv2/tasks/get/reports/bulk/10-12/not_a_format/")
            assert resp_fmt.status_code == 200
            assert resp_fmt.json() == {"error": True, "error_value": "Invalid report format specified"}

    def test_analysis_index_template_hides_and_shows_bulk_download_toolbar(self):
        from django.template.loader import render_to_string

        base_ctx = {
            "title": "Recent Analysis",
            "files": [],
            "static": [],
            "urls": [],
            "pcaps": [],
            "paging": {},
        }

        html_disabled = render_to_string(
            "analysis/index.html",
            {**base_ctx, "config": {"bulk_download": False, "bulk_max_reports": 3}},
        )
        assert "Bulk Download Reports" not in html_disabled
        assert 'id="bulkReportDownloadCollapse"' not in html_disabled

        html_enabled = render_to_string(
            "analysis/index.html",
            {**base_ctx, "config": {"bulk_download": True, "bulk_max_reports": 3}},
        )
        assert "Bulk Download Reports" in html_enabled
        assert 'id="bulkReportDownloadCollapse"' in html_enabled
        assert "(max 3)" in html_enabled

    def test_analysis_index_view_bulk_download_flag_and_permissions(self):
        from django.contrib.auth.models import AnonymousUser
        from django.test import RequestFactory
        import analysis.views as analysis_views

        rf = RequestFactory()
        anon_req = rf.get("/analysis/")
        anon_req.user = AnonymousUser()

        permitted_req = rf.get("/analysis/")
        permitted_req.user = SimpleNamespace(is_authenticated=True, userprofile=SimpleNamespace(reports=True))

        denied_req = rf.get("/analysis/")
        denied_req.user = SimpleNamespace(is_authenticated=True, userprofile=SimpleNamespace(reports=False))

        api_cfg_enabled = SimpleNamespace(taskreport={"enabled": "yes", "bulk_download": "yes", "bulk_max_reports": 5})
        api_cfg_str_no = SimpleNamespace(taskreport={"enabled": "yes", "bulk_download": "no", "bulk_max_reports": 5})
        api_cfg_str_zero = SimpleNamespace(taskreport={"enabled": "1", "bulk_download": "0", "bulk_max_reports": 5})

        with (
            patch.dict(analysis_views.enabledconf, {"mongodb": False, "url_analysis": False}),
            patch.object(analysis_views, "es_as_db", False),
            patch.object(analysis_views.db, "list_tasks", return_value=[]),
            patch.object(analysis_views.db, "count_matching_tasks", return_value=0),
            patch("analysis.views.render", side_effect=lambda req, tpl, ctx: ctx),
        ):
            # String "no" and "0" disable bulk_download even with ALLOW_DL_REPORTS_TO_ALL=True
            for cfg in (api_cfg_str_no, api_cfg_str_zero):
                with (
                    patch("analysis.views.Config", return_value=cfg),
                    patch("analysis.views.settings.ALLOW_DL_REPORTS_TO_ALL", True),
                ):
                    ctx = analysis_views.index(anon_req)
                    assert ctx["config"]["bulk_download"] is False

            # Enabled config + ALLOW_DL_REPORTS_TO_ALL=False hides for anon / unpermitted, shows for permitted
            with (
                patch("analysis.views.Config", return_value=api_cfg_enabled),
                patch("analysis.views.settings.ALLOW_DL_REPORTS_TO_ALL", False),
            ):
                assert analysis_views.index(anon_req)["config"]["bulk_download"] is False
                assert analysis_views.index(denied_req)["config"]["bulk_download"] is False
                ctx_ok = analysis_views.index(permitted_req)
                assert ctx_ok["config"]["bulk_download"] is True
                assert ctx_ok["config"]["bulk_max_reports"] == 5

            # Enabled config + ALLOW_DL_REPORTS_TO_ALL=True shows for everyone
            with (
                patch("analysis.views.Config", return_value=api_cfg_enabled),
                patch("analysis.views.settings.ALLOW_DL_REPORTS_TO_ALL", True),
            ):
                ctx_all = analysis_views.index(anon_req)
                assert ctx_all["config"]["bulk_download"] is True
                assert ctx_all["config"]["bulk_max_reports"] == 5

    def test_bulk_reports_preserves_session_user_for_per_user_report_permission(self):
        from django.test import RequestFactory
        from rest_framework.authentication import SessionAuthentication
        import apiv2.views as apiv2_views

        assert SessionAuthentication in apiv2_views.tasks_reports_bulk.cls.authentication_classes

        rf = RequestFactory()
        permitted_user = SimpleNamespace(
            is_authenticated=True, is_active=True, userprofile=SimpleNamespace(reports=True)
        )
        denied_user = SimpleNamespace(
            is_authenticated=True, is_active=True, userprofile=SimpleNamespace(reports=False)
        )

        with (
            patch.dict("apiv2.views.apiconf.taskreport", {"enabled": True, "bulk_download": True}),
            patch("apiv2.views.settings.ALLOW_DL_REPORTS_TO_ALL", False),
        ):
            # Session-authenticated user with userprofile.reports=True must NOT be clobbered to AnonymousUser
            req_ok = rf.get("/apiv2/tasks/get/reports/bulk/")
            req_ok.user = permitted_user
            resp = apiv2_views.tasks_reports_bulk(req_ok)
            assert resp.status_code == 200
            assert resp.data == {"error": True, "error_value": "No Task IDs or range specified"}

            from django.http import HttpResponse

            req_denied = rf.get("/apiv2/tasks/get/reports/bulk/")
            req_denied.user = denied_user
            with patch("apiv2.views.render", side_effect=lambda _req, tpl, ctx: HttpResponse(f"{tpl}:{ctx['error']}")):
                resp_denied = apiv2_views.tasks_reports_bulk(req_denied)
            assert resp_denied.status_code == 200
            assert "error.html:" in resp_denied.content.decode()
            assert "permissions to download reports" in resp_denied.content.decode()


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestTasksStatusApi(SimpleTestCase):
    @pytest.mark.usefixtures("taskstatus_enabled")
    def test_tasks_status_get_includes_has_errors_flag(self):
        from lib.cuckoo.core.database import Database

        database = Database()
        clean_tid = database.add_url("http://clean.example/")
        err_tid = database.add_url("http://errored.example/")
        with database.session.begin():
            database.set_status(clean_tid, TASK_REPORTED)
            database.set_status(err_tid, TASK_REPORTED)
            database.add_error("Agent is dead", err_tid)

        clean_resp = self.client.get(f"/apiv2/tasks/status/{clean_tid}/")
        assert clean_resp.status_code == 200
        assert clean_resp.json() == {"error": False, "data": "reported", "has_errors": False}

        err_resp = self.client.get(f"/apiv2/tasks/status/{err_tid}/")
        assert err_resp.status_code == 200
        assert err_resp.json() == {"error": False, "data": "reported", "has_errors": True}

        # Mock DBs without a `details` keyword argument fall back gracefully.
        with patch("apiv2.views.db.view_task", side_effect=lambda _tid: SimpleNamespace(to_dict=lambda: {"status": "reported"})):
            fallback_resp = self.client.get(f"/apiv2/tasks/status/{clean_tid}/")
        assert fallback_resp.status_code == 200
        assert fallback_resp.json() == {"error": False, "data": "reported", "has_errors": False}


@pytest.mark.usefixtures("db", "tmp_cuckoo_root")
class TestAnalysisErrorStatusDisplay(SimpleTestCase):
    def test_get_analysis_info_sets_errors_safely_without_detached_instance_error(self):
        import analysis.views as analysis_views
        from lib.cuckoo.core.database import Database

        database = Database()
        tid = database.add_url("http://errored-info.example/")
        with database.session.begin():
            database.set_status(tid, TASK_REPORTED)
            database.add_error("Agent is dead", tid)
        # Load detached Task with tags/sample (via view_task(details=False)) WITHOUT selectinload(Task.errors).
        detached_task = database.view_task(tid, details=False)
        database.session.expunge_all()

        with (
            patch.dict(analysis_views.enabledconf, {"mongodb": False}),
            patch.object(analysis_views, "es_as_db", False),
        ):
            # Passing detached Task without loaded errors must not raise DetachedInstanceError.
            info_no_details = analysis_views.get_analysis_info(database, task=detached_task)
            assert info_no_details is not None
            assert "errors" not in info_no_details

            # Loading by id fetches details=True and populates errors=True.
            info_by_id = analysis_views.get_analysis_info(database, id=tid)
            assert info_by_id is not None
            assert info_by_id.get("errors") is True

            # Report debug.errors from MongoDB/ES rtmp also marks errors=True.
            info_from_rtmp = analysis_views.get_analysis_info(
                database,
                task=detached_task,
                rtmp={"debug": {"errors": ["Agent is dead"]}},
            )
            assert info_from_rtmp is not None
            assert info_from_rtmp.get("errors") is True

    def test_analysis_index_renders_reported_and_errors_badges_across_all_tabs(self):
        from django.template.loader import render_to_string

        def _make_item(item_id: int, status: str, *, errors: bool = False, target: str = "sample.bin"):
            return {
                "id": item_id,
                "status": status,
                "errors": errors,
                "completed_on": "2026-01-01 00:00:00",
                "added_on": None,
                "package": "exe",
                "filename": target,
                "target": target,
                "sample": {"md5": "a" * 32, "sha256": "b" * 64},
            }

        html = render_to_string(
            "analysis/index.html",
            {
                "title": "Recent Analysis",
                "files": [_make_item(1, "reported", errors=True), _make_item(2, "reported", errors=False)],
                "static": [_make_item(3, "reported", errors=True), _make_item(4, "reported", errors=False)],
                "urls": [
                    _make_item(5, "reported", errors=True, target="http://err.example"),
                    _make_item(6, "reported", errors=False, target="http://ok.example"),
                    _make_item(7, "distributed", target="http://dist.example"),
                ],
                "pcaps": [_make_item(8, "reported", errors=True), _make_item(9, "reported", errors=False)],
                "paging": {},
                "config": {"url_analysis": True, "bulk_download": False},
            },
        )

        # 8 reported rows across the 4 tabs -> 8 green reported badges + 4 red errors badges (never replacing reported with "error").
        assert html.count('<span class="badge bg-success">reported</span>') == 8
        assert html.count('<span class="badge bg-danger" title="Completed with analysis or processing errors">errors</span>') == 4
        assert '<span class="badge bg-danger">error</span>' not in html
        assert '<span class="badge bg-warning">distributed</span>' in html

    def test_analysis_search_renders_reported_and_errors_badges(self):
        from django.template.loader import render_to_string

        html = render_to_string(
            "analysis/search.html",
            {
                "title": "Search Results",
                "term": "status:reported",
                "error": None,
                "config": {},
                "analyses": [
                    {
                        "id": 10,
                        "status": "reported",
                        "errors": True,
                        "completed_on": "2026-01-01 00:00:00",
                        "package": "exe",
                        "filename": "bad.exe",
                        "category": "file",
                        "sample": {"md5": "a" * 32},
                    },
                    {
                        "id": 11,
                        "status": "reported",
                        "errors": False,
                        "completed_on": "2026-01-01 00:00:00",
                        "package": "exe",
                        "filename": "ok.exe",
                        "category": "file",
                        "sample": {"md5": "b" * 32},
                    },
                ],
            },
        )

        assert html.count('<span class="badge bg-success">reported</span>') == 2
        assert html.count('<span class="badge bg-danger" title="Completed with analysis or processing errors">errors</span>') == 1
        assert '<span class="badge bg-danger">error</span>' not in html

    def test_analysis_search_view_renders_errors_badge_for_errored_task(self):
        import analysis.views as analysis_views
        from lib.cuckoo.core.database import Database

        database = Database()
        err_tid = database.add_url("http://search-err.example/")
        ok_tid = database.add_url("http://search-ok.example/")
        with database.session.begin():
            database.set_status(err_tid, TASK_REPORTED)
            database.set_status(ok_tid, TASK_REPORTED)
            database.add_error("Agent is dead", err_tid)

        with (
            patch.dict(analysis_views.enabledconf, {"mongodb": True, "elasticsearchdb": False}),
            patch.object(analysis_views, "es_as_db", False),
            patch("analysis.views.perform_search", return_value=[{"info": {"id": err_tid}}, {"info": {"id": ok_tid}}]),
            patch("analysis.views.mongo_find_one", return_value=None, create=True),
        ):
            resp = self.client.get("/analysis/search/", {"search": f"ids:{err_tid},{ok_tid}"})

        assert resp.status_code == 200
        body = resp.content.decode()
        assert body.count('<span class="badge bg-success">reported</span>') == 2
        assert body.count('<span class="badge bg-danger" title="Completed with analysis or processing errors">errors</span>') == 1




