import ctypes
import os
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

if not hasattr(ctypes, "WINFUNCTYPE"):
    ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE
if not hasattr(ctypes, "windll"):
    ctypes.windll = MagicMock()
    ctypes.windll.ntdll.NtQueryInformationProcess.return_value = 0
os.environ.setdefault("SystemDrive", "C:")
os.environ.setdefault("TMP", "/tmp")

from lib.common.abstracts import is_option_enabled
from modules.packages.archive import Archive
from modules.packages.msi import Msi


class TestMsiPackage(unittest.TestCase):
    def test_start_prestarts_and_injects_msiserver(self):
        pkg = Msi(options={}, config=MagicMock())
        servproc = MagicMock()
        servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        servproc.inject.return_value = True

        with (
            patch("modules.packages.msi.check_file_extension", side_effect=lambda p, _ext: p),
            patch.object(pkg, "get_path", return_value=r"C:\Windows\system32\msiexec.exe"),
            patch.object(pkg, "execute", return_value=1580) as mock_execute,
            patch("lib.common.abstracts.subprocess.run", return_value=MagicMock(returncode=0, stderr="")) as mock_run,
            patch("lib.common.abstracts.pid_from_service_name", return_value=2416) as mock_pid,
            patch("lib.common.abstracts.Process", return_value=servproc) as mock_process,
            patch("lib.common.abstracts.KERNEL32") as mock_k32,
        ):
            pid = pkg.start(r"C:\Users\Bruno\AppData\Local\Temp\sample.msi")

        self.assertEqual(pid, 1580)
        self.assertEqual(pkg.critical_pids, [2416])
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args[0][0], ["net", "start", "msiserver"])
        self.assertEqual(mock_run.call_args[1]["timeout"], 30)
        self.assertEqual(mock_run.call_args[1]["errors"], "replace")
        self.assertTrue(mock_run.call_args[1]["capture_output"])
        mock_pid.assert_called_once_with("msiserver")
        mock_process.assert_called_once_with(options=pkg.options, config=pkg.config, pid=2416)
        servproc.inject.assert_called_once_with(
            interest=r"C:\Windows\System32\msiexec.exe",
            nosleepskip=True,
            count_process=False,
        )
        servproc.retain_monitor_handle.assert_called_once()
        servproc.close.assert_called_once()
        mock_k32.Sleep.assert_called_once_with(500)
        mock_execute.assert_called_once_with(
            r"C:\Windows\system32\msiexec.exe",
            r'/I "C:\Users\Bruno\AppData\Local\Temp\sample.msi" /qb ACCEPTEULA=1 LicenseAccepted=1',
            r"C:\Users\Bruno\AppData\Local\Temp\sample.msi",
        )

    def test_prepare_msiserver_boolean_and_string_options(self):
        cases = [
            ("free_bool_true", {"free": True}, False),
            ("free_str_yes", {"free": "yes"}, False),
            ("free_str_1", {"free": "1"}, False),
            ("free_str_0", {"free": "0"}, True),
            ("free_str_false", {"free": "false"}, True),
            ("kernel_bool_true", {"kernel_analysis": True}, False),
            ("kernel_str_1", {"kernel_analysis": "1"}, False),
            ("kernel_str_0", {"kernel_analysis": "0"}, True),
            ("kernel_str_no", {"kernel_analysis": "no"}, True),
        ]
        for label, options, should_prepare in cases:
            with self.subTest(case=label):
                expected_skip = is_option_enabled(options, "free") or is_option_enabled(options, "kernel_analysis")
                self.assertEqual(expected_skip, not should_prepare)
                pkg = Msi(options=options, config=MagicMock())
                servproc = MagicMock()
                servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
                servproc.inject.return_value = True
                with (
                    patch("lib.common.abstracts.subprocess.run", return_value=MagicMock(returncode=0, stderr="")) as mock_run,
                    patch("lib.common.abstracts.pid_from_service_name", return_value=2416),
                    patch("lib.common.abstracts.Process", return_value=servproc),
                    patch("lib.common.abstracts.KERNEL32"),
                ):
                    result = pkg.prepare_msiserver()
                if should_prepare:
                    self.assertEqual(result, 2416)
                    self.assertEqual(pkg.critical_pids, [2416])
                    mock_run.assert_called_once()
                    servproc.inject.assert_called_once()
                else:
                    self.assertIsNone(result)
                    self.assertEqual(pkg.critical_pids, [])
                    mock_run.assert_not_called()
                    servproc.inject.assert_not_called()

    def test_prepare_msiserver_already_running_rc2_and_dedup_on_repeat(self):
        pkg = Msi(options={}, config=MagicMock())
        servproc = MagicMock()
        servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        servproc.inject.return_value = True

        with (
            patch(
                "lib.common.abstracts.subprocess.run",
                return_value=MagicMock(returncode=2, stderr="The requested service has already been started."),
            ),
            patch("lib.common.abstracts.pid_from_service_name", return_value=2416),
            patch("lib.common.abstracts.Process", return_value=servproc) as mock_process,
            patch("lib.common.abstracts.KERNEL32") as mock_k32,
        ):
            self.assertEqual(pkg.prepare_msiserver(), 2416)
            self.assertEqual(pkg.prepare_msiserver(), 2416)

        self.assertEqual(pkg.critical_pids, [2416])
        mock_process.assert_called_once()
        servproc.inject.assert_called_once()
        mock_k32.Sleep.assert_called_once_with(500)

    def test_prepare_msiserver_fails_open_on_errors_and_closes_handle(self):
        cases = [
            ("net_oserror", OSError("net missing"), 0, None, False),
            ("net_timeout", subprocess.TimeoutExpired(["net", "start", "msiserver"], 30), 0, None, False),
            ("pid_zero_rc5", MagicMock(returncode=5, stderr="Access is denied"), 0, None, False),
            ("pid_lookup_raises", MagicMock(returncode=0, stderr=""), RuntimeError("scm error"), None, False),
            ("inject_false", MagicMock(returncode=0, stderr=""), 2416, False, True),
            ("inject_raises", MagicMock(returncode=0, stderr=""), 2416, RuntimeError("inject boom"), True),
        ]
        for label, run_effect, pid_effect, inject_effect, expect_close in cases:
            with self.subTest(case=label):
                pkg = Msi(options={}, config=MagicMock())
                servproc = MagicMock()
                servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
                if isinstance(inject_effect, BaseException):
                    servproc.inject.side_effect = inject_effect
                else:
                    servproc.inject.return_value = inject_effect

                run_patch = (
                    patch("lib.common.abstracts.subprocess.run", side_effect=run_effect)
                    if isinstance(run_effect, BaseException)
                    else patch("lib.common.abstracts.subprocess.run", return_value=run_effect)
                )
                pid_patch = (
                    patch("lib.common.abstracts.pid_from_service_name", side_effect=pid_effect)
                    if isinstance(pid_effect, BaseException)
                    else patch("lib.common.abstracts.pid_from_service_name", return_value=pid_effect)
                )
                with (
                    run_patch,
                    pid_patch,
                    patch("lib.common.abstracts.Process", return_value=servproc),
                    patch("lib.common.abstracts.KERNEL32") as mock_k32,
                ):
                    self.assertIsNone(pkg.prepare_msiserver())
                self.assertEqual(pkg.critical_pids, [])
                mock_k32.Sleep.assert_not_called()
                if expect_close:
                    servproc.close.assert_called_once()
                else:
                    servproc.close.assert_not_called()

    def test_prepare_msiserver_records_critical_pid_even_if_post_inject_raises(self):
        pkg = Msi(options={}, config=MagicMock())
        servproc = MagicMock()
        servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        servproc.inject.return_value = True
        servproc.retain_monitor_handle.side_effect = RuntimeError("handle error")

        with (
            patch("lib.common.abstracts.subprocess.run", return_value=MagicMock(returncode=0, stderr="")),
            patch("lib.common.abstracts.pid_from_service_name", return_value=2416),
            patch("lib.common.abstracts.Process", return_value=servproc),
            patch("lib.common.abstracts.KERNEL32") as mock_k32,
        ):
            self.assertIsNone(pkg.prepare_msiserver())

        self.assertEqual(pkg.critical_pids, [2416])
        servproc.close.assert_called_once()
        mock_k32.Sleep.assert_not_called()

    def test_archive_msi_member_preinjects_msiserver(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            msi_file = os.path.join(tmpdir, "payload.msi")
            with open(msi_file, "wb") as fh:
                fh.write(b"\xd0\xcf\x11\xe0")

            pkg = Archive(options={}, config=MagicMock())
            with (
                patch.object(pkg, "prepare_msiserver", return_value=2416) as mock_prepare,
                patch.object(pkg, "get_path", return_value=r"C:\Windows\system32\msiexec.exe"),
                patch("lib.common.abstracts.Package.execute", return_value=3100) as mock_super_execute,
            ):
                pid = pkg.execute_interesting_file(tmpdir, "payload.msi", msi_file)

            self.assertEqual(pid, 3100)
            mock_prepare.assert_called_once()
            mock_super_execute.assert_called_once_with(
                r"C:\Windows\system32\msiexec.exe",
                f'/I "{msi_file}"',
                msi_file,
            )

    def test_get_path_failure_skips_prepare_msiserver(self):
        from lib.common.exceptions import CuckooPackageError

        pkg = Msi(options={}, config=MagicMock())
        with (
            patch("modules.packages.msi.check_file_extension", side_effect=lambda p, _ext: p),
            patch.object(pkg, "get_path", side_effect=CuckooPackageError("missing msiexec")),
            patch.object(pkg, "prepare_msiserver") as mock_prepare,
        ):
            with self.assertRaises(CuckooPackageError):
                pkg.start(r"C:\Temp\sample.msi")
        mock_prepare.assert_not_called()

        with tempfile.TemporaryDirectory() as tmpdir:
            msi_file = os.path.join(tmpdir, "payload.msi")
            with open(msi_file, "wb") as fh:
                fh.write(b"\xd0\xcf\x11\xe0")
            archive_pkg = Archive(options={}, config=MagicMock())
            with (
                patch.object(archive_pkg, "get_path", side_effect=CuckooPackageError("missing msiexec")),
                patch.object(archive_pkg, "prepare_msiserver") as mock_archive_prepare,
            ):
                with self.assertRaises(CuckooPackageError):
                    archive_pkg.execute_interesting_file(tmpdir, "payload.msi", msi_file)
            mock_archive_prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
