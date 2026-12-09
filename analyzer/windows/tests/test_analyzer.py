"""Tests for Analyzer and CommandPipeHandler.

Major components not yet tested:
- Analyzer.run()
- Analyzer.complete()
"""

import os
import random
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

import analyzer
from analyzer import Analyzer, CommandPipeHandler


class TestModule(unittest.TestCase):
    def test_pid_from_service_name(self):
        # just check it doesn't crash
        _ = analyzer.pid_from_service_name("W32Time")

    def test_get_explorer_pid(self):
        # just check it doesn't crash
        _ = analyzer.get_explorer_pid()

    def test_pids_from_image_names(self):
        pids = analyzer.pids_from_image_names("python.exe")
        # should be at least one Python process running
        self.assertGreaterEqual(len(pids), 1)
        self.assertIn(os.getpid(), pids)

    def test_protected_path_file(self):
        # test protecting bytes-based paths
        with tempfile.NamedTemporaryFile() as ntf:
            with patch("analyzer.PROTECTED_PATH_LIST", []):
                analyzer.add_protected_path(ntf.name.encode())
                self.assertTrue(analyzer.in_protected_path(ntf.name))
                self.assertTrue(analyzer.in_protected_path(ntf.name.encode()))

        # test protecting str-based paths
        with tempfile.NamedTemporaryFile() as ntf:
            with patch("analyzer.PROTECTED_PATH_LIST", []):
                analyzer.add_protected_path(ntf.name)
                self.assertTrue(analyzer.in_protected_path(ntf.name))
                self.assertTrue(analyzer.in_protected_path(ntf.name.encode()))

    def test_in_protected_path_dir(self):
        # test protecting bytes-based paths
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("analyzer.PROTECTED_PATH_LIST", []):
                analyzer.add_protected_path(tmpdir.encode())
                self.assertTrue(analyzer.in_protected_path(tmpdir))
                self.assertTrue(analyzer.in_protected_path(tmpdir.encode()))
                file_in_tmpdir = os.path.join(tmpdir, "random-filename")
                self.assertTrue(analyzer.in_protected_path(file_in_tmpdir))
                self.assertTrue(analyzer.in_protected_path(file_in_tmpdir.encode()))

        # test protecting str-based paths
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("analyzer.PROTECTED_PATH_LIST", []):
                analyzer.add_protected_path(tmpdir)
                self.assertTrue(analyzer.in_protected_path(tmpdir))
                self.assertTrue(analyzer.in_protected_path(tmpdir.encode()))
                file_in_tmpdir = os.path.join(tmpdir, "other-random-filename")
                self.assertTrue(analyzer.in_protected_path(file_in_tmpdir))
                self.assertTrue(analyzer.in_protected_path(file_in_tmpdir.encode()))


class TestAnalyzerInternals(unittest.TestCase):
    def test___init__(self):
        _ = analyzer.Analyzer()

    @patch("analyzer.PipeServer")
    @patch("analyzer.Config")
    @patch("analyzer.init_logging")
    @patch("analyzer.set_clock")
    def test_prepare(self, set_lock, init_logging, config, pipeserver):
        test = analyzer.Analyzer()
        test.prepare()

    def test_register_package_critical_pids_moves_tracked_to_notrack_and_retains_handle(self):
        ana = analyzer.Analyzer()
        with (
            patch("analyzer.Process.retain_pid_monitor_handle") as mock_retain,
            patch("analyzer.Process.release_monitor_handle") as mock_release,
        ):
            ana.process_list.add_pid(2416, track=True)
            mock_retain.reset_mock()
            ana._register_package_critical_pids([2416, 2416, 2500])
        self.assertEqual(ana.CRITICAL_PROCESS_LIST, [2416, 2500])
        self.assertNotIn(2416, ana.process_list.pids)
        self.assertEqual(ana.process_list.pids_notrack, [2416, 2500])
        mock_release.assert_not_called()
        retained_pids = [c[0][0] for c in mock_retain.call_args_list]
        self.assertIn(2416, retained_pids)
        self.assertIn(2500, retained_pids)

    @patch("analyzer.AUX_ENABLED", [])
    @patch("analyzer.KERNEL32")
    @patch("analyzer.Process")
    def test_analysis_loop_teardown_signals_notrack_and_preserves_critical_pids(self, mock_process, _mock_k32):
        ana = analyzer.Analyzer()
        ana.do_run = False
        ana.options = {"kernel_analysis": "0"}
        ana.config = MagicMock()
        ana.config.id = 42
        ana.config.terminate_processes = True
        ana.package = MagicMock()
        ana.package.package_files.return_value = []
        ana.process_list.pids.append(1580)
        ana.process_list.pids_notrack.append(2416)
        ana.CRITICAL_PROCESS_LIST.append(2416)

        procs = {}

        def make_proc(*_args, **kwargs):
            pid = kwargs["pid"]
            proc = MagicMock()
            proc.pid = pid
            proc.is_critical.return_value = False
            if pid == 1580:
                # Alive for set_terminate_event, alive for terminate check, then exits after terminate().
                alive_state = {"alive": True}
                proc.is_alive.side_effect = lambda: alive_state["alive"]
                proc.terminate.side_effect = lambda: alive_state.__setitem__("alive", False)
            else:
                proc.is_alive.return_value = True
            procs[pid] = proc
            return proc

        mock_process.side_effect = make_proc

        with patch.dict(os.environ, {"TMP": "/tmp"}, clear=False):
            ana.analysis_loop([])

        self.assertIn(1580, procs)
        self.assertIn(2416, procs)
        procs[1580].set_terminate_event.assert_called_once()
        procs[2416].set_terminate_event.assert_called_once()
        procs[1580].terminate.assert_called_once()
        procs[2416].terminate.assert_not_called()
        mock_process.clear_monitor_handles.assert_called_once()


class TestAnalyzerChoosePackage(unittest.TestCase):
    def setUp(self):
        patch_process = patch("analyzer.Process")
        self.mock_process = patch_process.start()
        self.mock_process.return_value = MagicMock()
        self.addCleanup(patch_process.stop)

    def test_choose_package_shellcode(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "shellcode"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.shellcode", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Shellcode")

    def test_choose_package_Shellcode_x64(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "shellcode_x64"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.shellcode_x64", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Shellcode_x64")

    def test_choose_package_access(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "access"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.access", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "ACCESS")

    def test_choose_package_applet(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "applet"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.applet", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Applet")

    def test_choose_package_archive(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "archive"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.archive", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Archive")

    def test_choose_package_autoit(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "autoit"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.autoit", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "AutoIT")

    def test_choose_package_chm(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "chm"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.chm", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "CHM")

    def test_choose_package_chrome(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "chrome"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.chrome", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Chrome")

    def test_choose_package_chromium(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "chromium"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.chromium", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Chromium")

    def test_choose_package_cpl(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "cpl"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.cpl", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "CPL")

    def test_choose_package_dll(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "dll"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.dll", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Dll")

    def test_choose_package_doc(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "doc"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.doc", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "DOC")

    def test_choose_package_doc2016(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "doc2016"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.doc2016", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "DOC2016")

    def test_choose_package_doc_antivm(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "doc_antivm"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.doc_antivm", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "DOC_ANTIVM")

    def test_choose_package_edge(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "edge"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.edge", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Edge")

    def test_choose_package_eml(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "eml"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.eml", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "EML")

    def test_choose_package_exe(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "exe"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.exe", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Exe")

    def test_choose_package_firefox(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "firefox"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.firefox", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Firefox")

    def test_choose_package_generic(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "generic"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.generic", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Generic")

    def test_choose_package_hta(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "hta"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.hta", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "HTA")

    def test_choose_package_hwp(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "hwp"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.hwp", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "HWP")

    def test_choose_package_ichitaro(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "ichitaro"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.ichitaro", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "ichitaro")

    def test_choose_package_ie(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "ie"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.ie", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "IE")

    def test_choose_package_inf(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "inf"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.inf", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "INF")

    def test_choose_package_inp(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "inp"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.inp", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "INP")

    def test_choose_package_jar(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "jar"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.jar", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Jar")

    def test_choose_package_js(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "js"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.js", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "JS")

    def test_choose_package_js_antivm(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "js_antivm"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.js_antivm", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "JS_ANTIVM")

    def test_choose_package_lnk(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "lnk"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.lnk", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "LNK")

    def test_choose_package_mht(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "mht"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.mht", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "MHT")

    def test_choose_package_msbuild(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "msbuild"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.msbuild", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "MSBUILD")

    def test_choose_package_msg(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "msg"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.msg", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "MSG")

    def test_choose_package_msi(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "msi"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.msi", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Msi")

    def test_choose_package_msix(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "msix"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.msix", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Msix")

    def test_choose_package_nsis(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "nsis"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.nsis", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "NSIS")

    def test_choose_package_ollydbg(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "ollydbg"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.ollydbg", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "OllyDbg")

    def test_choose_package_one(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "one"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.one", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "ONE")

    def test_choose_package_pdf(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "pdf"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.pdf", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "PDF")

    def test_choose_package_ppt(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "ppt"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.ppt", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "PPT")

    def test_choose_package_ppt2016(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "ppt2016"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.ppt2016", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "PPT2007")

    def test_choose_package_ps1(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "ps1"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.ps1", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "PS1")

    def test_choose_package_pub(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "pub"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.pub", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "PUB")

    def test_choose_package_pub2016(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "pub2016"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.pub2016", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "PUB2007")

    def test_choose_package_python(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "python"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.python", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Python")

    def test_choose_package_rar(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "rar"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.rar", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Rar")

    def test_choose_package_reg(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "reg"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.reg", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Reg")

    def test_choose_package_regsvr(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "regsvr"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.regsvr", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Regsvr")

    def test_choose_package_sct(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "sct"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.sct", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "SCT")

    def test_choose_package_service(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "service"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.service", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Service")

    def test_choose_package_service_dll(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "service_dll"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.service_dll", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "ServiceDll")

    def test_choose_package_swf(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "swf"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.swf", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "SWF")

    def test_choose_package_vbejse(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "vbejse"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.vbejse", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "VBSJSE")

    def test_choose_package_vbs(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "vbs"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.vbs", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "VBS")

    def test_choose_package_wsf(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "wsf"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.wsf", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "WSF")

    def test_choose_package_xls(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "xls"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.xls", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "XLS")

    def test_choose_package_xls2016(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "xls2016"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.xls2016", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "XLS2207")

    def test_choose_package_xps(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "xps"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.xps", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Xps")

    def test_choose_package_xslt(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "xslt"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.xslt", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "XSLT")

    def test_choose_package_zip(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "zip"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.zip", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "Zip")

    def test_choose_package_zip_compound(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "zip_compound"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.zip_compound", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "ZipCompound")

    def _assert_autodetected_package(self, file_name, expected_pkg_module, expected_pkg_class_name, file_type="ASCII text"):
        """Helper: auto-detect a package from a file in test_data and assert the result."""
        file_path = os.path.join(os.path.dirname(__file__), "test_data", file_name)
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = ""
        test.config.category = "file"
        test.config.file_name = file_name
        test.config.file_type = file_type
        test.config.exports = ""
        test.target = file_path
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual(f"modules.packages.{expected_pkg_module}", pkg_name)
        self.assertEqual(expected_pkg_class_name, pkg_class.__class__.__name__)

    def test_choose_package_from_eml_file(self):
        """Auto-detect eml package by reading test_email.eml from test_data."""
        self._assert_autodetected_package("test_email.eml", "eml", "EML")

    def test_choose_package_from_python_py_file(self):
        """Auto-detect python package from test_python_file1.py via file extension."""
        self._assert_autodetected_package("test_python_file1.py", "python", "Python")

    def test_choose_package_from_python_data_file(self):
        """Auto-detect python package from test_python_file2.data via #!/usr/bin/env python in content."""
        self._assert_autodetected_package("test_python_file2.data", "python", "Python")


class TestAnalyzerMonitoring(unittest.TestCase):
    def setUp(self):
        patch_sleep = patch("lib.common.defines.KERNEL32.Sleep")
        _ = patch_sleep.start()
        self.addCleanup(patch_sleep.stop)
        patch_call = patch("subprocess.call")
        self.call = patch_call.start()
        self.addCleanup(patch_call.stop)
        self.analyzer = Analyzer()
        self.pipe_handler = CommandPipeHandler(self.analyzer)
        # Since the CommandPipeHandler.ignore_list is a class variable,
        # we reset it between tests, so we get a fresh start.
        self.pipe_handler.ignore_list = dict(pid=[])

    def test_can_instantiate(self):
        self.assertIsInstance(self.analyzer, Analyzer)
        self.assertIsInstance(self.pipe_handler, CommandPipeHandler)

    def test_handle_loaded(self):
        random_pid = random.randint(1, 99999999)
        ana = self.analyzer
        with patch("analyzer.INJECT_LIST", [random_pid]):
            self.assertEqual(1, len(analyzer.INJECT_LIST))
            self.pipe_handler._handle_loaded(data=str(random_pid))
            self.assertEqual(0, len(analyzer.INJECT_LIST))
        self.assertIn(random_pid, ana.process_list.pids)

    def test_handle_kterminate(self):
        ana = self.analyzer
        random_pid = random.randint(1, 99999999)
        ana.process_list.pids.append(random_pid)
        self.assertEqual(1, len(ana.process_list.pids))
        self.pipe_handler._handle_kterminate(data=str(random_pid))
        self.assertEqual(0, len(ana.process_list.pids))

    @patch("analyzer.Process")
    def test_handle_kprocess(self, mock_process):
        ana = self.analyzer
        random_pid = random.randint(1, 99999999)
        self.assertEqual(0, len(ana.process_list.pids))
        self.pipe_handler._handle_kprocess(data=str(random_pid))
        self.assertEqual(1, len(ana.process_list.pids))
        self.assertIn(random_pid, ana.process_list.pids)
        mock_process.assert_called_once()

    def test_handle_ksubvert(self):
        ana = self.analyzer
        random_pid1 = random.randint(1, 99999999)
        random_pid2 = random.randint(1, 99999999)
        random_pid3 = random.randint(1, 99999999)
        ana.process_list.pids = [random_pid1, random_pid2, random_pid3]
        self.pipe_handler._handle_ksubvert(data=None)
        self.assertEqual(0, len(ana.process_list.pids))

    @patch("analyzer.Process")
    @patch("analyzer.get_explorer_pid")
    def test_handle_shell(self, mock_get_explorer_pid, mock_process):
        ana = self.analyzer
        random_pid = random.randint(1, 99999999)
        mock_get_explorer_pid.return_value = random_pid
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.pipe_handler._handle_shell(data=None)
        self.assertEqual(1, len(ana.CRITICAL_PROCESS_LIST))
        self.assertIn(random_pid, ana.CRITICAL_PROCESS_LIST)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        mock_process.assert_called_once()

    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_handle_interop(self, mock_process, mock_pid_from_service_name):
        mock_process.return_value = MagicMock()
        random_pid = random.randint(1, 99999999)
        mock_pid_from_service_name.return_value = random_pid
        ana = self.analyzer
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_interop(None)
        self.assertEqual(1, len(ana.CRITICAL_PROCESS_LIST))
        self.assertTrue(ana.MONITORED_DCOM)
        self.assertEqual(random_pid, ana.DCOMLAUNCH_PID)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        self.assertIn(random_pid, ana.CRITICAL_PROCESS_LIST)
        mock_pid_from_service_name.assert_called_once()
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_handle_interop_already(self, mock_process):
        """If dcom process already monitored, do nothing."""
        ana = self.analyzer
        ana.MONITORED_DCOM = True
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.pipe_handler._handle_interop(None)
        # No change to process list or last inject time
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_process.assert_not_called()
        self.call.assert_not_called()

    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_handle_interop_timed_out(self, mock_process, mock_pid_from_service_name):
        ana = self.analyzer
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        with patch("analyzer.ANALYSIS_TIMED_OUT", True):
            self.pipe_handler._handle_interop(None)
        # No change to process list, DCOM, or last inject time
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_pid_from_service_name.assert_not_called()
        mock_process.assert_not_called()
        self.call.assert_not_called()

    @patch("analyzer.pid_from_service_name")
    def test_handle_wmi(self, mock_pid_from_service_name):
        random_pid1 = random.randint(1, 99999999)
        random_pid2 = random.randint(1, 99999999)
        mock_pid_from_service_name.side_effect = [random_pid1, random_pid2]
        ana = self.analyzer
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_WMI)
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_wmi(None)
        self.assertEqual(2, len(ana.CRITICAL_PROCESS_LIST))
        self.assertTrue(ana.MONITORED_WMI)
        self.assertTrue(ana.MONITORED_DCOM)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        self.assertIn(random_pid1, ana.CRITICAL_PROCESS_LIST)
        self.assertIn(random_pid2, ana.CRITICAL_PROCESS_LIST)

    @patch("analyzer.pid_from_service_name")
    def test_handle_wmi_already(self, mock_pid_from_service_name):
        ana = self.analyzer
        ana.MONITORED_WMI = True
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_wmi(None)
        # Should be no change to DCOM or last inject time
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_pid_from_service_name.assert_not_called()
        self.call.assert_not_called()

    def test_handle_wmi_timed_out(self):
        ana = self.analyzer
        self.assertFalse(ana.MONITORED_WMI)
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        with patch("analyzer.ANALYSIS_TIMED_OUT", True):
            self.pipe_handler._handle_wmi(data=None)
        # Should be no change to DCOM, WMI, or last inject time
        self.assertFalse(ana.MONITORED_WMI)
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.call.assert_not_called()

    @patch("analyzer.Process")
    @patch("analyzer.pid_from_service_name")
    def test_handle_tasksched(self, mock_pid_from_service_name, mock_process):
        random_pid = random.randint(1, 99999999)
        mock_pid_from_service_name.return_value = random_pid
        ana = self.analyzer
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_TASKSCHED)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_tasksched(data=None)
        self.assertEqual(1, len(ana.CRITICAL_PROCESS_LIST))
        self.assertIn(random_pid, ana.CRITICAL_PROCESS_LIST)
        self.assertTrue(ana.MONITORED_TASKSCHED)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        self.call.assert_called()
        mock_process.assert_called_once()

    def test_handle_tasksched_timed_out(self):
        ana = self.analyzer
        self.assertFalse(ana.MONITORED_TASKSCHED)
        self.assertIsNone(ana.LASTINJECT_TIME)
        with patch("analyzer.ANALYSIS_TIMED_OUT", True):
            self.pipe_handler._handle_tasksched(data=None)
        # Should be no change to TASKSCHED or last inject time
        self.assertFalse(ana.MONITORED_TASKSCHED)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.call.assert_not_called()

    @patch("analyzer.pid_from_service_name")
    def test_handle_tasksched_already(self, mock_pid_from_service_name):
        ana = self.analyzer
        ana.MONITORED_TASKSCHED = True
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_tasksched(data=None)
        # Should be no change to last inject time
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.call.assert_not_called()
        mock_pid_from_service_name.assert_not_called()

    @patch("analyzer.pid_from_service_name")
    def test_handle_bits(self, mock_pid_from_service_name):
        random_pid1 = random.randint(1, 99999999)
        random_pid2 = random.randint(1, 99999999)
        mock_pid_from_service_name.side_effect = [random_pid1, random_pid2]
        ana = self.analyzer
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_BITS)
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_bits(data=None)
        self.assertEqual(2, len(ana.CRITICAL_PROCESS_LIST))
        self.assertTrue(ana.MONITORED_BITS)
        self.assertTrue(ana.MONITORED_DCOM)
        self.assertIsNotNone(ana.LASTINJECT_TIME)

    def test_handle_bits_already(self):
        ana = self.analyzer
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        ana.MONITORED_BITS = True
        self.pipe_handler._handle_bits(data=None)
        # Should be no change to DCOM or last inject time
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.call.assert_not_called()

    def test_handle_bits_timed_out(self):
        ana = self.analyzer
        self.assertFalse(ana.MONITORED_BITS)
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        with patch("analyzer.ANALYSIS_TIMED_OUT", True):
            self.pipe_handler._handle_bits(data=None)
        # Should be no change to DCOM, BITS, or last inject time
        self.assertFalse(ana.MONITORED_BITS)
        self.assertFalse(ana.MONITORED_DCOM)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_handle_service(self, mock_process):
        ana = self.analyzer
        # Relies on SERVICES_PID being set.
        ana.SERVICES_PID = 12345
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertFalse(ana.MONITORED_SERVICES)
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.pipe_handler._handle_service(servname=b"random-service-name")
        self.assertEqual(1, len(ana.CRITICAL_PROCESS_LIST))
        self.assertTrue(ana.MONITORED_SERVICES)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        mock_process.assert_called_once()
        self.call.assert_called_once()

    @patch("analyzer.Process")
    def test_handle_service_already(self, mock_process):
        ana = self.analyzer
        self.assertIsNone(ana.LASTINJECT_TIME)
        ana.MONITORED_SERVICES = True
        self.pipe_handler._handle_service(servname=b"any-name-can-go-here")
        # Should be no change to process list or last inject time
        self.assertEqual(0, len(ana.CRITICAL_PROCESS_LIST))
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_process.assert_not_called()
        # It still wil call "sc config"
        self.call.assert_called_once()

    @patch("analyzer.Process")
    def test_handle_service_timed_out(self, mock_process):
        ana = self.analyzer
        self.assertFalse(ana.MONITORED_SERVICES)
        self.assertIsNone(ana.LASTINJECT_TIME)
        with patch("analyzer.ANALYSIS_TIMED_OUT", True):
            self.pipe_handler._handle_service(servname="random-service-name")
        # Should be no change to MONITORED_SERVICES or last inject time
        self.assertFalse(ana.MONITORED_SERVICES)
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_process.assert_not_called()
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_handle_service_validates_service_name_via_argv_list(self, mock_process):
        ana = self.analyzer
        ana.MONITORED_SERVICES = True

        # Crafted argument-injection or remote-host payloads must not be passed to sc config.
        for bad_name in (b"svc binpath= C:\\evil.exe", b"\\\\remote\\svc", b"   "):
            with self.subTest(bad_name=bad_name):
                self.pipe_handler._handle_service(bad_name)
        self.call.assert_not_called()
        mock_process.assert_not_called()

        # Valid Windows service names containing $ or {GUID} are configured safely via argv list.
        for good_name in (b"MSSQL$SQLEXPRESS", b"{12345678-1234-1234-1234-1234567890ab}"):
            with self.subTest(good_name=good_name):
                self.call.reset_mock()
                self.pipe_handler._handle_service(good_name)
                self.call.assert_called_once()
                self.assertEqual(self.call.call_args[0][0], ["sc", "config", good_name.decode(), "type=", "own"])
                self.assertEqual(self.call.call_args[1]["timeout"], 30)

    def test_handle_loaded_keeps_notrack_pid_out_of_tracked_pids(self):
        ana = self.analyzer
        ana.process_list.add_pid(2416, track=False)
        self.pipe_handler._handle_loaded(b"2416")
        self.assertNotIn(2416, ana.process_list.pids)
        self.assertIn(2416, ana.process_list.pids_notrack)

    @patch("analyzer.Process")
    def test_handle_process_and_service_inject_skip_notrack_pid(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.process_list.add_pid(2416, track=False)
        ana.CRITICAL_PROCESS_LIST.append(2416)
        self.pipe_handler._handle_process(data=b"2416,9999")
        self.assertFalse(self.pipe_handler._inject_service_pid(2416))
        self.pipe_handler._inject_process(process_id=2416, thread_id=None, mode=0)
        self.assertNotIn(2416, ana.process_list.pids)
        self.assertIn(2416, ana.process_list.pids_notrack)
        mock_process.assert_not_called()
        self.assertEqual(0, ana.NUM_INJECTED)

    @patch("analyzer.KERNEL32")
    def test_handle_shutdown_signals_notrack_pids(self, mock_k32):
        ana = self.analyzer
        ana.files = MagicMock()
        ana.process_list.add_pid(1580, track=True)
        ana.process_list.add_pid(2416, track=False)
        mock_k32.OpenEventW.side_effect = [0x111, 0x222]

        self.pipe_handler._handle_shutdown(b"")

        opened = [c[0][2] for c in mock_k32.OpenEventW.call_args_list]
        self.assertTrue(any(name.endswith("1580") for name in opened))
        self.assertTrue(any(name.endswith("2416") for name in opened))
        self.assertEqual(mock_k32.SetEvent.call_count, 2)
        ana.files.dump_files.assert_called_once()

    @patch("analyzer.KERNEL32")
    @patch("analyzer.subprocess.run")
    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_handle_process_msiexec_ensures_msiserver_monitored(self, mock_process, mock_pid, mock_run, mock_k32):
        ana = self.analyzer
        ana.config = MagicMock(category="file", target="C:\\Temp\\dropper.exe")
        ana.files = MagicMock(files={})
        ana.files.is_protected_filename.return_value = False
        mock_pid.side_effect = [0, 2416]
        mock_run.return_value = MagicMock(returncode=0, stderr="")

        child_proc = MagicMock()
        child_proc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        child_proc.is_64bit.return_value = True
        child_proc.inject.return_value = True

        svc_proc = MagicMock()
        svc_proc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        svc_proc.inject.return_value = True

        def make_proc(*_args, **kwargs):
            return svc_proc if kwargs.get("pid") == 2416 else child_proc

        mock_process.side_effect = make_proc

        self.pipe_handler._handle_process(data=b"3100,4100")

        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args[0][0], ["net", "start", "msiserver"])
        svc_proc.inject.assert_called_once_with(
            interest=r"C:\Windows\System32\msiexec.exe",
            nosleepskip=True,
            count_process=False,
        )
        svc_proc.close.assert_called_once()
        child_proc.inject.assert_called_once_with(r"C:\Windows\System32\msiexec.exe")
        self.assertIn(2416, ana.CRITICAL_PROCESS_LIST)
        self.assertIn(2416, ana.process_list.pids_notrack)
        self.assertNotIn(2416, ana.process_list.pids)
        mock_k32.Sleep.assert_called_once_with(500)

    @patch("analyzer.KERNEL32")
    @patch("analyzer.subprocess.run")
    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_ensure_msiserver_monitored_handles_restart_new_pid_and_dedup(
        self, mock_process, mock_pid, mock_run, mock_k32
    ):
        ana = self.analyzer
        ana.config = MagicMock()
        svc_proc = MagicMock()
        svc_proc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        svc_proc.inject.return_value = True
        mock_process.return_value = svc_proc

        # Already running under 2416: injects once without shelling out to net start.
        mock_pid.return_value = 2416
        self.assertTrue(self.pipe_handler._ensure_msiserver_monitored())
        self.assertFalse(self.pipe_handler._ensure_msiserver_monitored())
        mock_run.assert_not_called()
        self.assertEqual(svc_proc.inject.call_count, 1)

        # Service idle-stopped and restarted under new PID 2888: injects new PID.
        mock_pid.return_value = 2888
        self.assertTrue(self.pipe_handler._ensure_msiserver_monitored())
        self.assertEqual(svc_proc.inject.call_count, 2)
        self.assertEqual(ana.CRITICAL_PROCESS_LIST, [2416, 2888])
        self.assertEqual(ana.process_list.pids_notrack, [2416, 2888])
        self.assertEqual(mock_k32.Sleep.call_count, 2)

    @patch("analyzer.pid_from_service_name", return_value=2416)
    @patch("analyzer.Process")
    def test_ensure_msiserver_monitored_skips_exclude_pid_and_disabled_modes(self, mock_process, _mock_pid):
        ana = self.analyzer
        self.assertFalse(self.pipe_handler._ensure_msiserver_monitored(exclude_pid=2416))

        ana.options = {"free": "1"}
        self.assertFalse(self.pipe_handler._ensure_msiserver_monitored())

        ana.options = {"kernel_analysis": "yes"}
        self.assertFalse(self.pipe_handler._ensure_msiserver_monitored())
        mock_process.assert_not_called()

    @patch("analyzer.Process")
    def test_handle_service_msiserver_triggers_dynamic_monitoring(self, _mock_process):
        ana = self.analyzer
        ana.MONITORED_SERVICES = True
        with patch.object(self.pipe_handler, "_ensure_msiserver_monitored") as mock_ensure:
            self.pipe_handler._handle_service(b"msiserver")
            mock_ensure.assert_called_once_with()

            mock_ensure.reset_mock()
            self.pipe_handler._handle_service(b"Spooler")
            mock_ensure.assert_not_called()

    @patch("analyzer.Process")
    def test_inject_process_msiexec_triggers_msiserver_monitoring(self, mock_process):
        ana = self.analyzer
        ana.files = MagicMock()
        ana.files.is_protected_filename.return_value = False
        proc = MagicMock()
        proc.pid = 3200
        proc.get_filepath.return_value = r"C:\Windows\SysWOW64\msiexec.exe"
        mock_process.return_value = proc

        with patch.object(self.pipe_handler, "_ensure_msiserver_monitored") as mock_ensure:
            self.pipe_handler._inject_process(process_id=3200, thread_id=4200, mode=0)

        mock_ensure.assert_called_once_with(exclude_pid=3200)
        proc.inject.assert_called_once_with(interest=r"C:\Windows\SysWOW64\msiexec.exe", nosleepskip=True)

    @patch("analyzer.Process")
    def test_inject_process(self, mock_process):
        random_pid = random.randint(1, 99999999)
        ana = self.analyzer
        self.assertEqual(0, len(ana.process_list.pids))
        self.assertEqual(0, len(self.pipe_handler.ignore_list["pid"]))
        self.pipe_handler._inject_process(process_id=random_pid, thread_id=None, mode=None)
        self.assertEqual(1, len(ana.process_list.pids))
        self.assertIn(random_pid, ana.process_list.pids)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        mock_process.assert_called_once()
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_inject_process_self(self, mock_process):
        """If _inject_process is called with the pid of the analyzer, do nothing."""
        random_pid = random.randint(1, 99999999)
        ana = self.analyzer
        ana.pid = random_pid
        self.assertEqual(0, len(self.pipe_handler.ignore_list["pid"]))
        self.pipe_handler._inject_process(process_id=random_pid, thread_id=None, mode=None)
        self.assertEqual(1, len(self.pipe_handler.ignore_list["pid"]))
        self.assertIn(random_pid, self.pipe_handler.ignore_list["pid"])
        # Should be no change to last inject time
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_process.assert_not_called()
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_inject_process_already(self, mock_process):
        """If _inject_process is called with a pid we are already monitoring, do nothing."""
        random_pid = random.randint(1, 99999999)
        ana = self.analyzer
        ana.process_list.pids.append(random_pid)
        self.assertEqual(0, len(self.pipe_handler.ignore_list["pid"]))
        self.pipe_handler._inject_process(process_id=random_pid, thread_id=None, mode=None)
        self.assertEqual(1, len(self.pipe_handler.ignore_list["pid"]))
        self.assertIn(random_pid, self.pipe_handler.ignore_list["pid"])
        # Should be no change to last inject time
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_process.assert_not_called()
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_inject_process_already_notrack(self, mock_process):
        """If _inject_process is called with a pid on the notrack list, move it to the track list.

        Do nothing else.
        """
        random_pid = random.randint(1, 99999999)
        ana = self.analyzer
        ana.process_list.pids_notrack.append(random_pid)
        self.assertEqual(0, len(self.pipe_handler.ignore_list["pid"]))
        self.assertEqual(0, len(ana.process_list.pids))
        self.pipe_handler._inject_process(process_id=random_pid, thread_id=None, mode=None)
        self.assertEqual(1, len(self.pipe_handler.ignore_list["pid"]))
        self.assertIn(random_pid, self.pipe_handler.ignore_list["pid"])
        self.assertIn(random_pid, ana.process_list.pids)
        self.assertEqual(0, len(ana.process_list.pids_notrack))
        self.assertEqual(1, len(ana.process_list.pids))
        # Should be no change to last inject time
        self.assertIsNone(ana.LASTINJECT_TIME)
        mock_process.assert_not_called()
        self.call.assert_not_called()

    @patch("analyzer.Process")
    def test_handle_process(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        self.assertEqual(0, ana.NUM_INJECTED)
        # TODO add a couple of mocks
        random_pid = random.randint(1, 99999999)
        random_tid = random.randint(1, 9999999)
        data = bytes(f"{random_pid},{random_tid}".encode())
        # This produces something like b"910271,1819029"
        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=data)
            self.assertEqual(1, len(analyzer.INJECT_LIST))
            self.assertIn(random_pid, analyzer.INJECT_LIST)
        self.assertIsNotNone(ana.LASTINJECT_TIME)
        mock_process.assert_called_once()
        self.assertEqual(1, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_skips_uia_surrogate_x64(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3872,4000")
            self.assertEqual(0, len(analyzer.INJECT_LIST))

        mock_proc.inject.assert_not_called()
        mock_proc.close.assert_called_once()
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.assertEqual(0, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_skips_uia_surrogate_x86(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\SysWOW64\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\SysWOW64\DllHost.exe /Processid:{60A90A2F-858D-42AF-8929-82BE9D99E8A1}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = False
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3873,4001")
            self.assertEqual(0, len(analyzer.INJECT_LIST))

        mock_proc.inject.assert_not_called()
        mock_proc.close.assert_called_once()
        self.assertEqual(0, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_skips_msaa_surrogate_x64(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3880,4007")
            self.assertEqual(0, len(analyzer.INJECT_LIST))

        mock_proc.inject.assert_not_called()
        mock_proc.close.assert_called_once()
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.assertEqual(0, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_skips_msaa_surrogate_x86(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\SysWOW64\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\SysWOW64\DllHost.exe /Processid:{53362C32-A296-4F2D-A2F8-FD984D08340B}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = False
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3881,4008")
            self.assertEqual(0, len(analyzer.INJECT_LIST))

        mock_proc.inject.assert_not_called()
        mock_proc.close.assert_called_once()
        self.assertEqual(0, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_injects_non_uia_dllhost_surrogate(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\system32\DllHost.exe /Processid:{3AD05575-8857-4850-9277-11B85BDB8E09}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3874,4002")
            self.assertEqual([3874], analyzer.INJECT_LIST)

        mock_proc.inject.assert_called_once()
        self.assertEqual(1, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_injects_spoofed_uia_surrogate_wrong_parent(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}"
        )
        mock_proc.get_parent_pid.return_value = 9999
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3875,4003")
            self.assertEqual([3875], analyzer.INJECT_LIST)

        mock_proc.inject.assert_called_once()
        self.assertEqual(1, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_handle_process_injects_spoofed_uia_surrogate_wrong_path(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"C:\Users\Public\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Users\Public\Windows\System32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3876,4004")
            self.assertEqual([3876], analyzer.INJECT_LIST)

        mock_proc.get_command_line.assert_not_called()
        mock_proc.inject.assert_called_once()

    @patch("analyzer.Process")
    def test_handle_process_protected_filename_not_recorded_in_inject_list(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"C:\Python312\python.exe"
        mock_proc.is_64bit.return_value = False
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(data=b"3877,4005")
            self.assertEqual([], analyzer.INJECT_LIST)

        mock_proc.inject.assert_not_called()
        self.assertEqual(0, ana.NUM_INJECTED)

    @patch("analyzer.Process")
    def test_inject_process_skips_uia_surrogate(self, mock_process):
        ana = self.analyzer
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_process.return_value = mock_proc

        self.pipe_handler._inject_process(process_id=3878, thread_id=4006, mode=0)
        self.assertNotIn(3878, ana.process_list.pids)
        self.assertFalse(ana.process_lock.locked())
        mock_proc.inject.assert_not_called()
        mock_proc.close.assert_called_once()

    @patch("analyzer.Process")
    def test_handle_kprocess_skips_uia_surrogate(self, mock_process):
        ana = self.analyzer
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\SysWOW64\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\SysWOW64\DllHost.exe /Processid:{60A90A2F-858D-42AF-8929-82BE9D99E8A1}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_process.return_value = mock_proc

        self.pipe_handler._handle_kprocess(data=b"3879")
        self.assertNotIn(3879, ana.process_list.pids)
        self.assertFalse(ana.process_lock.locked())
        mock_proc.close.assert_called_once()

    @patch("analyzer.Process")
    def test_handle_process_serializes_concurrent_injections_and_skips_after_loaded(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.config.category = "file"
        entered_inject = threading.Event()
        allow_finish = threading.Event()
        active_injects = 0
        max_concurrent_injects = 0
        state_lock = threading.Lock()
        inject_calls = []

        def make_proc(**kwargs):
            proc = MagicMock()
            proc.pid = kwargs.get("pid")
            proc.get_filepath.return_value = r"C:\Temp\child.exe"
            proc.is_64bit.return_value = True

            def fake_inject(interest):
                nonlocal active_injects, max_concurrent_injects
                with state_lock:
                    active_injects += 1
                    max_concurrent_injects = max(max_concurrent_injects, active_injects)
                    inject_calls.append(kwargs.get("thread_id"))
                entered_inject.set()
                allow_finish.wait(timeout=5.0)
                # Simulate InjectDllViaThread: DllMain sends LOADED:<pid> while inject() is still running.
                # This also proves process_lock is NOT held across proc.inject().
                self.pipe_handler._handle_loaded(b"4100")
                with state_lock:
                    active_injects -= 1
                return True

            proc.inject.side_effect = fake_inject
            return proc

        mock_process.side_effect = make_proc

        with patch("analyzer.INJECT_LIST", []):
            t1 = threading.Thread(target=self.pipe_handler._handle_process, args=(b"4100,5000",))
            t2 = threading.Thread(target=self.pipe_handler._handle_resume, args=(b"4100,0",))
            t1.start()
            self.assertTrue(entered_inject.wait(timeout=2.0))
            t2.start()
            # Give t2 a moment to block on the per-PID injection lock while t1 is inside inject().
            threading.Event().wait(0.05)
            self.assertEqual(max_concurrent_injects, 1)
            allow_finish.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertFalse(t1.is_alive())
            self.assertFalse(t2.is_alive())
            self.assertEqual([], analyzer.INJECT_LIST)

        self.assertEqual(max_concurrent_injects, 1)
        self.assertEqual(inject_calls, [5000])
        self.assertEqual(ana.NUM_INJECTED, 1)
        self.assertIn(4100, ana.process_list.pids)
        self.assertEqual(ana._pid_inject_locks, {})

    @patch("analyzer.Process")
    def test_handle_process_allows_sequential_reinjection_before_loaded_without_double_counting(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.config.category = "url"
        ana.config.target = "http://example.test/sample"
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"C:\Program Files\Internet Explorer\iexplore.exe"
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_process(b"4101,5001")
            # Process is still suspended (not yet LOADED) so a RunPE/RESUME notification must still re-inject.
            self.pipe_handler._handle_resume(b"4101,0")
            self.assertEqual(analyzer.INJECT_LIST, [4101])

        self.assertEqual(mock_proc.inject.call_count, 2)
        # URL target must remain the interest value on re-injection because NUM_INJECTED was not double-bumped.
        self.assertEqual(
            [c.args[0] for c in mock_proc.inject.call_args_list],
            ["http://example.test/sample", "http://example.test/sample"],
        )
        self.assertEqual(ana.NUM_INJECTED, 1)

    @patch("analyzer.Process")
    def test_handle_resume_skipped_surrogate_does_not_update_lastinject_time(self, mock_process):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.DCOMLAUNCH_PID = 700
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"
        mock_proc.get_command_line.return_value = (
            r"C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B}"
        )
        mock_proc.get_parent_pid.return_value = 700
        mock_proc.is_64bit.return_value = True
        mock_process.return_value = mock_proc

        with patch("analyzer.INJECT_LIST", []):
            self.pipe_handler._handle_resume(b"3882,0")
            self.assertEqual(analyzer.INJECT_LIST, [])

        mock_proc.inject.assert_not_called()
        self.assertIsNone(ana.LASTINJECT_TIME)

    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_handle_interop_and_wmi_concurrent_inject_dcomlaunch_once(self, mock_process, mock_pid_from_service_name):
        entered_dcom = threading.Event()
        allow_dcom = threading.Event()
        injected_pids = []

        def fake_pid_lookup(name):
            return 700 if name == "DcomLaunch" else 701

        def make_proc(**kwargs):
            pid = kwargs.get("pid")
            proc = MagicMock()
            proc.get_filepath.return_value = r"C:\Windows\System32\svchost.exe"

            def fake_inject(**_kw):
                injected_pids.append(pid)
                if pid == 700:
                    entered_dcom.set()
                    allow_dcom.wait(timeout=5.0)
                return True

            proc.inject.side_effect = fake_inject
            return proc

        mock_pid_from_service_name.side_effect = fake_pid_lookup
        mock_process.side_effect = make_proc

        t1 = threading.Thread(target=self.pipe_handler._handle_interop, args=(None,))
        t2 = threading.Thread(target=self.pipe_handler._handle_wmi, args=(None,))
        t1.start()
        self.assertTrue(entered_dcom.wait(timeout=2.0))
        t2.start()
        threading.Event().wait(0.05)
        allow_dcom.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        self.assertEqual(injected_pids.count(700), 1)
        self.assertEqual(injected_pids.count(701), 1)

    @patch("analyzer.Process")
    def test_handle_service_concurrent_injects_services_once(self, mock_process):
        ana = self.analyzer
        ana.SERVICES_PID = 512
        entered = threading.Event()
        allow = threading.Event()
        injected = []

        def make_proc(**kwargs):
            proc = MagicMock()
            proc.get_filepath.return_value = r"C:\Windows\System32\services.exe"

            def fake_inject(**_kw):
                injected.append(kwargs.get("pid"))
                entered.set()
                allow.wait(timeout=5.0)
                return True

            proc.inject.side_effect = fake_inject
            return proc

        mock_process.side_effect = make_proc

        t1 = threading.Thread(target=self.pipe_handler._handle_service, args=(b"svcA",))
        t2 = threading.Thread(target=self.pipe_handler._handle_service, args=(b"svcB",))
        t1.start()
        self.assertTrue(entered.wait(timeout=2.0))
        t2.start()
        threading.Event().wait(0.05)
        allow.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        self.assertEqual(injected, [512])
        self.assertTrue(ana.MONITORED_SERVICES)

    @patch("analyzer.Process")
    def test_inject_process_releases_lock_and_closes_on_exception(self, mock_process):
        mock_proc = MagicMock()
        mock_proc.get_filepath.side_effect = RuntimeError("query boom")
        mock_process.return_value = mock_proc

        with self.assertRaises(RuntimeError):
            self.pipe_handler._inject_process(process_id=4102, thread_id=5002, mode=0)

        self.assertFalse(self.analyzer.process_lock.locked())
        self.assertEqual(self.analyzer._pid_inject_locks, {})
        mock_proc.close.assert_called_once()

    @patch("analyzer.subprocess.STARTUPINFO", create=True)
    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_handle_tasksched_releases_service_lock_before_subprocess_and_inject(
        self, mock_process, mock_pid_from_service_name, _mock_si
    ):
        ana = self.analyzer
        ana.SERVICES_PID = 512
        mock_pid_from_service_name.return_value = 910
        lock_states = []
        entered_net_start = threading.Event()
        allow_net_start = threading.Event()
        service_done = threading.Event()

        def fake_call(cmd, **_kwargs):
            lock_states.append(("call", ana.service_lock.locked()))
            if cmd == "net start schedule":
                entered_net_start.set()
                self.assertTrue(allow_net_start.wait(timeout=5.0))
            return 0

        def make_proc(**kwargs):
            proc = MagicMock()
            proc.get_filepath.return_value = r"C:\Windows\System32\svchost.exe"

            def fake_inject(**_kw):
                lock_states.append(("inject", kwargs.get("pid"), ana.service_lock.locked()))
                return True

            proc.inject.side_effect = fake_inject
            return proc

        self.call.side_effect = fake_call
        mock_process.side_effect = make_proc

        def run_service_handler():
            self.pipe_handler._handle_service(b"schedule")
            service_done.set()

        t_sched = threading.Thread(target=self.pipe_handler._handle_tasksched, args=(None,))
        t_sched.start()
        self.assertTrue(entered_net_start.wait(timeout=2.0))

        # Re-entrant SERVICE notification during `net start schedule` must not deadlock on service_lock.
        t_svc = threading.Thread(target=run_service_handler)
        t_svc.start()
        self.assertTrue(service_done.wait(timeout=2.0), "_handle_service deadlocked waiting for service_lock")
        t_svc.join(timeout=2.0)

        allow_net_start.set()
        t_sched.join(timeout=5.0)
        self.assertFalse(t_sched.is_alive())
        self.assertTrue(ana.MONITORED_TASKSCHED)
        self.assertTrue(ana.MONITORED_SERVICES)
        self.assertTrue(all(not locked for *_, locked in lock_states))

    @patch("analyzer.subprocess.STARTUPINFO", create=True)
    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_handle_bits_releases_service_lock_before_subprocess_and_inject(
        self, mock_process, mock_pid_from_service_name, _mock_si
    ):
        ana = self.analyzer
        ana.SERVICES_PID = 513
        mock_pid_from_service_name.side_effect = [700, 920]
        lock_states = []
        entered_net_start = threading.Event()
        allow_net_start = threading.Event()
        service_done = threading.Event()

        def fake_call(cmd, **_kwargs):
            lock_states.append(("call", ana.service_lock.locked()))
            if cmd == "net start BITS":
                entered_net_start.set()
                self.assertTrue(allow_net_start.wait(timeout=5.0))
            return 0

        def make_proc(**kwargs):
            proc = MagicMock()
            proc.get_filepath.return_value = r"C:\Windows\System32\svchost.exe"

            def fake_inject(**_kw):
                lock_states.append(("inject", kwargs.get("pid"), ana.service_lock.locked()))
                return True

            proc.inject.side_effect = fake_inject
            return proc

        self.call.side_effect = fake_call
        mock_process.side_effect = make_proc

        def run_service_handler():
            self.pipe_handler._handle_service(b"BITS")
            service_done.set()

        t_bits = threading.Thread(target=self.pipe_handler._handle_bits, args=(None,))
        t_bits.start()
        self.assertTrue(entered_net_start.wait(timeout=2.0))

        t_svc = threading.Thread(target=run_service_handler)
        t_svc.start()
        self.assertTrue(service_done.wait(timeout=2.0), "_handle_service deadlocked waiting for service_lock")
        t_svc.join(timeout=2.0)

        allow_net_start.set()
        t_bits.join(timeout=5.0)
        self.assertFalse(t_bits.is_alive())
        self.assertTrue(ana.MONITORED_BITS)
        self.assertTrue(ana.MONITORED_DCOM)
        self.assertTrue(ana.MONITORED_SERVICES)
        self.assertTrue(all(not locked for *_, locked in lock_states))

    @patch("analyzer.subprocess.STARTUPINFO", create=True)
    @patch("analyzer.get_explorer_pid", return_value=801)
    @patch("analyzer.pid_from_service_name")
    @patch("analyzer.Process")
    def test_shell_and_service_handlers_skip_already_tracked_pids_and_dedupe_critical_list(
        self, mock_process, mock_pid_from_service_name, _mock_explorer, _mock_si
    ):
        ana = self.analyzer
        ana.SERVICES_PID = 805
        ana.process_list.pids.extend([801, 802, 803, 804, 805, 806])
        ana.CRITICAL_PROCESS_LIST.append(805)
        mock_pid_from_service_name.side_effect = [802, 803, 804, 806]

        self.pipe_handler._handle_shell(None)
        self.pipe_handler._handle_interop(None)
        self.pipe_handler._handle_wmi(None)
        self.pipe_handler._handle_tasksched(None)
        self.pipe_handler._handle_bits(None)
        self.pipe_handler._handle_service(b"MySvc")

        mock_process.assert_not_called()
        self.assertIsNone(ana.LASTINJECT_TIME)
        self.assertEqual(sorted(ana.CRITICAL_PROCESS_LIST), [801, 802, 803, 804, 805, 806])

    @patch("analyzer.get_explorer_pid", return_value=4300)
    @patch("analyzer.Process")
    def test_handle_shell_serializes_with_handle_process_via_pid_inject_lock(self, mock_process, _mock_explorer):
        ana = self.analyzer
        ana.config = MagicMock()
        ana.config.category = "file"
        entered_inject = threading.Event()
        allow_finish = threading.Event()
        active_injects = 0
        max_concurrent_injects = 0
        state_lock = threading.Lock()
        inject_count = 0

        def make_proc(**kwargs):
            proc = MagicMock()
            proc.pid = kwargs.get("pid")
            proc.get_filepath.return_value = r"C:\Windows\explorer.exe"
            proc.is_64bit.return_value = True

            def fake_inject(*_args, **_kw):
                nonlocal active_injects, max_concurrent_injects, inject_count
                with state_lock:
                    active_injects += 1
                    inject_count += 1
                    max_concurrent_injects = max(max_concurrent_injects, active_injects)
                entered_inject.set()
                allow_finish.wait(timeout=5.0)
                self.pipe_handler._handle_loaded(b"4300")
                with state_lock:
                    active_injects -= 1
                return True

            proc.inject.side_effect = fake_inject
            return proc

        mock_process.side_effect = make_proc

        with patch("analyzer.INJECT_LIST", []):
            t1 = threading.Thread(target=self.pipe_handler._handle_process, args=(b"4300,5100",))
            t2 = threading.Thread(target=self.pipe_handler._handle_shell, args=(None,))
            t1.start()
            self.assertTrue(entered_inject.wait(timeout=2.0))
            t2.start()
            threading.Event().wait(0.05)
            self.assertEqual(max_concurrent_injects, 1)
            allow_finish.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

        self.assertEqual(max_concurrent_injects, 1)
        self.assertEqual(inject_count, 1)
        self.assertEqual(ana.CRITICAL_PROCESS_LIST, [4300])
        self.assertEqual(ana._pid_inject_locks, {})

    @patch("analyzer.get_explorer_pid", return_value=4301)
    @patch("analyzer.Process")
    def test_inject_service_pid_releases_locks_before_sleep(self, mock_process, _mock_explorer):
        ana = self.analyzer
        mock_proc = MagicMock()
        mock_proc.get_filepath.return_value = r"C:\Windows\explorer.exe"
        mock_process.return_value = mock_proc
        sleep_checks = []

        def check_sleep(ms):
            sleep_checks.append((ms, ana.service_lock.locked(), ana.process_lock.locked(), dict(ana._pid_inject_locks)))

        with patch("analyzer.KERNEL32.Sleep", side_effect=check_sleep):
            self.pipe_handler._handle_shell(None)

        self.assertEqual(sleep_checks, [(2000, False, False, {})])


class TestUiaSurrogateHelpers(unittest.TestCase):
    def test_is_windows_dllhost_path(self):
        with patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}, clear=False):
            self.assertTrue(analyzer.is_windows_dllhost_path(r"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"))
            self.assertTrue(analyzer.is_windows_dllhost_path(r"\Device\HarddiskVolume3\Windows\SysWOW64\DllHost.exe"))
            self.assertTrue(analyzer.is_windows_dllhost_path(r"C:\Windows\System32\DllHost.exe"))
            self.assertTrue(analyzer.is_windows_dllhost_path(r"C:\Windows\SysWOW64\dllhost.exe"))
            self.assertTrue(analyzer.is_windows_dllhost_path(r"\\?\C:\Windows\System32\DllHost.exe"))
            self.assertTrue(analyzer.is_windows_dllhost_path(br"\Device\HarddiskVolume2\Windows\System32\dllhost.exe"))
            self.assertFalse(analyzer.is_windows_dllhost_path(r"C:\Users\Public\Windows\System32\dllhost.exe"))
            self.assertFalse(analyzer.is_windows_dllhost_path(r"\Device\HarddiskVolume2\Temp\Windows\System32\dllhost.exe"))
            self.assertFalse(analyzer.is_windows_dllhost_path(r"C:\Windows\System32\svchost.exe"))
            self.assertFalse(analyzer.is_windows_dllhost_path(""))
            self.assertFalse(analyzer.is_windows_dllhost_path(None))

    def test_is_uia_surrogate_command_line(self):
        self.assertTrue(
            analyzer.is_uia_surrogate_command_line(
                r"C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D}"
            )
        )
        self.assertTrue(
            analyzer.is_uia_surrogate_command_line(
                r'"C:\Windows\SysWOW64\DllHost.exe" -processid:{60a90a2f-858d-42af-8929-82be9d99e8a1} '
            )
        )
        self.assertTrue(
            analyzer.is_uia_surrogate_command_line(
                r"C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B}"
            )
        )
        self.assertTrue(
            analyzer.is_uia_surrogate_command_line(
                r'"C:\Windows\SysWOW64\DllHost.exe" -processid:{53362c32-a296-4f2d-a2f8-fd984d08340b} '
            )
        )
        self.assertFalse(
            analyzer.is_uia_surrogate_command_line(
                r"C:\Windows\system32\DllHost.exe /Processid:{3AD05575-8857-4850-9277-11B85BDB8E09}"
            )
        )
        self.assertFalse(
            analyzer.is_uia_surrogate_command_line(
                r"C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} /extra"
            )
        )
        self.assertFalse(
            analyzer.is_uia_surrogate_command_line(
                r"C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B} /extra"
            )
        )
        self.assertFalse(analyzer.is_uia_surrogate_command_line(r"C:\Windows\system32\DllHost.exe"))
        self.assertFalse(analyzer.is_uia_surrogate_command_line(""))
        self.assertFalse(analyzer.is_uia_surrogate_command_line(None))


class TestAnalyzerEnforceTimeoutPackageFailure(unittest.TestCase):
    def setUp(self):
        for var in ("MONITOR_DLL", "MONITOR_DLL_64", "LOADER32", "LOADER64"):
            p = patch(f"analyzer.{var}", None)
            p.start()
            self.addCleanup(p.stop)

    def _make_analyzer(self, enforce_timeout: bool, start_exc: Exception):
        ana = analyzer.Analyzer()
        ana.config = MagicMock()
        ana.config.category = "file"
        ana.config.enforce_timeout = enforce_timeout
        ana.options = {}
        ana.target = "C:\\Users\\Bruno\\Desktop\\sample.exe"

        pkg = MagicMock()
        pkg.options = {}
        pkg.move_curdir.side_effect = lambda t: t
        pkg.configure.side_effect = NotImplementedError()
        pkg.configure_from_data.side_effect = ModuleNotFoundError()
        pkg.start.side_effect = start_exc
        ana.choose_package = MagicMock(return_value=("exe", pkg))
        ana.analysis_loop = MagicMock()
        return ana

    @patch("analyzer.subprocess.STARTUPINFO", create=True)
    @patch("analyzer.subprocess.call")
    @patch("analyzer.pkgutil.iter_modules", return_value=[])
    @patch("analyzer.os.path.exists", return_value=False)
    @patch("analyzer.copy")
    @patch("analyzer.SHELL32")
    def test_package_error_with_enforce_timeout_continues_to_analysis_loop(
        self, _mock_shell32, _mock_copy, _mock_exists, _mock_iter, _mock_call, _mock_si
    ):
        from lib.common.exceptions import CuckooPackageError

        ana = self._make_analyzer(
            enforce_timeout=True,
            start_exc=CuckooPackageError("Unable to execute the initial process, analysis aborted"),
        )
        self.assertTrue(ana.run())
        self.assertFalse(ana.pid_check)
        ana.analysis_loop.assert_called_once()

    @patch("analyzer.subprocess.STARTUPINFO", create=True)
    @patch("analyzer.subprocess.call")
    @patch("analyzer.pkgutil.iter_modules", return_value=[])
    @patch("analyzer.os.path.exists", return_value=False)
    @patch("analyzer.copy")
    @patch("analyzer.SHELL32")
    def test_package_error_without_enforce_timeout_raises_cuckoo_error(
        self, _mock_shell32, _mock_copy, _mock_exists, _mock_iter, _mock_call, _mock_si
    ):
        from lib.common.exceptions import CuckooError, CuckooPackageError

        ana = self._make_analyzer(
            enforce_timeout=False,
            start_exc=CuckooPackageError("Unable to execute the initial process, analysis aborted"),
        )
        with self.assertRaises(CuckooError):
            ana.run()
        ana.analysis_loop.assert_not_called()
