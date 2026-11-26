import pytest
import os
import hashlib
import tempfile

# Ideally, this function would be imported from your application code
def check_completion_logic(config):
    complete_folder = hashlib.md5(f"cape-{config.id}".encode()).hexdigest()
    complete_analysis_patterns = [os.path.join(os.environ["TMP"], complete_folder)]
    if "SystemRoot" in os.environ:
        complete_analysis_patterns.append(os.path.join(os.environ["SystemRoot"], "Temp", complete_folder))

    return any(os.path.isdir(path) for path in complete_analysis_patterns)

class MockConfig:
    id = 123

@pytest.fixture
def mock_env(monkeypatch):
    """Pytest fixture to mock environment and create temp dirs."""
    with tempfile.TemporaryDirectory() as tmp_dir, tempfile.TemporaryDirectory() as sysroot_dir:
        monkeypatch.setenv("TMP", tmp_dir)
        monkeypatch.setenv("SystemRoot", sysroot_dir)
        os.makedirs(os.path.join(sysroot_dir, "Temp"), exist_ok=True)
        yield

def test_completion_folder_in_tmp(mock_env):
    config = MockConfig()
    complete_folder = hashlib.md5(f"cape-{config.id}".encode()).hexdigest()
    path = os.path.join(os.environ["TMP"], complete_folder)
    os.makedirs(path)

    assert check_completion_logic(config) is True

    os.rmdir(path)
    assert check_completion_logic(config) is False


def test_completion_folder_in_systemroot(mock_env):
    config = MockConfig()
    complete_folder = hashlib.md5(f"cape-{config.id}".encode()).hexdigest()
    path = os.path.join(os.environ["SystemRoot"], "Temp", complete_folder)
    os.makedirs(path)

    assert check_completion_logic(config) is True

    os.rmdir(path)
    assert check_completion_logic(config) is False


def test_error_elevation_required():
    from analyzer.windows.lib.common.errors import get_error_string

    err_740 = get_error_string(740)
    assert "ERROR_ELEVATION_REQUIRED" in err_740
    assert "elevation" in err_740.lower()

    err_1223 = get_error_string(1223)
    assert "ERROR_CANCELLED" in err_1223


@pytest.fixture
def mock_archive_package(monkeypatch):
    import importlib.util
    import sys
    import types
    from unittest.mock import MagicMock

    mock_lib_common = types.ModuleType("lib.common")
    monkeypatch.setitem(sys.modules, "lib.common", mock_lib_common)

    mock_constants = types.ModuleType("lib.common.constants")
    for opt in [
        "OPT_APPDATA",
        "OPT_ARGUMENTS",
        "OPT_CURDIR",
        "OPT_DLLLOADER",
        "OPT_EXTRACTOR",
        "OPT_FILE",
        "OPT_FREE",
        "OPT_FUNCTION",
        "OPT_JSON_CONFIG",
        "OPT_MULTI_PASSWORD",
        "OPT_PASSWORD",
        "OPT_RECURSION_DEPTH",
        "OPT_MAX_EXECUTABLES",
    ]:
        setattr(mock_constants, opt, opt)
    mock_constants.ARCHIVE_OPTIONS = (
        mock_constants.OPT_FILE,
        mock_constants.OPT_PASSWORD,
        mock_constants.OPT_RECURSION_DEPTH,
        mock_constants.OPT_MAX_EXECUTABLES,
        mock_constants.OPT_EXTRACTOR,
    )
    mock_constants.DLL_OPTIONS = (
        mock_constants.OPT_ARGUMENTS,
        mock_constants.OPT_DLLLOADER,
        mock_constants.OPT_FUNCTION,
    )
    monkeypatch.setitem(sys.modules, "lib.common.constants", mock_constants)

    mock_exceptions = types.ModuleType("lib.common.exceptions")

    class CuckooPackageError(Exception):
        pass

    mock_exceptions.CuckooPackageError = CuckooPackageError
    monkeypatch.setitem(sys.modules, "lib.common.exceptions", mock_exceptions)

    mock_hashing = types.ModuleType("lib.common.hashing")
    mock_hashing.hash_file = lambda fn, p: "deadbeef"
    monkeypatch.setitem(sys.modules, "lib.common.hashing", mock_hashing)

    mock_results = types.ModuleType("lib.common.results")
    mock_results.upload_to_host = MagicMock()
    monkeypatch.setitem(sys.modules, "lib.common.results", mock_results)

    mock_abstracts = types.ModuleType("lib.common.abstracts")

    class MockPackage:
        def __init__(self, options=None, config=None):
            self.options = options or {}
            self.config = config

        def execute(self, path, args, interest):
            if "execute_error" in self.options:
                raise self.options["execute_error"]
            if self.options.get("OPT_FREE", False):
                return None
            return 1234

    mock_abstracts.Package = MockPackage
    monkeypatch.setitem(sys.modules, "lib.common.abstracts", mock_abstracts)

    zip_utils_spec = importlib.util.spec_from_file_location(
        "lib.common.zip_utils",
        os.path.join(os.path.dirname(__file__), "../analyzer/windows/lib/common/zip_utils.py"),
    )
    real_zip_utils = importlib.util.module_from_spec(zip_utils_spec)
    zip_utils_spec.loader.exec_module(real_zip_utils)
    monkeypatch.setitem(sys.modules, "lib.common.zip_utils", real_zip_utils)

    mock_lib_core = types.ModuleType("lib.core")
    monkeypatch.setitem(sys.modules, "lib.core", mock_lib_core)
    compound_spec = importlib.util.spec_from_file_location(
        "lib.core.compound",
        os.path.join(os.path.dirname(__file__), "../analyzer/windows/lib/core/compound.py"),
    )
    real_compound = importlib.util.module_from_spec(compound_spec)
    compound_spec.loader.exec_module(real_compound)
    monkeypatch.setitem(sys.modules, "lib.core.compound", real_compound)

    mock_modules_packages = types.ModuleType("modules.packages")
    mock_modules_packages_dll = types.ModuleType("modules.packages.dll")
    mock_modules_packages_dll.DLL_OPTIONS = mock_constants.DLL_OPTIONS
    monkeypatch.setitem(sys.modules, "modules.packages", mock_modules_packages)
    monkeypatch.setitem(sys.modules, "modules.packages.dll", mock_modules_packages_dll)

    spec = importlib.util.spec_from_file_location(
        "archive",
        os.path.join(os.path.dirname(__file__), "../analyzer/windows/modules/packages/archive.py"),
    )
    archive_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(archive_mod)
    archive_mod._module = archive_mod
    return archive_mod.Archive, CuckooPackageError


def test_archive_multi_file_partial_failure(mock_archive_package):
    Archive, CuckooPackageError = mock_archive_package
    from unittest.mock import MagicMock

    archive_pkg = Archive(options={}, config=MagicMock())

    def mock_execute(root, name, path):
        if name == "failing.exe":
            raise CuckooPackageError("elevation required")
        return [1234]

    archive_pkg.execute_interesting_file = mock_execute
    pids = archive_pkg.execute_files("C:\\extracted", ["failing.exe", "working.exe"])
    assert pids == [1234]


def test_archive_all_files_fail(mock_archive_package):
    Archive, CuckooPackageError = mock_archive_package
    from unittest.mock import MagicMock

    archive_pkg = Archive(options={}, config=MagicMock())

    def mock_execute(root, name, path):
        raise CuckooPackageError("failed execution")

    archive_pkg.execute_interesting_file = mock_execute

    with pytest.raises(CuckooPackageError, match="failed execution"):
        archive_pkg.execute_files("C:\\extracted", ["failing1.exe", "failing2.exe"])


def test_archive_free_mode_success_is_not_an_execution_failure(mock_archive_package):
    Archive, _ = mock_archive_package
    from unittest.mock import MagicMock

    archive_pkg = Archive(options={"OPT_FREE": "yes"}, config=MagicMock())
    archive_pkg.execute_interesting_file = lambda root, name, path: archive_pkg.execute(path, "", path)

    assert archive_pkg.execute_files("C:\\extracted", ["working.exe"]) == []


def test_archive_free_mode_launch_failure_is_still_an_error(mock_archive_package):
    Archive, CuckooPackageError = mock_archive_package
    from unittest.mock import MagicMock

    archive_pkg = Archive(
        options={"OPT_FREE": "yes", "execute_error": CuckooPackageError("failed execution")},
        config=MagicMock(),
    )
    archive_pkg.execute_interesting_file = lambda root, name, path: archive_pkg.execute(path, "", path)

    with pytest.raises(CuckooPackageError, match="failed execution"):
        archive_pkg.execute_files("C:\\extracted", ["failing.exe"])


def test_windows_archive_encrypted_headers_extracted_before_discovery(mock_archive_package, tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    Archive, _ = mock_archive_package
    monkeypatch.chdir(tmp_path)
    archive_pkg = Archive(options={"OPT_PASSWORD": ""}, config=MagicMock())
    archive_pkg.get_path_app_in_path = MagicMock(return_value="C:\\Program Files\\7-Zip\\7z.exe")

    def fake_extract(seven_zip_path, path, root, password, try_multiple):
        assert password == "infected"
        target = os.path.join(root, "payload.exe")
        with open(target, "wb") as f:
            f.write(b"MZ\x90\x00")

    monkeypatch.setitem(Archive.start.__globals__, "extract_archive", fake_extract)
    upload_mock = MagicMock()
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", upload_mock)
    archive_pkg.execute_files = MagicMock(return_value=[4242])

    pids = archive_pkg.start(str(tmp_path / "sample.7z"))
    assert pids == [4242]
    upload_mock.assert_called_once()
    archive_pkg.execute_files.assert_called_once()


def test_windows_archive_winrar_fallback_on_seven_zip_failure(mock_archive_package, tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    Archive, CuckooPackageError = mock_archive_package
    monkeypatch.chdir(tmp_path)
    winrar_bin = tmp_path / "WinRAR.exe"
    winrar_bin.write_bytes(b"MZ")
    archive_pkg = Archive(options={}, config=MagicMock())

    def fake_get_path(app):
        if app == "7z.exe":
            return "C:\\7z.exe"
        if app == "WinRAR.exe":
            return str(winrar_bin)
        raise CuckooPackageError(f"Missing {app}")

    archive_pkg.get_path_app_in_path = MagicMock(side_effect=fake_get_path)
    monkeypatch.setitem(
        Archive.start.__globals__, "extract_archive", MagicMock(side_effect=CuckooPackageError("7z failed"))
    )

    def fake_winrar(winrar, root, path, password="infected", try_multiple=False):
        target = os.path.join(root, "payload.exe")
        with open(target, "wb") as f:
            f.write(b"MZ\x90\x00")
        return ["payload.exe"]

    monkeypatch.setitem(Archive.start.__globals__, "winrar_extractor", fake_winrar)
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", MagicMock())
    archive_pkg.execute_files = MagicMock(return_value=[1111])

    pids = archive_pkg.start(str(tmp_path / "sample.iso"))
    assert pids == [1111]


def test_windows_archive_wrong_password_reraises_immediately(mock_archive_package, tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    Archive, CuckooPackageError = mock_archive_package
    monkeypatch.chdir(tmp_path)
    archive_pkg = Archive(options={"OPT_PASSWORD": "bad"}, config=MagicMock())
    archive_pkg.get_path_app_in_path = MagicMock(return_value="C:\\7z.exe")
    monkeypatch.setitem(
        Archive.start.__globals__,
        "extract_archive",
        MagicMock(side_effect=CuckooPackageError("Wrong password(s) provided")),
    )
    winrar_mock = MagicMock()
    monkeypatch.setitem(Archive.start.__globals__, "winrar_extractor", winrar_mock)

    with pytest.raises(CuckooPackageError, match="Wrong password"):
        archive_pkg.start(str(tmp_path / "protected.zip"))
    winrar_mock.assert_not_called()


def test_windows_archive_recursion_strips_filepath_and_cleans_nested(mock_archive_package, tmp_path, monkeypatch):
    from pathlib import Path
    import subprocess
    from unittest.mock import MagicMock

    Archive, CuckooPackageError = mock_archive_package
    monkeypatch.chdir(tmp_path)
    archive_pkg = Archive(options={"OPT_RECURSION_DEPTH": 1}, config=MagicMock())
    archive_pkg.get_path_app_in_path = MagicMock(side_effect=lambda a: f"C:\\{a}")

    def fake_extract(seven_zip_path, path, root, password, try_multiple):
        if Path(path).name == "bad_nested.bin":
            raise CuckooPackageError("not an archive")
        with open(os.path.join(root, "0"), "wb") as f:
            f.write(b"text")
        with open(os.path.join(root, "readme.txt"), "wb") as f:
            f.write(b"plain")
        with open(os.path.join(root, "bad_nested.bin"), "wb") as f:
            f.write(b"nested")

    monkeypatch.setitem(Archive.start.__globals__, "extract_archive", fake_extract)
    upload_mock = MagicMock()
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", upload_mock)
    archive_pkg.execute_files = MagicMock(return_value=[2222])

    def fake_subprocess_run(cmd, **kwargs):
        assert kwargs.get("errors") == "replace"
        res = MagicMock()
        target = cmd[-1]
        if target.endswith("bad_nested.bin"):
            res.stdout = f"{target}: RAR Archive data\n"
        else:
            res.stdout = f"{target}: plain text\n"
        return res

    monkeypatch.setattr(subprocess, "run", fake_subprocess_run)
    pids = archive_pkg.start(str(tmp_path / "top_archive.zip"))
    assert pids == [2222]
    root_dir = Path(os.path.join("C:\\", "top_archive.zip"))
    assert list(root_dir.glob("nested-*")) == []


def test_windows_archive_skips_external_symlinks(mock_archive_package, tmp_path, monkeypatch):
    from pathlib import Path
    from unittest.mock import MagicMock

    Archive, _ = mock_archive_package
    monkeypatch.chdir(tmp_path)
    outside = tmp_path / "outside.exe"
    outside.write_bytes(b"MZ\x90\x00")
    archive_pkg = Archive(options={}, config=MagicMock())
    archive_pkg.get_path_app_in_path = MagicMock(return_value="C:\\7z.exe")

    def fake_extract(seven_zip_path, path, root, password, try_multiple):
        Path(root, "safe.exe").write_bytes(b"MZ\x90\x00")
        Path(root, "escape.exe").symlink_to(outside)

    monkeypatch.setitem(Archive.start.__globals__, "extract_archive", fake_extract)
    upload_mock = MagicMock()
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", upload_mock)
    archive_pkg.execute_files = MagicMock(return_value=[3333])

    pids = archive_pkg.start(str(tmp_path / "sample.zip"))
    assert pids == [3333]
    assert upload_mock.call_args.args[1] == ["safe.exe"]


@pytest.fixture
def windows_abstracts_mod(monkeypatch):
    import importlib.util
    import sys
    import types
    from unittest.mock import MagicMock

    for name in [
        "lib",
        "lib.api",
        "lib.api.process",
        "lib.common",
        "lib.common.common",
        "lib.common.constants",
        "lib.common.exceptions",
        "lib.common.parse_pe",
        "lib.core",
        "lib.core.compound",
    ]:
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))

    sys.modules["lib.api.process"].Process = MagicMock()
    sys.modules["lib.common.common"].check_file_extension = lambda p, ext: p
    sys.modules["lib.common.common"].disable_wow64_redirection = lambda fn: fn
    for opt in [
        "OPT_ARGUMENTS",
        "OPT_CURDIR",
        "OPT_DLLLOADER",
        "OPT_FREE",
        "OPT_FUNCTION",
        "OPT_KERNEL_ANALYSIS",
    ]:
        setattr(sys.modules["lib.common.constants"], opt, opt)

    class CuckooPackageError(Exception):
        pass

    sys.modules["lib.common.exceptions"].CuckooPackageError = CuckooPackageError
    sys.modules["lib.common.parse_pe"].choose_dll_export = lambda p: None
    sys.modules["lib.common.parse_pe"].is_pe_image = lambda p: False
    sys.modules["lib.core.compound"].create_custom_folders = MagicMock()

    spec = importlib.util.spec_from_file_location(
        "windows_abstracts",
        os.path.join(os.path.dirname(__file__), "../analyzer/windows/lib/common/abstracts.py"),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_windows_abstracts_execute_interesting_file_containment(windows_abstracts_mod, tmp_path):
    from unittest.mock import MagicMock

    root = tmp_path / "extracted"
    root.mkdir()
    outside = tmp_path / "outside.exe"
    outside.write_bytes(b"MZ\x90\x00")
    target = root / "escape.exe"
    target.symlink_to(outside)

    pkg = windows_abstracts_mod.Package(options={})
    pkg.execute = MagicMock()
    with pytest.raises(windows_abstracts_mod.CuckooPackageError, match="outside the extraction directory"):
        pkg.execute_interesting_file(str(root), target.name, str(target))
    pkg.execute.assert_not_called()


def test_windows_abstracts_dllregisterserver_no_unbound_local(windows_abstracts_mod, tmp_path):
    from unittest.mock import MagicMock

    root = tmp_path / "extracted"
    root.mkdir()
    dll = root / "sample.dll"
    dll.write_bytes(b"MZ\x90\x00")

    windows_abstracts_mod.choose_dll_export = lambda p: "DllRegisterServer"
    pkg = windows_abstracts_mod.Package(options={"OPT_ARGUMENTS": "/s"})
    pkg.get_path = MagicMock(return_value="C:\\Windows\\System32\\regsvr32.exe")
    pkg.execute = MagicMock(return_value=9999)

    pid = pkg.execute_interesting_file(str(root), dll.name, str(dll))
    assert pid == 9999
    pkg.execute.assert_called_once_with("C:\\Windows\\System32\\regsvr32.exe", f'/s "{dll}"', str(dll))


def test_windows_abstracts_execute_interesting_file_sets_subfolder_curdir(windows_abstracts_mod, tmp_path):
    from unittest.mock import MagicMock

    root = tmp_path / "extracted"
    sub = root / "nested"
    sub.mkdir(parents=True)
    bat = sub / "run.bat"
    bat.write_text("@echo off\n")

    pkg = windows_abstracts_mod.Package(options={})
    pkg.get_path = MagicMock(return_value="C:\\Windows\\System32\\cmd.exe")
    observed_curdir = []

    def fake_execute(path, args, interest):
        observed_curdir.append(pkg.options.get("OPT_CURDIR"))
        return 1234

    pkg.execute = fake_execute
    pid = pkg.execute_interesting_file(str(root), bat.name, str(bat))
    assert pid == 1234
    assert observed_curdir == [str(sub)]
    assert "OPT_CURDIR" not in pkg.options


@pytest.mark.parametrize(
    "filename,expected_kind",
    [
        ("Technical Drawing & Rev2.bat", "start"),
        ("Technical Drawing & Rev2.js", "wscript"),
        ("Technical Drawing & Rev2.xyz", "start"),
    ],
)
def test_windows_abstracts_execute_interesting_file_cmd_quoting(windows_abstracts_mod, tmp_path, filename, expected_kind):
    from unittest.mock import MagicMock

    root = tmp_path / "extracted"
    sub = root / "Docs & Specs"
    sub.mkdir(parents=True)
    sample = sub / filename
    sample.write_text("echo test\n")

    pkg = windows_abstracts_mod.Package(options={})
    cmd_exe = "C:\\Windows\\System32\\cmd.exe"
    wscript_exe = "C:\\Windows\\System32\\wscript.exe"
    pkg.get_path = MagicMock(return_value=cmd_exe)
    pkg.get_path_app_in_path = MagicMock(return_value=wscript_exe)
    pkg.execute = MagicMock(return_value=4321)

    pid = pkg.execute_interesting_file(str(root), sample.name, str(sample))
    assert pid == 4321
    if expected_kind == "wscript":
        expected_args = f'/c "cd /d "{sub}" && "{wscript_exe}" "{sample}""'
    else:
        expected_args = f'/c "cd /d "{sub}" && start /wait "" "{sample}""'
    pkg.execute.assert_called_once_with(cmd_exe, expected_args, str(sample))


def test_windows_zip_utils_extract_archive_and_upload_containment(monkeypatch, tmp_path):
    import importlib.util
    import sys
    import types
    from unittest.mock import MagicMock

    for name in [
        "lib",
        "lib.common",
        "lib.common.constants",
        "lib.common.exceptions",
        "lib.common.hashing",
        "lib.common.results",
    ]:
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))

    sys.modules["lib.common.constants"].OPT_MULTI_PASSWORD = "enable_multi_password"

    class CuckooPackageError(Exception):
        pass

    sys.modules["lib.common.exceptions"].CuckooPackageError = CuckooPackageError
    sys.modules["lib.common.hashing"].hash_file = lambda fn, p: "deadbeef"
    upload_mock = MagicMock()
    sys.modules["lib.common.results"].upload_to_host = upload_mock

    spec = importlib.util.spec_from_file_location(
        "windows_zip_utils",
        os.path.join(os.path.dirname(__file__), "../analyzer/windows/lib/common/zip_utils.py"),
    )
    zip_utils = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(zip_utils)

    extract_dir = tmp_path / "extract"
    extract_dir.mkdir()
    preexisting = extract_dir / "keep.txt"
    preexisting.write_text("keep")

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        res = MagicMock()
        if "-pbad" in cmd:
            (extract_dir / "partial.bin").write_bytes(b"corrupt")
            res.returncode = 2
            res.stderr = b""
            res.stdout = b"ERROR: Wrong password\n"
        else:
            assert not (extract_dir / "partial.bin").exists()
            (extract_dir / "good.exe").write_bytes(b"MZ")
            res.returncode = 0
            res.stderr = b""
            res.stdout = b"Everything is Ok\n"
        return res

    monkeypatch.setattr(zip_utils.subprocess, "run", fake_run)
    zip_utils.extract_archive(
        "C:\\7z.exe",
        str(tmp_path / "sample.7z"),
        str(extract_dir),
        password="bad:secret",
        try_multiple_passwords=True,
    )
    assert preexisting.read_text() == "keep"
    assert (extract_dir / "good.exe").read_bytes() == b"MZ"
    assert not (extract_dir / "partial.bin").exists()

    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    (extract_dir / "escape.txt").symlink_to(outside)
    zip_utils.upload_extracted_files(str(extract_dir), ["good.exe", "escape.txt"])
    upload_mock.assert_called_once()
    assert upload_mock.call_args.kwargs["metadata"] == "good.exe"

    sfx_dir = tmp_path / "sfx_extract"
    sfx_dir.mkdir()

    def fake_sfx_run(cmd, **kwargs):
        (sfx_dir / "setup.exe").write_bytes(b"MZ")
        res = MagicMock()
        res.returncode = 1
        res.stderr = b"WARNING: There are some data after the end of the payload data\n"
        res.stdout = b""
        return res

    monkeypatch.setattr(zip_utils.subprocess, "run", fake_sfx_run)
    zip_utils.extract_archive("C:\\7z.exe", str(tmp_path / "installer.run"), str(sfx_dir))
    assert (sfx_dir / "setup.exe").read_bytes() == b"MZ"


def test_windows_archive_caps_max_executables(mock_archive_package, tmp_path, monkeypatch):
    from pathlib import Path
    from unittest.mock import MagicMock

    Archive, _ = mock_archive_package
    monkeypatch.chdir(tmp_path)
    archive_pkg = Archive(options={"OPT_MAX_EXECUTABLES": 2}, config=MagicMock())
    archive_pkg.get_path_app_in_path = MagicMock(return_value="C:\\7z.exe")

    def fake_extract(seven_zip_path, path, root, password, try_multiple):
        for idx in range(5):
            Path(root, f"p{idx}.exe").write_bytes(b"MZ\x90\x00")

    monkeypatch.setitem(Archive.start.__globals__, "extract_archive", fake_extract)
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", MagicMock())
    archive_pkg.execute_interesting_file = MagicMock(side_effect=[101, 102, 103, 104, 105])

    pids = archive_pkg.start(str(tmp_path / "many.zip"))
    assert pids == [101, 102]
    assert archive_pkg.execute_interesting_file.call_count == 2


def test_windows_archive_stdlib_zip_tar_gz_and_pinned_extractor(mock_archive_package, tmp_path, monkeypatch):
    import gzip
    import io
    import tarfile
    import zipfile
    from unittest.mock import MagicMock

    Archive, CuckooPackageError = mock_archive_package
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", MagicMock())

    # 1. ZIP works out of the box when 7z.exe and WinRAR.exe are absent
    zip_path = tmp_path / "sample.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("payload.exe", b"MZ\x90\x00")
        zf.writestr("../escape.exe", b"MZ-BAD")

    pkg = Archive(options={"OPT_CURDIR": str(tmp_path / "out_zip")}, config=MagicMock())
    pkg.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    pkg.execute_files = MagicMock(return_value=[5001])

    assert pkg.start(str(zip_path)) == [5001]
    assert (tmp_path / "out_zip" / "payload.exe").read_bytes() == b"MZ\x90\x00"
    assert not (tmp_path / "escape.exe").exists()

    # 2. TAR.GZ works out of the box when 7z/WinRAR are absent
    tar_path = tmp_path / "sample.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        info = tarfile.TarInfo("drop.exe")
        payload = b"MZ\x90\x00"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
        bad_info = tarfile.TarInfo("../tar_escape.exe")
        bad_info.size = len(payload)
        tf.addfile(bad_info, io.BytesIO(payload))

    pkg_tar = Archive(options={"OPT_CURDIR": str(tmp_path / "out_tar")}, config=MagicMock())
    pkg_tar.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    pkg_tar.execute_files = MagicMock(return_value=[5002])

    assert pkg_tar.start(str(tar_path)) == [5002]
    assert (tmp_path / "out_tar" / "drop.exe").read_bytes() == b"MZ\x90\x00"
    assert not (tmp_path / "tar_escape.exe").exists()

    # 3. Single-file gzip stream works via tarfile/stream fallback
    gz_path = tmp_path / "single.exe.gz"
    with gzip.open(gz_path, "wb") as gf:
        gf.write(b"MZ-SINGLE")

    pkg_gz = Archive(options={"OPT_CURDIR": str(tmp_path / "out_gz")}, config=MagicMock())
    pkg_gz.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    pkg_gz.execute_files = MagicMock(return_value=[5003])

    assert pkg_gz.start(str(gz_path)) == [5003]
    assert (tmp_path / "out_gz" / "single.exe").read_bytes() == b"MZ-SINGLE"

    # 4. Explicit extractor=winrar does NOT fall back to zipfile when WinRAR is missing
    pkg_pin = Archive(
        options={"OPT_CURDIR": str(tmp_path / "out_pin"), "OPT_EXTRACTOR": "winrar"},
        config=MagicMock(),
    )
    pkg_pin.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("Unable to find any WinRAR.exe executable"))
    with pytest.raises(CuckooPackageError, match="WinRAR.exe"):
        pkg_pin.start(str(zip_path))

    # 5. Unsupported extractor raises immediately
    pkg_bad = Archive(options={"OPT_EXTRACTOR": "nonexistent"}, config=MagicMock())
    with pytest.raises(CuckooPackageError, match="Unsupported extractor"):
        pkg_bad.start(str(zip_path))


def test_windows_archive_compound_manifest_and_staging_isolation(mock_archive_package, tmp_path, monkeypatch):
    import json
    import zipfile
    from unittest.mock import MagicMock

    Archive, CuckooPackageError = mock_archive_package
    monkeypatch.chdir(tmp_path)
    upload_mock = MagicMock()
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", upload_mock)

    # Pre-populate APPDATA with an unrelated executable to verify staging isolates archive members
    appdata_dir = tmp_path / "appdata"
    appdata_dir.mkdir()
    (appdata_dir / "preexisting.exe").write_bytes(b"MZ-PREEXISTING")
    monkeypatch.setenv("APPDATA", str(appdata_dir))

    dest_exe_dir = tmp_path / "moved_bin"
    dest_folder_dir = tmp_path / "moved_folder"
    monkeypatch.setenv("CAPE_TEST_DEST", str(dest_exe_dir))
    monkeypatch.setenv("CAPE_TEST_DIR", str(dest_folder_dir))

    # 1. Zero-config __configuration.json auto-detection + path_to_extract moves
    compound_zip = tmp_path / "compound.zip"
    cfg = {
        "path_to_extract": {
            "a.exe": "$CAPE_TEST_DEST",
            "folder_b": "$CAPE_TEST_DIR",
            "../outside.txt": "$CAPE_TEST_DIR",
        },
        "target_file": "a.exe",
    }
    with zipfile.ZipFile(compound_zip, "w") as zf:
        zf.writestr("__configuration.json", json.dumps(cfg))
        zf.writestr("a.exe", b"MZ-TARGET")
        zf.writestr("folder_b/helper.dll", b"MZ-HELPER")

    pkg = Archive(options={"OPT_APPDATA": "yes"}, config=MagicMock())
    pkg.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    executed = []

    def fake_exec(root, name, path):
        executed.append((root, name, path, pkg.options.get("OPT_CURDIR")))
        return 7001

    pkg.execute_interesting_file = fake_exec
    assert pkg.start(str(compound_zip)) == [7001]
    assert (dest_exe_dir / "a.exe").read_bytes() == b"MZ-TARGET"
    assert (dest_folder_dir / "folder_b" / "helper.dll").read_bytes() == b"MZ-HELPER"
    assert executed == [(str(appdata_dir), "a.exe", str(dest_exe_dir / "a.exe"), str(dest_exe_dir))]
    uploaded_names = upload_mock.call_args.args[1]
    assert "preexisting.exe" not in uploaded_names
    assert "a.exe" in uploaded_names

    # 2. Explicit OPT_FILE overrides target_file in __configuration.json
    pkg_override = Archive(
        options={"OPT_CURDIR": str(tmp_path / "override_root"), "OPT_FILE": "other.exe"},
        config=MagicMock(),
    )
    override_zip = tmp_path / "override.zip"
    with zipfile.ZipFile(override_zip, "w") as zf:
        zf.writestr("__configuration.json", json.dumps({"target_file": "a.exe"}))
        zf.writestr("a.exe", b"MZ-A")
        zf.writestr("other.exe", b"MZ-OTHER")
    pkg_override.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    seen = []
    pkg_override.execute_interesting_file = lambda root, name, path: seen.append((name, path)) or 7002
    assert pkg_override.start(str(override_zip)) == [7002]
    assert seen == [("other.exe", str(tmp_path / "override_root" / "other.exe"))]

    # 3. Relative target_file whose containing folder is moved before it raises CuckooPackageError
    bad_order_zip = tmp_path / "bad_order.zip"
    bad_cfg = {
        "path_to_extract": {"sub": "$CAPE_TEST_DIR"},
        "target_file": "sub/nested.dll",
    }
    with zipfile.ZipFile(bad_order_zip, "w") as zf:
        zf.writestr("__configuration.json", json.dumps(bad_cfg))
        zf.writestr("sub/nested.dll", b"MZ-DLL")

    pkg_bad_order = Archive(options={"OPT_CURDIR": str(tmp_path / "bad_order_root")}, config=MagicMock())
    pkg_bad_order.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    with pytest.raises(CuckooPackageError, match="Error getting the correct path"):
        pkg_bad_order.start(str(bad_order_zip))

    # 4. Invalid JSON in __configuration.json raises CuckooPackageError
    bad_json_zip = tmp_path / "bad_json.zip"
    with zipfile.ZipFile(bad_json_zip, "w") as zf:
        zf.writestr("__configuration.json", "{not valid json")
        zf.writestr("a.exe", b"MZ")

    pkg_bad_json = Archive(options={"OPT_CURDIR": str(tmp_path / "bad_json_root")}, config=MagicMock())
    pkg_bad_json.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    with pytest.raises(CuckooPackageError, match="JSON decode error"):
        pkg_bad_json.start(str(bad_json_zip))


def test_windows_archive_recursion_without_diec_skips_docx_and_unwraps_single_nested(
    mock_archive_package, tmp_path, monkeypatch
):
    import io
    import zipfile
    from unittest.mock import MagicMock

    Archive, CuckooPackageError = mock_archive_package
    monkeypatch.chdir(tmp_path)
    upload_mock = MagicMock()
    monkeypatch.setitem(Archive.start.__globals__, "upload_extracted_files", upload_mock)

    # Nested ZIP + a .docx (ZIP-backed document that MUST NOT be unpacked)
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as inner:
        inner.writestr("deep.exe", b"MZ-DEEP")

    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as docx:
        docx.writestr("[Content_Types].xml", "<Types/>")

    outer_zip = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer_zip, "w") as outer:
        outer.writestr("inner.zip", inner_buf.getvalue())
        outer.writestr("lure.docx", docx_buf.getvalue())

    # 1. recursion_depth=1 without diec.exe unpacks inner.zip but keeps lure.docx intact
    pkg = Archive(
        options={"OPT_CURDIR": str(tmp_path / "rec_out"), "OPT_RECURSION_DEPTH": 1},
        config=MagicMock(),
    )
    pkg.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    pkg.execute_files = MagicMock(return_value=[8001])

    assert pkg.start(str(outer_zip)) == [8001]
    uploaded = upload_mock.call_args.args[1]
    assert any(name.endswith("deep.exe") for name in uploaded)
    assert "lure.docx" in uploaded
    assert not any(name.endswith("[Content_Types].xml") for name in uploaded)

    # 2. Default (unset recursion_depth) unwraps single-member nested .zip
    single_wrap = tmp_path / "single_wrap.zip"
    with zipfile.ZipFile(single_wrap, "w") as outer:
        outer.writestr("inner.zip", inner_buf.getvalue())

    pkg_default = Archive(options={"OPT_CURDIR": str(tmp_path / "single_out")}, config=MagicMock())
    pkg_default.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    pkg_default.execute_files = MagicMock(return_value=[8002])
    upload_mock.reset_mock()
    assert pkg_default.start(str(single_wrap)) == [8002]
    assert any(name.endswith("deep.exe") for name in upload_mock.call_args.args[1])

    # 3. Explicit recursion_depth=0 disables even single-member unwrapping
    pkg_zero = Archive(
        options={"OPT_CURDIR": str(tmp_path / "zero_out"), "OPT_RECURSION_DEPTH": 0},
        config=MagicMock(),
    )
    pkg_zero.get_path_app_in_path = MagicMock(side_effect=CuckooPackageError("missing"))
    pkg_zero.execute_files = MagicMock(return_value=[8003])
    upload_mock.reset_mock()
    assert pkg_zero.start(str(single_wrap)) == [8003]
    assert upload_mock.call_args.args[1] == ["inner.zip"]


def test_windows_winrar_extractor_reports_wrong_password(monkeypatch, tmp_path):
    import importlib.util
    import sys
    import types
    from unittest.mock import MagicMock

    for name in [
        "lib",
        "lib.common",
        "lib.common.constants",
        "lib.common.exceptions",
        "lib.common.hashing",
        "lib.common.results",
    ]:
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))

    sys.modules["lib.common.constants"].OPT_MULTI_PASSWORD = "enable_multi_password"

    class CuckooPackageError(Exception):
        pass

    sys.modules["lib.common.exceptions"].CuckooPackageError = CuckooPackageError
    sys.modules["lib.common.hashing"].hash_file = lambda fn, p: "deadbeef"
    sys.modules["lib.common.results"].upload_to_host = MagicMock()

    spec = importlib.util.spec_from_file_location(
        "windows_zip_utils_winrar",
        os.path.join(os.path.dirname(__file__), "../analyzer/windows/lib/common/zip_utils.py"),
    )
    zip_utils = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(zip_utils)

    res = MagicMock(returncode=11, stdout=b"", stderr=b"Wrong password")
    out_dir = tmp_path / "out"
    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        (out_dir / "partial_subdir").mkdir(parents=True, exist_ok=True)
        return res

    monkeypatch.setattr(zip_utils.subprocess, "run", fake_run)

    with pytest.raises(CuckooPackageError, match="Wrong password"):
        zip_utils.winrar_extractor("C:\\WinRAR.exe", str(out_dir), str(tmp_path / "enc.rar"), "bad")
    assert seen_cmds[0][-1].endswith(os.sep)
    assert list(out_dir.iterdir()) == []

def test_pipe_forwarder_socket_connect_error(monkeypatch):
    import ctypes
    import os
    import socket
    import struct
    from unittest.mock import MagicMock, patch

    if not hasattr(ctypes, "windll"):
        monkeypatch.setattr(ctypes, "windll", MagicMock(), raising=False)
    if not hasattr(ctypes, "WINFUNCTYPE"):
        monkeypatch.setattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)

    import lib

    analyzer_lib = os.path.abspath(os.path.join(os.path.dirname(__file__), "../analyzer/windows/lib"))
    if analyzer_lib not in lib.__path__:
        lib.__path__.append(analyzer_lib)

    from lib.common.defines import KERNEL32
    from lib.core.pipe import PipeForwarder, open_handles

    def mock_readfile(handle, buf, size, bytes_read, overlapped):
        ctypes.memmove(buf, struct.pack("<I", 4321), 4)
        bytes_read._obj.value = 4
        return 1

    monkeypatch.setattr(KERNEL32, "ReadFile", MagicMock(side_effect=mock_readfile))
    close_mock = MagicMock()
    monkeypatch.setattr(KERNEL32, "CloseHandle", close_mock)

    forwarder = PipeForwarder(pipe_handle=9999, destination=("127.0.0.1", 12345))
    PipeForwarder.active.clear()
    PipeForwarder.sockets.clear()

    # Test socket.timeout (subclass of OSError)
    with patch("socket.create_connection", side_effect=socket.timeout("timed out")):
        forwarder.run()

    close_mock.assert_called_with(9999)
    assert forwarder.active.get(4321) is None
    assert 4321 not in forwarder.sockets
    assert not any(hasattr(s, "fileno") for s in open_handles)

    # Test generic OSError / ConnectionRefusedError
    close_mock.reset_mock()
    with patch("socket.create_connection", side_effect=OSError("connection refused")):
        forwarder.run()

    close_mock.assert_called_with(9999)
    assert forwarder.active.get(4321) is None
    assert 4321 not in forwarder.sockets


def test_process_64bit_handle_checks_and_protected_injection(monkeypatch):
    import ctypes
    import os
    from unittest.mock import MagicMock

    if not hasattr(ctypes, "windll"):
        monkeypatch.setattr(ctypes, "windll", MagicMock(), raising=False)
    if not hasattr(ctypes, "WINFUNCTYPE"):
        monkeypatch.setattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)
    if not hasattr(ctypes, "wintypes"):
        wintypes_mock = MagicMock()
        wintypes_mock.BOOL = ctypes.c_int
        wintypes_mock.DWORD = ctypes.c_uint
        wintypes_mock.HANDLE = ctypes.c_void_p
        wintypes_mock.LPCSTR = ctypes.c_char_p
        wintypes_mock.LPCWSTR = ctypes.c_wchar_p
        wintypes_mock.LPVOID = ctypes.c_void_p
        wintypes_mock.LPWSTR = ctypes.c_wchar_p
        wintypes_mock.WORD = ctypes.c_ushort
        monkeypatch.setattr(ctypes, "wintypes", wintypes_mock, raising=False)
        monkeypatch.setitem(os.sys.modules, "ctypes.wintypes", wintypes_mock)

    monkeypatch.setenv("SystemDrive", "C:")

    import lib

    analyzer_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../analyzer/windows"))
    analyzer_lib = os.path.join(analyzer_root, "lib")
    monkeypatch.syspath_prepend(analyzer_root)
    if analyzer_lib not in lib.__path__:
        lib.__path__.append(analyzer_lib)

    import lib.common.defines as defines_mod

    monkeypatch.setattr(defines_mod, "KERNEL32", MagicMock())
    monkeypatch.setattr(defines_mod, "ADVAPI32", MagicMock())
    monkeypatch.setattr(defines_mod, "NTDLL", MagicMock())
    monkeypatch.setattr(defines_mod, "PSAPI", MagicMock())

    import lib.api.process as process_mod

    # 1. Verify is_64bit(), terminate(), and set_terminate_event() open the process when h_process is HANDLE(0).
    p = process_mod.Process(pid=4242)
    open_calls = []

    def fake_open():
        open_calls.append(p.pid)
        p.h_process = 0xFFFFFFFF80001234
        return True

    monkeypatch.setattr(p, "open", fake_open)
    monkeypatch.setattr(process_mod, "is_os_64bit", lambda: True)

    def fake_is_wow64(h_proc, wow64_ptr):
        assert h_proc == 0xFFFFFFFF80001234
        wow64_ptr._obj.value = 0
        return 1

    monkeypatch.setattr(process_mod.KERNEL32, "IsWow64Process", fake_is_wow64)
    assert p.is_64bit() is True
    assert open_calls == [4242]

    p2 = process_mod.Process(pid=4243)
    monkeypatch.setattr(p2, "open", lambda: setattr(p2, "h_process", 0xFFFFFFFF80005678) or True)
    monkeypatch.setattr(process_mod.KERNEL32, "TerminateProcess", lambda h, code: h == 0xFFFFFFFF80005678 and code == 1)
    assert p2.terminate() is True

    # 2. Verify Files.is_protected_filename covers python.exe and py.exe
    import importlib.util

    spec = importlib.util.spec_from_file_location("win_analyzer_mod", os.path.join(analyzer_root, "analyzer.py"))
    win_analyzer = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(process_mod.Process, "get_parent_pid", lambda self: 100)
    spec.loader.exec_module(win_analyzer)

    assert win_analyzer.Files.is_protected_filename("python.exe") is True
    assert win_analyzer.Files.is_protected_filename("PY.EXE") is True
    assert win_analyzer.Files.is_protected_filename("pyw.exe") is True

    # 3. Verify _handle_process and _inject_process skip protected paths and protected filenames without leaking process_lock
    win_analyzer.PROTECTED_PATH_LIST.clear()
    win_analyzer.add_protected_path(b"C:\\analyzer\\")

    fake_analyzer = MagicMock()
    fake_analyzer.pid = 111
    fake_analyzer.ppid = None
    fake_analyzer.process_list = win_analyzer.ProcessList()
    fake_analyzer.files = win_analyzer.Files()
    fake_analyzer.config.category = "file"
    fake_analyzer.NUM_INJECTED = 0
    fake_analyzer.SERVICES_PID = None
    fake_analyzer.process_lock = win_analyzer.Lock()

    handler = win_analyzer.CommandPipeHandler(fake_analyzer)
    assert len(handler._handle_getpids(b"")) == 4

    injected = []

    class _FakeProc:
        def __init__(self, **kwargs):
            self.pid = kwargs.get("pid")
            self._filepath = "C:\\analyzer\\bin\\loader_x64.exe" if self.pid == 500 else "C:\\Python312\\python.exe"

        def get_filepath(self):
            return self._filepath

        def is_64bit(self):
            return True

        def inject(self, *args, **kwargs):
            injected.append(self.pid)
            return True

        def close(self):
            pass

        @staticmethod
        def retain_pid_monitor_handle(_pid):
            pass

    monkeypatch.setattr(win_analyzer, "Process", _FakeProc)
    handler._handle_process(b"500,501")
    handler._handle_process(b"600,601")
    handler._inject_process(600, 601, 0)

    assert injected == []
    assert not fake_analyzer.process_lock.locked()

    # 4. Verify _handle_kprocess skips already-tracked PIDs
    kproc_opened = []

    class _FakeKProc:
        def __init__(self, **kwargs):
            self.pid = kwargs.get("pid")
            kproc_opened.append(self.pid)

        def get_filepath(self):
            return "C:\\Users\\user\\Desktop\\sample.exe"

        def close(self):
            pass

        @staticmethod
        def retain_pid_monitor_handle(_pid):
            pass

    monkeypatch.setattr(win_analyzer, "Process", _FakeKProc)
    handler._handle_kprocess(b"777")
    handler._handle_kprocess(b"777")
    assert fake_analyzer.process_list.pids == [777]
    assert kproc_opened == [777]
    assert not fake_analyzer.process_lock.locked()
