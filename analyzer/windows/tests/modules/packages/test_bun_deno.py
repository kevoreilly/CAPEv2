import ctypes
import os
from unittest.mock import MagicMock

import pytest

if not hasattr(ctypes, "WINFUNCTYPE"):
    ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE
if not hasattr(ctypes, "windll"):
    ctypes.windll = MagicMock()
    ctypes.windll.ntdll.NtQueryInformationProcess.return_value = 0
os.environ.setdefault("SystemDrive", "C:")
os.environ.setdefault("TMP", "/tmp")

from lib.common.exceptions import CuckooPackageError
from modules.packages import bun, deno, nodejs


def _package(module, cls, options, binary="C:\\rt\\runtime.exe"):
    pkg = getattr(module, cls)(options=options)
    pkg.get_path = MagicMock(return_value=binary)
    pkg.execute = MagicMock(return_value=1234)
    return pkg


@pytest.mark.parametrize("name, expected", [("s.ts", "s.ts"), ("s.MJS", "s.MJS"), ("s.cts", "s.cts"), ("s.bin", "s.bin.js")])
def test_bun_keeps_supported_extensions(tmp_path, monkeypatch, name, expected):
    monkeypatch.chdir(tmp_path)
    sample = tmp_path / name
    sample.write_text("console.log(1)")
    pkg = _package(bun, "Bun", {})

    pkg.start(str(sample))

    target = str(tmp_path / expected)
    pkg.execute.assert_called_once_with("C:\\rt\\runtime.exe", f'"{target}"', target)
    assert os.path.isfile(target)


def test_nodejs_does_not_take_typescript(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sample = tmp_path / "s.ts"
    sample.write_text("console.log(1)")
    pkg = _package(nodejs, "NodeJS", {})

    pkg.start(str(sample))

    assert pkg.execute.call_args[0][2] == str(sample) + ".js"


def test_bun_runtime_args_go_before_script_and_arguments_after(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sample = tmp_path / "s.js"
    sample.write_text("1")
    pkg = _package(bun, "Bun", {"runtime_args": "--smol", "arguments": "a b"})

    pkg.start(str(sample))

    pkg.execute.assert_called_once_with("C:\\rt\\runtime.exe", f'--smol "{sample}" a b', str(sample))


def test_deno_default_permissions_and_preload(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sample = tmp_path / "s.ts"
    sample.write_text("1")
    pkg = _package(deno, "Deno", {"js_interceptor_path": "C:\\abc\\x.js", "arguments": "--x"})

    pkg.start(str(sample))

    pkg.execute.assert_called_once_with("C:\\rt\\runtime.exe", f'run -A --preload "C:\\abc\\x.js" "{sample}" --x', str(sample))


def test_deno_runtime_args_replace_default_and_no_preload_without_interceptor(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sample = tmp_path / "s.js"
    sample.write_text("1")
    pkg = _package(deno, "Deno", {"runtime_args": "--allow-net"})

    pkg.start(str(sample))

    pkg.execute.assert_called_once_with("C:\\rt\\runtime.exe", f'run --allow-net "{sample}"', str(sample))


@pytest.mark.parametrize(
    "module, cls, exe, dirname, zipname",
    [(bun, "Bun", "bun.exe", "bun", "bun.zip"), (deno, "Deno", "deno.exe", "deno", "deno.zip")],
)
def test_portable_runtime_from_extras(tmp_path, monkeypatch, module, cls, exe, dirname, zipname):
    import zipfile

    profile = tmp_path / "profile"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("USERPROFILE", str(profile))
    monkeypatch.setenv("PATH", "")
    (tmp_path / "extras").mkdir()
    with zipfile.ZipFile(tmp_path / "extras" / zipname, "w") as zf:
        zf.writestr(f"pkg/{exe}", b"bin")
    sample = tmp_path / "s.js"
    sample.write_text("1")
    pkg = _package(module, cls, {})

    pkg.start(str(sample))

    expected = os.path.normpath(os.path.join(str(profile), "AppData", "Local", "app", dirname, "pkg", exe))
    assert pkg.execute.call_args[0][0] == expected
    pkg.get_path.assert_not_called()


@pytest.mark.parametrize("module, cls", [(bun, "Bun"), (deno, "Deno")])
def test_missing_runtime_raises(tmp_path, monkeypatch, module, cls):
    monkeypatch.chdir(tmp_path)
    sample = tmp_path / "s.js"
    sample.write_text("1")
    pkg = _package(module, cls, {}, binary=None)

    with pytest.raises(CuckooPackageError):
        pkg.start(str(sample))
