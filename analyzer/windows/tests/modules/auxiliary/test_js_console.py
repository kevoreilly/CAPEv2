import ctypes
import hashlib
import json
import os
import shutil
import subprocess
from unittest.mock import MagicMock

import pytest

if not hasattr(ctypes, "WINFUNCTYPE"):
    ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE
if not hasattr(ctypes, "windll"):
    ctypes.windll = MagicMock()
os.environ.setdefault("SystemDrive", "C:")
os.environ.setdefault("TMP", "/tmp")

from modules.auxiliary import js_console as jc

ANALYZER_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
# Keep below the 60s timer in test_interceptor_runs_under_node so an unclamped timer still times out.
NODE_TIMEOUT = 45


@pytest.fixture(scope="module")
def warm_node():
    # Pre-warm node.exe outside the per-test timeout to absorb Windows Defender/page-cache cold-start stalls.
    if not shutil.which("node"):
        return
    env = {k: v for k, v in os.environ.items() if k.upper() != "NODE_OPTIONS"}
    subprocess.run(["node", "-e", ""], env=env, capture_output=True, timeout=60, check=False)


@pytest.fixture
def aux(tmp_path, monkeypatch):
    monkeypatch.chdir(ANALYZER_DIR)  # the module reads data/js_interceptor.js from the analyzer dir
    monkeypatch.setitem(jc.PATHS, "root", str(tmp_path / "root"))
    monkeypatch.setitem(jc.PATHS, "logs", str(tmp_path / "root" / "logs"))
    os.makedirs(tmp_path / "root")
    monkeypatch.setattr(jc.SHELL32, "IsUserAnAdmin", lambda: False, raising=False)
    for name in ("NODE_OPTIONS", "BUN_OPTIONS"):
        # setenv first: delenv records nothing to restore when the variable is absent, and
        # start() would leave it pointing at a deleted file for the rest of the run.
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    uploads = []
    monkeypatch.setattr(jc, "upload_to_host", lambda path, dump_path, **kw: uploads.append((path, dump_path, kw)))
    fake_subprocess = MagicMock()
    fake_subprocess.run.return_value = MagicMock(returncode=0)
    monkeypatch.setattr(jc, "subprocess", fake_subprocess)
    yield jc.JsConsole, uploads, fake_subprocess.run


def _config(interceptor_path):
    with open(interceptor_path, encoding="utf-8") as f:
        text = f.read()
    assert "/*@CONFIG@*/" not in text
    # The rendered config is the one-line JSON object after the defaults block.
    line = next(line for line in text.splitlines() if line.strip().startswith('{"logDir"'))
    return json.loads(line)


def test_start_renders_config_and_sets_loader_variables(aux):
    JsConsole, _, run = aux
    options = {"js_timer_max_ms": "0", "js_eval_hook": "yes", "js_tcp_capture": "no", "js_log_max_mb": "2"}
    module = JsConsole(options=options)
    module.start()
    module.stop()

    path = module.interceptor_path
    assert options["js_interceptor_path"] == path
    assert os.path.dirname(path) == jc.PATHS["root"]
    cfg = _config(path)
    assert cfg == {
        "logDir": os.path.join(jc.PATHS["logs"], "js_console"),
        "interceptorPath": path,
        "timerMaxMs": 0,
        "evalHook": True,
        "tcpCapture": False,
        "bodyMaxChars": 4096,
        "logMaxBytes": 2 * 1024 * 1024,
        "bufferMaxBytes": 64 * 1024 * 1024,
    }
    preload = path.replace("\\", "/")
    assert os.environ["NODE_OPTIONS"] == f'--require "{preload}"'
    if " " not in preload:
        assert os.environ["BUN_OPTIONS"] == f"--preload {preload}"
    assert ["setx", "NODE_OPTIONS", f'--require "{preload}"'] in [c.args[0] for c in run.call_args_list]


def test_defaults_and_bad_values(aux):
    JsConsole, _, _ = aux
    module = JsConsole(options={"js_timer_max_ms": "soon"})
    settings = module._settings()
    assert settings["timerMaxMs"] == 1000
    assert settings["evalHook"] is False
    assert settings["tcpCapture"] is True


def test_bun_options_skipped_for_path_with_space(aux, tmp_path, monkeypatch):
    JsConsole, _, _ = aux
    spaced = tmp_path / "with space"
    spaced.mkdir()
    monkeypatch.setitem(jc.PATHS, "root", str(spaced))
    module = JsConsole(options={})
    module.start()
    module.stop()
    assert "NODE_OPTIONS" in os.environ
    assert "BUN_OPTIONS" not in os.environ


def test_logs_upload_only_when_changed_and_buffers_go_up_as_files(aux):
    JsConsole, uploads, _ = aux
    module = JsConsole(options={})
    os.makedirs(os.path.join(module.log_dir, "js_buffers"))
    log_path = os.path.join(module.log_dir, "js_console_1_abc.log")
    with open(log_path, "w") as f:
        f.write('{"event": "init"}\n')
    with open(os.path.join(module.log_dir, "unrelated.txt"), "w") as f:
        f.write("x")
    with open(os.path.join(module.log_dir, "js_buffers", "sock_1_abc_1_send"), "wb") as f:
        f.write(b"\x00payload")

    module._upload_logs()
    module._upload_logs()
    assert [u[1] for u in uploads] == ["aux/js_console/js_console_1_abc.log"]

    with open(log_path, "a") as f:
        f.write('{"event": "console"}\n')
    module.finish()

    dumps = [u[1] for u in uploads]
    sha = hashlib.sha256(b"\x00payload").hexdigest()
    assert dumps == [
        "aux/js_console/js_console_1_abc.log",
        "aux/js_console/js_console_1_abc.log",
        f"files/{sha}",
        "aux/js_console/js_buffers.json",
    ]
    assert uploads[2][2] == {"metadata": "js_console buffer", "category": "files"}
    with open(os.path.join(module.log_dir, "js_buffers.json")) as f:
        assert json.load(f) == [{"stream": "sock_1_abc_1_send", "sha256": sha, "bytes": 8}]


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_interceptor_runs_under_node(aux, tmp_path, warm_node):
    JsConsole, _, _ = aux
    module = JsConsole(options={"js_timer_max_ms": "50"})
    module.start()
    module.stop()
    script = tmp_path / "s.js"
    script.write_text(
        'const t = Date.now(); setTimeout(() => console.log("waited", Date.now() - t < 5000, process.env.NODE_OPTIONS === undefined), 60000);'
    )
    env = dict(os.environ, NODE_OPTIONS=os.environ["NODE_OPTIONS"])

    result = subprocess.run(["node", str(script)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "waited true true"
    (log_name,) = [n for n in os.listdir(module.log_dir) if n.startswith("js_console_")]
    with open(os.path.join(module.log_dir, log_name), encoding="utf-8") as f:
        events = [json.loads(line) for line in f]
    assert events[0]["event"] == "init" and events[0]["timers_shortened"] is True
    assert {"event": "console", "level": "log", "message": "waited true true"}.items() <= events[-1].items()


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_eval_hook_saves_dynamic_source_once(aux, tmp_path, warm_node):
    JsConsole, _, _ = aux
    module = JsConsole(options={"js_timer_max_ms": "0", "js_eval_hook": "yes"})
    module.start()
    module.stop()
    script = tmp_path / "s.js"
    script.write_text('new Function("return 41 + 1")(); new Function("return 41 + 1")(); eval("1 + 1");')

    # start() put the loader variables in os.environ, which the child inherits.
    result = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=NODE_TIMEOUT)

    assert result.returncode == 0, result.stderr
    (log_name,) = [n for n in os.listdir(module.log_dir) if n.startswith("js_console_")]
    with open(os.path.join(module.log_dir, log_name), encoding="utf-8") as f:
        captures = [e for e in map(json.loads, f) if e["event"] == "script_capture"]
    kinds = [e["kind"] for e in captures]
    assert kinds.count("Function") == 1  # the identical second source is saved once
    assert "eval" in kinds
    function = next(e for e in captures if e["kind"] == "Function")
    with open(os.path.join(module.log_dir, "js_buffers", function["body"]["stream"]), encoding="utf-8") as f:
        assert "return 41 + 1" in f.read()


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_worker_with_null_worker_data_is_logged(aux, tmp_path, warm_node):
    # Node's module loader thread is skipped; a sample's worker must not be, whatever its workerData.
    JsConsole, _, _ = aux
    module = JsConsole(options={"js_timer_max_ms": "0"})
    module.start()
    module.stop()
    script = tmp_path / "s.js"
    script.write_text(
        'const { Worker } = require("worker_threads");new Worker("console.log(\\"in worker\\")", { eval: true, workerData: null });'
    )

    result = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=NODE_TIMEOUT)

    assert result.returncode == 0, result.stderr
    messages = []
    for name in os.listdir(module.log_dir):
        if name.startswith("js_console_"):
            with open(os.path.join(module.log_dir, name), encoding="utf-8") as f:
                messages += [e.get("message") for e in map(json.loads, f) if e["event"] == "console"]
    assert "in worker" in messages


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_exec_is_logged_once_and_errors_keep_their_message(aux, tmp_path, warm_node):
    # exec runs the exported execFile, which must not log the same process again.
    JsConsole, _, _ = aux
    module = JsConsole(options={"js_timer_max_ms": "0"})
    module.start()
    module.stop()
    script = tmp_path / "s.js"
    script.write_text(
        'require("child_process").exec("echo hi", () => require("net").connect(1, "127.0.0.1").on("error", () => {}));'
    )

    result = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=NODE_TIMEOUT)

    assert result.returncode == 0, result.stderr
    (log_name,) = [n for n in os.listdir(module.log_dir) if n.startswith("js_console_")]
    with open(os.path.join(module.log_dir, log_name), encoding="utf-8") as f:
        events = [json.loads(line) for line in f]
    assert [e["api"] for e in events if e["event"] == "process_spawn"] == ["exec"]
    (error,) = [e for e in events if e["event"] == "tcp_error"]
    assert "ECONNREFUSED" in json.loads(error["error"])["message"]
