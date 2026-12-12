"""Log what JavaScript run by Node.js, Bun or Deno does at the script level.

Every Node.js and Bun process loads data/js_interceptor.js before its script through
NODE_OPTIONS / BUN_OPTIONS; the deno package passes it with --preload. The interceptor logs
HTTP, fetch, DNS, TCP, child processes, file writes and console output as JSON lines, one log
per process, which modules/processing/js_log_processing.py turns into the report's js_log.

Task options (defaults in brackets):
    js_timer_max_ms   [1000]  cut setTimeout/setInterval delays above this; 0 leaves timers alone
    js_eval_hook      [no]    log eval() strings and save the source of new Function, vm, _compile, import() of
                              data: URLs and worker code as dropped files; this turns direct eval into indirect eval
    js_tcp_capture    [yes]   log net/tls payloads, saving large or binary ones as dropped files
    js_body_max_chars [4096]  longest body or console message kept in one event
    js_log_max_mb     [16]    log size per process
    js_buffer_max_mb  [64]    TCP payload and captured script bytes saved per process
"""

import hashlib
import json
import logging
import os
import re
import subprocess
import time
from threading import Thread

from lib.common.abstracts import Auxiliary
from lib.common.constants import PATHS
from lib.common.defines import SHELL32
from lib.common.rand import random_string
from lib.common.results import upload_to_host

log = logging.getLogger(__name__)

# The packages read the interceptor path from here; the deno package needs it for --preload.
INTERCEPTOR_OPTION = "js_interceptor_path"
UPLOAD_INTERVAL = 15
UPLOAD_DIR = "aux/js_console"
# The interceptor's log names; anything else in the directory isn't uploaded.
LOG_NAME = re.compile(r"js_console_\d+_[a-z0-9]+\.log")


def _int_option(options, name, default):
    try:
        return int(options.get(name, default))
    except (TypeError, ValueError):
        log.warning("js_console: ignoring non-integer %s=%r", name, options.get(name))
        return default


def _bool_option(options, name, default):
    value = options.get(name)
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "yes", "true", "on")


class JsConsole(Auxiliary):
    start_priority = 10
    stop_priority = 10

    def __init__(self, options=None, config=None):
        super().__init__(options, config)
        self.log_dir = os.path.join(PATHS["logs"], "js_console")
        # Outside the analyzer directory, which capemon hides from monitored processes. No
        # spaces in the path either: Bun splits BUN_OPTIONS on whitespace and ignores quotes.
        self.interceptor_path = os.path.join(PATHS["root"], f"{random_string(6, 10)}.js")
        self.uploaded = {}
        self.do_run = False
        self.thread = None

    def _settings(self):
        return {
            "logDir": self.log_dir,
            # Deno has no way to find its preload file, so a child deno gets it on its command line.
            "interceptorPath": self.interceptor_path,
            "timerMaxMs": max(0, _int_option(self.options, "js_timer_max_ms", 1000)),
            "evalHook": _bool_option(self.options, "js_eval_hook", False),
            "tcpCapture": _bool_option(self.options, "js_tcp_capture", True),
            "bodyMaxChars": max(1, _int_option(self.options, "js_body_max_chars", 4096)),
            "logMaxBytes": max(1, _int_option(self.options, "js_log_max_mb", 16)) * 1024 * 1024,
            "bufferMaxBytes": max(0, _int_option(self.options, "js_buffer_max_mb", 64)) * 1024 * 1024,
        }

    def _persist_env(self, name, value):
        """Set an environment variable for the analysis and for processes started later.

        The package inherits os.environ. setx also writes it to the registry and broadcasts
        WM_SETTINGCHANGE, which reaches processes that explorer.exe starts.
        """
        os.environ[name] = value
        commands = [["setx", name, value]]
        if SHELL32.IsUserAnAdmin():
            # Machine scope too, for processes running as another user or as a service.
            commands.append(["setx", name, value, "/M"])
        for command in commands:
            try:
                result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
            except OSError as e:
                log.warning("js_console: setx %s failed: %s", name, e)
                continue
            if result.returncode:
                log.warning("js_console: setx %s failed: %s", name, result.stderr.decode("utf-8", "replace").strip())

    def start(self):
        with open(os.path.join(os.getcwd(), "data", "js_interceptor.js"), encoding="utf-8") as f:
            template = f.read()
        os.makedirs(self.log_dir, exist_ok=True)
        with open(self.interceptor_path, "w", encoding="utf-8") as f:
            f.write(template.replace("/*@CONFIG@*/ {}", json.dumps(self._settings()), 1))
        self.options[INTERCEPTOR_OPTION] = self.interceptor_path

        # Node splits NODE_OPTIONS on whitespace, honours double quotes and treats a backslash
        # inside them as an escape, so the path uses forward slashes.
        preload = self.interceptor_path.replace("\\", "/")
        self._persist_env("NODE_OPTIONS", f'--require "{preload}"')
        if " " in preload:
            log.warning("js_console: %s contains a space; Bun processes will run without the interceptor", preload)
        else:
            self._persist_env("BUN_OPTIONS", f"--preload {preload}")
        log.info("js_console: interceptor at %s", self.interceptor_path)

        self.do_run = True
        self.thread = Thread(target=self._periodic_upload, daemon=True)
        self.thread.start()

    def _upload_logs(self):
        # Uploads replace the previous copy on the host, so an analysis that ends without
        # finish() still keeps the logs as of the last pass.
        try:
            names = sorted(n for n in os.listdir(self.log_dir) if LOG_NAME.fullmatch(n))
        except OSError:
            return
        for name in names:
            path = os.path.join(self.log_dir, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if self.uploaded.get(name) == size:
                continue
            upload_to_host(path, f"{UPLOAD_DIR}/{name}")
            self.uploaded[name] = size

    def _periodic_upload(self):
        while self.do_run:
            for _ in range(UPLOAD_INTERVAL):
                if not self.do_run:
                    return
                time.sleep(1)
            try:
                self._upload_logs()
            except Exception as e:
                log.debug("js_console: periodic upload failed: %s", e)

    def stop(self):
        self.do_run = False
        if self.thread:
            self.thread.join(timeout=5)

    def finish(self):
        self._upload_logs()

        # Buffer files (TCP payloads, captured scripts) go up as dropped files, named by sha256 like
        # every other dropped file. The manifest maps stream names to hashes so processing can link
        # events to them.
        buffer_dir = os.path.join(self.log_dir, "js_buffers")
        if not os.path.isdir(buffer_dir):
            return
        manifest = []
        for name in sorted(os.listdir(buffer_dir)):
            path = os.path.join(buffer_dir, name)
            try:
                digest = hashlib.sha256()
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        digest.update(chunk)
                size = os.path.getsize(path)
            except OSError as e:
                log.warning("js_console: cannot read buffer %s: %s", path, e)
                continue
            sha256 = digest.hexdigest()
            upload_to_host(path, f"files/{sha256}", metadata="js_console buffer", category="files")
            manifest.append({"stream": name, "sha256": sha256, "bytes": size})
        if manifest:
            manifest_path = os.path.join(self.log_dir, "js_buffers.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest, f)
            upload_to_host(manifest_path, f"{UPLOAD_DIR}/js_buffers.json")
