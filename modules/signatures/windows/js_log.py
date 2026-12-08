"""Signatures on the js_log section, from the js_console auxiliary module.

js_log lists what Node.js, Bun and Deno scripts did, in time order across processes.
"""

import ntpath

from lib.cuckoo.common.abstracts import Signature

MAX_DATA = 50
NETWORK_RECEIVE = ("http_response", "http_response_body", "tcp_receive", "ws_receive")


def _events(results):
    """The first events and, if the log was cut, the last ones, in time order."""
    js_log = results.get("js_log") or {}
    if not isinstance(js_log, dict):
        return []
    events = []
    for key in ("events", "last_events"):
        if isinstance(js_log.get(key), list):
            events += js_log[key]
    return [e for e in events if isinstance(e, dict)]


def _command_line(event):
    args = event.get("args") if isinstance(event.get("args"), list) else []
    return " ".join(str(part) for part in [event.get("command", "")] + args)


class JsSpawnsProcess(Signature):
    name = "js_spawns_process"
    description = "A Node.js, Bun or Deno script started a process"
    # Package managers and build scripts do this too.
    severity = 1
    categories = ["execution"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1059.007"]

    def run(self):
        for event in _events(self.results):
            if event.get("event") == "process_spawn" and len(self.data) < MAX_DATA:
                self.data.append({"pid": event.get("pid"), "api": event.get("api"), "command": _command_line(event)})
        return bool(self.data)


class JsDownloadExecute(Signature):
    name = "js_download_execute"
    description = "A Node.js, Bun or Deno script received network data, wrote a file and then ran it"
    severity = 3
    categories = ["dropper", "execution"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1059.007", "T1105"]

    def run(self):
        # Per process: once it has received network data, the files it writes; a later
        # process_spawn whose command line names one of them is a match.
        received = set()
        written = {}
        for event in _events(self.results):
            kind = event.get("event")
            pid = event.get("pid") if isinstance(event.get("pid"), (int, str)) else None
            if kind in NETWORK_RECEIVE:
                received.add(pid)
            elif kind in ("file_write", "file_copy", "file_move") and pid in received:
                path = str(event.get("dest") or event.get("path") or "")
                name = ntpath.basename(path).lower()
                if name:
                    written.setdefault(pid, {})[name] = path
            elif kind == "process_spawn" and pid in written:
                command = _command_line(event)
                lowered = command.lower()
                for name, path in written[pid].items():
                    if name in lowered and len(self.data) < MAX_DATA:
                        self.data.append({"pid": pid, "file": path, "command": command})
                        break
        return bool(self.data)


class JsEvalLargeCode(Signature):
    name = "js_eval_large_code"
    description = "A Node.js, Bun or Deno script passed a large string to eval()"
    severity = 2
    categories = ["obfuscation"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1027", "T1059.007"]

    # Only seen with the js_eval_hook task option.
    min_length = 1024

    def run(self):
        for event in _events(self.results):
            if event.get("event") != "eval":
                continue
            body = event.get("body") if isinstance(event.get("body"), dict) else {}
            text = str(body.get("text") or "")
            if (body.get("truncated") or len(text) >= self.min_length) and len(self.data) < MAX_DATA:
                self.data.append({"pid": event.get("pid"), "code": text[:256]})
        return bool(self.data)
