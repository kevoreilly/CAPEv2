import heapq
import json
import logging
import os
import re
from collections import deque

from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.path_utils import path_exists, path_read_file

log = logging.getLogger(__name__)

# The sample can write to the guest's log directory, so file names, the manifest and every
# event are untrusted. Names must also fit the web view's download URL.
LOG_NAME = re.compile(r"js_console_\d+_[a-z0-9]+\.log")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_DEPTH = 8
# Distinct event names counted; any others are counted under "_other".
MAX_EVENT_TYPES = 100


def _key(key):
    """Return key as MongoDB stores it: without NUL, dots or a leading $."""
    key = str(key).replace("\0", "").replace(".", "_")
    return "_" + key[1:] if key.startswith("$") else key


def _clean(value, depth=0):
    """Return value in a form MongoDB stores: keys without NUL, dots or a leading $, integers
    within int64, and nesting cut off at MAX_DEPTH."""
    if isinstance(value, dict):
        if depth >= MAX_DEPTH:
            return "<nested too deep>"
        return {_key(key): _clean(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item, depth + 1) for item in value] if depth < MAX_DEPTH else "<nested too deep>"
    if isinstance(value, int) and not isinstance(value, bool) and not -(2**63) <= value < 2**63:
        return str(value)
    return value


def _read_events(log_dir, name, stats):
    """Yield the JSON events of one per-process log, in order, counting lines that don't parse.

    The guest uploads logs while they are still being written, so a cut-off last line is normal.
    """
    first_init = True
    with open(os.path.join(log_dir, name), encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = _clean(json.loads(line))
            except (ValueError, RecursionError):
                stats["malformed_lines"] += 1
                continue
            if isinstance(event, dict):
                stats["total_events"] += 1
                # Only the interceptor's own first line describes the process; "log" marks it, and
                # is the web view's download link, which takes the name without extension.
                event.pop("log", None)
                if first_init and event.get("event") == "init":
                    event["log"] = name[: -len(".log")]
                    first_init = False
                yield event
            else:
                stats["malformed_lines"] += 1


class JsLogProcessing(Processing):
    """Merge the js_console auxiliary module's per-process logs into one timeline."""

    def run(self):
        self.key = "js_log"
        log_dir = os.path.join(self.aux_path, "js_console")
        if not path_exists(log_dir):
            return {}
        names = sorted(n for n in os.listdir(log_dir) if LOG_NAME.fullmatch(n))
        if not names:
            return {}

        max_entries = int(self.options.get("max_entries", 5000))
        max_size = int(self.options.get("max_size", 4 * 1024 * 1024))
        tail_entries = int(self.options.get("tail_entries", 500))
        # A quarter of max_size holds the last events, so a sample that logs in a loop doesn't
        # push everything after its first events out of the report.
        tail_max = max_size // 4 if tail_entries > 0 else 0
        head_max = max_size - tail_max
        stats = {"total_events": 0, "malformed_lines": 0}

        buffers = []
        manifest_path = os.path.join(log_dir, "js_buffers.json")
        if path_exists(manifest_path):
            try:
                manifest = json.loads(path_read_file(manifest_path, mode="text"))
            except (ValueError, OSError, RecursionError) as e:
                log.warning("js_log: cannot read %s: %s", manifest_path, e)
                manifest = []
            for entry in manifest if isinstance(manifest, list) else []:
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("stream"), str)
                    and isinstance(entry.get("sha256"), str)
                    and SHA256.fullmatch(entry["sha256"])
                    and isinstance(entry.get("bytes"), int)
                ):
                    buffers.append({"stream": entry["stream"], "sha256": entry["sha256"], "bytes": entry["bytes"]})
        sha256_by_stream = {b.get("stream"): b.get("sha256") for b in buffers}

        processes = []
        events = []
        counts = {}
        tail = deque()
        size = tail_size = 0
        truncated = False
        # Each log is in time order already; merging keeps memory to what the report keeps.
        streams = [_read_events(log_dir, name, stats) for name in names]
        for event in heapq.merge(*streams, key=lambda e: str(e.get("ts", ""))):
            if event.get("event") == "init" and "log" in event:
                # One per log file: kept even past the caps, so every process is listed.
                processes.append(event)
                size += len(json.dumps(event))
                continue
            name = _key(event.get("event"))[:64]
            if name not in counts and len(counts) >= MAX_EVENT_TYPES:
                name = "_other"
            counts[name] = counts.get(name, 0) + 1
            body = event.get("body")
            if isinstance(body, dict) and isinstance(body.get("stream"), str) and body["stream"] in sha256_by_stream:
                body["sha256"] = sha256_by_stream[body["stream"]]
            event_size = len(json.dumps(event))
            if not truncated and len(events) < max_entries and size + event_size <= head_max:
                events.append(event)
                size += event_size
                continue
            truncated = True
            if not tail_max:
                continue
            tail.append((event, event_size))
            tail_size += event_size
            while tail and (len(tail) > tail_entries or tail_size > tail_max):
                tail_size -= tail.popleft()[1]

        return {
            "processes": processes,
            "events": events,
            # The last events that didn't fit, oldest first; none of them is also in events.
            "last_events": [event for event, _ in tail],
            # A list, not a dict: a template looking up .items on a dict would get an event named "items".
            "event_counts": [{"event": name, "count": count} for name, count in sorted(counts.items(), key=lambda c: -c[1])],
            "buffers": buffers,
            "total_events": stats["total_events"],
            "malformed_lines": stats["malformed_lines"],
            "truncated": truncated,
        }
