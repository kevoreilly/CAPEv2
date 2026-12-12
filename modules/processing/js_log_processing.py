import heapq
import ipaddress
import json
import logging
import ntpath
import os
import re
from collections import deque
from urllib.parse import urlsplit

from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.network_utils import _norm_domain
from lib.cuckoo.common.path_utils import path_exists, path_read_file

log = logging.getLogger(__name__)

# The sample can write to the guest's log directory, so file names, the manifest and every
# event are untrusted. Names must also fit the web view's download URL.
LOG_NAME = re.compile(r"js_console_\d+_[a-z0-9]+\.log")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_DEPTH = 8
# Distinct event names counted; any others are counted under "_other".
MAX_EVENT_TYPES = 100
# Bounds on what merge_network adds to the network section: entries per list, answers per
# domain, headers per request, bytes of request and response text, and the longest URL or
# result text read. The text is stored twice (network.http and *_ex), so 2 MB at most.
MAX_MERGED = 1000
MAX_ANSWERS = 8
MAX_HEADERS = 50
MAX_HTTP_TEXT = 1024 * 1024
MAX_STR = 2048
HOSTNAME = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63}){0,126}")
IP_TOKEN = re.compile(r"[0-9A-Fa-f:.]{2,45}")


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


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip("[]")))
    except ValueError:
        return None


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return port if 0 < port < 65536 else None


def _hostname(value):
    host = _norm_domain(value[:MAX_STR]) if isinstance(value, str) else None
    # A numeric last label is a malformed IP address, not a name.
    if host and len(host) <= 253 and HOSTNAME.fullmatch(host) and not host.rsplit(".", 1)[-1].isdigit():
        return host
    return None


def _text(value, limit=512):
    """value as one line of at most limit characters, for the request and response text."""
    return " ".join(str(value).split())[:limit]


def _header_lines(headers):
    if not isinstance(headers, dict):
        return ""
    return "".join(f"{_text(k, 128)}: {_text(v)}\r\n" for k, v in list(headers.items())[:MAX_HEADERS])


class _NetworkEvents:
    """The DNS lookups, HTTP requests and connections the scripts logged, for the network section.

    Collected from every event, including those past the js_log caps, but bounded: each list
    keeps at most MAX_MERGED entries. Bodies are left out; they are in js_log.
    """

    def __init__(self):
        self.procs = {}  # log name -> process fields
        self.dns = {}  # domain -> {"proc", "answers"}
        self.domains = {}  # domain -> process fields, also from URLs and connections
        self.http = {}  # (host, path) -> its first request, so a polled URL takes one entry
        self.request_ids = {}  # (log name, request_id) -> (host, path); request_id restarts in each process
        self.http_text = 0
        self.tcp = {}  # (ip, port) -> process fields

    def add(self, log_name, event):
        kind = event.get("event")
        if kind == "init":
            exec_path = event.get("exec_path")
            name = ntpath.basename(exec_path)[:255] if isinstance(exec_path, str) else None
            pid = int(log_name.split("_")[2])  # digits only, but as many as the sample likes
            self.procs.setdefault(log_name, {"process_id": pid if pid < 2**32 else None, "process_name": name})
            return
        proc = self.procs.get(log_name, {"process_id": None, "process_name": None})
        if kind == "dns_query":
            host = _hostname(event.get("host"))
            if host and host not in self.dns and len(self.dns) < MAX_MERGED:
                self.dns[host] = {"proc": proc, "answers": []}
            self._domain(host, proc)
        elif kind == "dns_result":
            entry = self.dns.get(_hostname(event.get("host")))
            result = event.get("result")
            if entry and isinstance(result, dict) and isinstance(result.get("text"), str):
                for token in IP_TOKEN.findall(result["text"][:MAX_STR]):
                    ip = _ip(token)
                    if ip and ip not in entry["answers"] and len(entry["answers"]) < MAX_ANSWERS:
                        entry["answers"].append(ip)
        elif kind in ("http_request", "ws_connect"):
            self._url(log_name, event, proc)
        elif kind == "http_response":
            request_id = event.get("request_id")
            key = self.request_ids.pop((log_name, request_id), None) if isinstance(request_id, int) else None
            if key:
                request = self.http[key]
                request["status"] = _port(event.get("status")) or 0  # 1-65535 covers every status code
                response = f"HTTP/1.1 {request['status']} {_text(event.get('status_text', ''), 128)}\r\n"
                response += _header_lines(event.get("headers"))
                if self.http_text + len(response) <= MAX_HTTP_TEXT:
                    request["response"] = response
                    self.http_text += len(response)
        elif kind in ("tcp_connect", "tcp_endpoints"):
            host = event.get("remote_address") if kind == "tcp_endpoints" else event.get("host")
            port = _port(event.get("remote_port") if kind == "tcp_endpoints" else event.get("port"))
            self._endpoint(_ip(host), port, proc)
            self._domain(_hostname(host), proc)

    def _domain(self, host, proc):
        if host and host not in self.domains and len(self.domains) < MAX_MERGED:
            self.domains[host] = proc

    def _endpoint(self, ip, port, proc):
        if ip and port and (ip, port) not in self.tcp and len(self.tcp) < MAX_MERGED:
            self.tcp[(ip, port)] = proc

    def _url(self, log_name, event, proc):
        url = event.get("url")
        if not isinstance(url, str):
            return
        try:
            parts = urlsplit(url[:MAX_STR])
            host, port = parts.hostname, parts.port
        except ValueError:
            return
        if not host:
            return
        secure = parts.scheme in ("https", "wss")
        port = port or (443 if secure else 80)
        self._endpoint(_ip(host), port, proc)
        self._domain(_hostname(host), proc)
        request_id = event.get("request_id")
        if event.get("event") != "http_request" or parts.scheme not in ("http", "https") or not isinstance(request_id, int):
            return
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        key = (host, path)
        if key in self.http or len(self.http) >= MAX_MERGED:
            return
        method = _text(event.get("method") or "GET", 16).upper()
        text = f"{method} {path} HTTP/1.1\r\nHost: {_text(parts.netloc, 255)}\r\n" + _header_lines(event.get("headers"))
        if self.http_text + len(text) > MAX_HTTP_TEXT:
            return
        self.http_text += len(text)
        self.request_ids[(log_name, request_id)] = key
        self.http[key] = {
            "host": host,
            "port": port,
            "protocol": "https" if secure else "http",
            "uri": parts._replace(fragment="").geturl(),
            "path": path,
            "method": method,
            "request": text,
            **proc,
        }

    def merge(self, network):
        """Add what network doesn't already list, marked source js_log."""
        src = {"source": "js_log"}

        known = {_norm_domain(d.get("request")) for d in network.get("dns") or [] if isinstance(d, dict)}
        for domain, entry in self.dns.items():
            if domain not in known:
                answers = [{"type": "AAAA" if ":" in ip else "A", "data": ip} for ip in entry["answers"]]
                network.setdefault("dns", []).append({"request": domain, "type": "A", "answers": answers, **src, **entry["proc"]})

        known = {_norm_domain(d.get("domain")) for d in network.get("domains") or [] if isinstance(d, dict)}
        for domain, proc in self.domains.items():
            if domain not in known:
                answers = self.dns.get(domain, {}).get("answers") or [""]
                network.setdefault("domains", []).append({"domain": domain, "ip": answers[0], **src, **proc})

        ex_lists = ("http_ex", "https_ex")
        known = set()
        for entry in [e for key in ("http", *ex_lists) for e in network.get(key) or []]:
            if isinstance(entry, dict) and entry.get("host"):
                path = entry.get("path") or entry.get("uri") or "/"
                if "://" in path:
                    path = urlsplit(path)._replace(scheme="", netloc="").geturl() or "/"
                known.add((_norm_domain(str(entry["host"]).split(":")[0]), path))
        # The page shows the *_ex lists when there are any, else network.http.
        has_ex = any(network.get(key) for key in ex_lists)
        for request in self.http.values():
            if (_norm_domain(request["host"]), request["path"]) in known:
                continue
            known.add((_norm_domain(request["host"]), request["path"]))
            response = request.get("response", "")
            network.setdefault("http", []).append(
                {
                    "host": request["host"],
                    "port": request["port"],
                    "uri": request["uri"],
                    "path": request["path"],
                    "method": request["method"],
                    "data": request["request"],
                    **src,
                    "process_id": request["process_id"],
                    "process_name": request["process_name"],
                }
            )
            if has_ex:
                for key in ex_lists:
                    if not isinstance(network.get(key), list):
                        network[key] = []
                network[f"{request['protocol']}_ex"].append(
                    {
                        "protocol": request["protocol"],
                        "host": request["host"],
                        "dport": request["port"],
                        "uri": request["path"],
                        "method": request["method"],
                        "status": request.get("status", 0),
                        "request": request["request"],
                        "response": response,
                        **src,
                        "process_id": request["process_id"],
                        "process_name": request["process_name"],
                    }
                )

        known = {(t.get("dst"), t.get("dport")) for t in network.get("tcp") or [] if isinstance(t, dict)}
        for (ip, port), proc in self.tcp.items():
            if (ip, port) not in known:
                network.setdefault("tcp", []).append({"src": "", "sport": 0, "dst": ip, "dport": port, **src, **proc})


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
                yield name, event
            else:
                stats["malformed_lines"] += 1


class JsLogProcessing(Processing):
    """Merge the js_console auxiliary module's per-process logs into one timeline."""

    # After NetworkAnalysis (1), whose section merge_network adds to.
    order = 2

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
        network = _NetworkEvents()
        # Each log is in time order already; merging keeps memory to what the report keeps.
        streams = [_read_events(log_dir, name, stats) for name in names]
        for log_name, event in heapq.merge(*streams, key=lambda item: str(item[1].get("ts", ""))):
            if event.get("event") == "init" and "log" in event:
                # One per log file: kept even past the caps, so every process is listed.
                processes.append(event)
                network.add(log_name, event)
                size += len(json.dumps(event))
                continue
            name = _key(event.get("event"))[:64]
            if name not in counts and len(counts) >= MAX_EVENT_TYPES:
                name = "_other"
            counts[name] = counts.get(name, 0) + 1
            network.add(log_name, event)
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

        # Off by default: the log is written by the sample, and the network section feeds
        # signatures and exports. Without a PCAP there is no network section to add to.
        if self.options.get("merge_network") and isinstance((self.results or {}).get("network"), dict):
            network.merge(self.results["network"])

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
