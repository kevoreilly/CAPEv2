"""Signatures on the js_log section, from the js_console auxiliary module.

js_log lists what Node.js, Bun and Deno scripts did, in time order across processes.
"""

import base64
import ipaddress
import ntpath
import re
from urllib.parse import urlsplit

from lib.cuckoo.common.abstracts import Signature

MAX_DATA = 50
NETWORK_RECEIVE = ("http_response", "http_response_body", "tcp_receive", "ws_receive")
# Files that can be run or handed to a host. A name in a command line only counts as a reference to one of these.
EXEC_EXTENSIONS = (
    ".exe",
    ".dll",
    ".scr",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".msi",
    ".lnk",
    ".jar",
    ".pif",
)
SCRIPT_EXTENSIONS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
# Mail, DNS and web ports. Raw TCP on any other port is what a custom C2 channel usually looks like.
COMMON_PORTS = (25, 53, 80, 443, 465, 587, 993, 995)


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


def _text(value):
    return value if isinstance(value, str) else ""


def _pid(event):
    pid = event.get("pid")
    return pid if isinstance(pid, (int, str)) else None


def _ident(event):
    """The request or connection id, which ties a response or message to the request that began it."""
    for key in ("request_id", "conn_id"):
        if isinstance(event.get(key), (int, str)):
            return event[key]
    return None


def _path(value):
    """A Windows path in lower case with backslashes, for comparisons."""
    return _text(value).lower().replace("/", "\\")


def _host_path(url):
    try:
        parts = urlsplit(_text(url)[:2048])
    except ValueError:
        return "", ""
    return (parts.hostname or "").lower(), parts.path.lower()


def _in_domain(host, domain):
    return host == domain or host.endswith("." + domain)


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _public_ip(value):
    try:
        ip = ipaddress.ip_address(_text(value).strip("[]"))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def _processes(results):
    js_log = results.get("js_log") or {}
    if not isinstance(js_log, dict) or not isinstance(js_log.get("processes"), list):
        return []
    return [p for p in js_log["processes"] if isinstance(p, dict)]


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
                if name.endswith(EXEC_EXTENSIONS):
                    written.setdefault(pid, {})[name] = path
            elif kind == "process_spawn" and pid in written:
                command = _command_line(event)
                lowered = command.lower()
                for name, path in written[pid].items():
                    # Whole name only: "c.exe" is not in "abc.exe".
                    if re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", lowered) and len(self.data) < MAX_DATA:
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


class JsEvalDownloadedCode(Signature):
    name = "js_eval_downloaded_code"
    description = "A Node.js, Bun or Deno script ran with eval() the same code it had just received over the network"
    severity = 3
    categories = ["dropper", "execution"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1059.007", "T1105"]

    # The first characters are compared, which is enough to tell the code apart and still matches a payload
    # that fills in a tag after its start (inmem.mjs does). Needs the js_eval_hook task option for eval events.
    min_length = 64

    def run(self):
        # The URL of each request or connection, by (pid, id).
        urls = {}
        # (pid, first characters) of each response or message, with its URL. Order is not checked: Bun logs
        # a response body after the eval that runs it.
        received = {}
        evals = []
        for event in _events(self.results):
            kind = event.get("event")
            pid = _pid(event)
            key = (pid, _ident(event))
            body = event.get("body") if isinstance(event.get("body"), dict) else {}
            text = _text(body.get("text"))
            if kind in ("http_request", "ws_connect"):
                urls[key] = _text(event.get("url"))
            elif kind in ("http_response_body", "ws_receive"):
                if len(text) >= self.min_length:
                    received[(pid, text[: self.min_length])] = urls.get(key, "")
            elif kind == "eval" and len(text) >= self.min_length:
                evals.append((pid, text))
        for pid, text in evals:
            head = text[: self.min_length]
            if (pid, head) in received and len(self.data) < MAX_DATA:
                self.data.append({"pid": pid, "url": received[(pid, head)], "code": text[:256]})
        return bool(self.data)


STARTUP = "\\start menu\\programs\\startup\\"


class JsPersistence(Signature):
    name = "js_persistence"
    description = "A Node.js, Bun or Deno script added a startup entry, a scheduled task or a WMI event subscription"
    severity = 2
    categories = ["persistence"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1547.001", "T1053.005", "T1546.003", "T1547.009"]

    def run(self):
        for event in _events(self.results):
            if len(self.data) >= MAX_DATA:
                break
            kind = event.get("event")
            if kind in ("file_write", "file_copy", "file_move"):
                path = _text(event.get("dest")) or _text(event.get("path"))
                if STARTUP in _path(path):
                    self.data.append({"pid": _pid(event), "file": path})
            elif kind == "process_spawn":
                command = _command_line(event)
                lowered = command.lower()
                # A Run or RunOnce key being added, a scheduled task created, or a WMI consumer or filter.
                if (
                    re.search(r"\breg(\.exe)?\s+add\b.*currentversion\\run", lowered)
                    or re.search(r"\bschtasks(\.exe)?\b.*\s/create\b", lowered)
                    or any(
                        term in lowered
                        for term in ("register-scheduledtask", "new-scheduledtask", "__eventfilter", "eventconsumer")
                    )
                ):
                    self.data.append({"pid": _pid(event), "command": command})
        return bool(self.data)


LOLBIN = (
    (r"\bmshta(\.exe)?\b", "mshta"),
    (r"\bregsvr32(\.exe)?\b.*(/i:|scrobj|https?:)", "regsvr32 with a scriptlet or URL"),
    (
        r"\brundll32(\.exe)?\b.*(javascript:|https?:|url\.dll|\\temp\\|\\appdata\\)",
        "rundll32 with a script, URL or file in a user folder",
    ),
    (r"\bcertutil(\.exe)?\b.*(-urlcache|-decode)", "certutil download or decode"),
    (r"\bbitsadmin(\.exe)?\b.*/(transfer|addfile)", "bitsadmin transfer"),
    (r"\b(wscript|cscript)(\.exe)?\b.*(\\temp\\|\\appdata\\|\\public\\)", "script run from a user folder"),
)
ENCODED = re.compile(r"(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+(\S+)", re.IGNORECASE)


def _decode_ps(arg):
    """The script in a PowerShell -EncodedCommand argument: base64 of UTF-16LE text."""
    try:
        return base64.b64decode(arg).decode("utf-16-le", "ignore").lower()
    except ValueError:
        return ""


def _cradle(script):
    """PowerShell that runs code it fetches, or pipes a string to iex."""
    if re.search(r"\biex\b|invoke-expression|downloadstring", script):
        return True
    return (
        "http" in script
        and re.search(r"downloadfile|downloaddata|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient", script) is not None
    )


class JsLolbinSpawn(Signature):
    name = "js_lolbin_spawn"
    description = "A Node.js, Bun or Deno script ran a Windows tool or PowerShell in a way malware often uses to run or fetch code"
    # Raised to 3 when PowerShell downloads or runs code.
    severity = 2
    categories = ["execution", "dropper"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1218", "T1059.001", "T1059.005", "T1105", "T1140", "T1197"]

    def run(self):
        for event in _events(self.results):
            if event.get("event") != "process_spawn" or len(self.data) >= MAX_DATA:
                continue
            command = _command_line(event)
            lowered = command.lower()
            reason = next((label for pattern, label in LOLBIN if re.search(pattern, lowered)), None)
            if re.search(r"\b(powershell|pwsh)(\.exe)?\b", lowered):
                encoded = ENCODED.search(command)
                # The decoded script is checked too: an encoded command line only shows base64.
                script = lowered + " " + (_decode_ps(encoded.group(1)) if encoded else "")
                if _cradle(script):
                    reason = "PowerShell download or script cradle"
                    self.severity = 3
                elif encoded:
                    reason = reason or "PowerShell encoded command"
            if reason:
                self.data.append({"pid": _pid(event), "reason": reason, "command": command})
        return bool(self.data)


DISCOVERY = re.compile(
    r"\b(whoami|systeminfo|tasklist|ipconfig|netstat|wmic|nltest|arp|hostname|quser|qwinsta|getmac|net(?:\.exe)? (?:user|localgroup|group|view))\b"
)


class JsDiscovery(Signature):
    name = "js_discovery"
    description = "A Node.js, Bun or Deno script ran several system discovery commands"
    severity = 1
    categories = ["discovery"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1082", "T1016", "T1033", "T1057", "T1049", "T1047", "T1087"]

    # One or two of these are common in installers and build tools; three or more in one process is not.
    min_tools = 3

    def run(self):
        found = {}  # pid -> the discovery tools seen in its commands
        for event in _events(self.results):
            if event.get("event") != "process_spawn":
                continue
            pid = _pid(event)
            tools = found.setdefault(pid, set())
            before = len(tools)
            tools.update(match.group(1) for match in DISCOVERY.finditer(_command_line(event).lower()))
            # Reported once, when the process reaches the threshold.
            if before < self.min_tools <= len(tools) and len(self.data) < MAX_DATA:
                self.data.append({"pid": pid, "tools": sorted(tools)})
        return bool(self.data)


BROWSER_DATA = (
    "\\google\\chrome\\user data\\",
    "\\microsoft\\edge\\user data\\",
    "\\bravesoftware\\",
    "\\opera software\\",
    "\\yandex\\yandexbrowser\\user data\\",
    "\\mozilla\\firefox\\profiles\\",
)
BROWSER_FILES = ("login data", "cookies", "web data", "local state", "logins.json", "key4.db", "key3.db", "cookies.sqlite")
WALLET_CHAT = (
    "\\local extension settings\\nkbihfbeogaeaoehlefnkodbefgpgknn",  # MetaMask
    "\\exodus\\",
    "\\electrum\\wallets",
    "\\ethereum\\keystore",
    "\\atomic wallet\\",
    "\\discord\\local storage\\leveldb",
    "\\telegram desktop\\tdata",
)


class JsCredentialAccess(Signature):
    name = "js_credential_access"
    description = "A Node.js, Bun or Deno script copied browser passwords or cookies, wallet files, or chat client data"
    severity = 3
    categories = ["stealer"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1555.003", "T1539", "T1005", "T1074.001"]

    def run(self):
        for event in _events(self.results):
            if len(self.data) >= MAX_DATA:
                break
            kind = event.get("event")
            if kind in ("file_copy", "file_move"):
                # Reads are not logged, so the source of a copy or move is the signal.
                source = _text(event.get("path"))
                if _credential_path(_path(source)):
                    self.data.append({"pid": _pid(event), "file": source, "dest": _text(event.get("dest"))})
            elif kind == "process_spawn":
                command = _command_line(event)
                if re.search(r"\b(copy|xcopy|robocopy|move)\b", command.lower()) and _credential_path(_path(command)):
                    self.data.append({"pid": _pid(event), "command": command})
        return bool(self.data)


def _credential_path(text):
    """Whether text (lower case, backslashes) names a browser secret file, a wallet, or chat client data."""
    if any(marker in text for marker in WALLET_CHAT):
        return True
    return any(marker in text for marker in BROWSER_DATA) and any("\\" + name in text for name in BROWSER_FILES)


# Channels a script uses to send data out. A prefix limits a host to requests whose path starts with it;
# None matches any request, DNS lookup or connection to the host. Bare DNS lookups of bot APIs and
# webhooks are not matched: that is a lot of legitimate software.
CHANNELS = (
    ("api.telegram.org", "/bot"),
    ("discord.com", "/api/webhooks/"),
    ("discordapp.com", "/api/webhooks/"),
    ("pastebin.com", "/api/api_post.php"),
    ("ngrok.io", None),
    ("ngrok-free.app", None),
    ("ngrok.app", None),
    ("trycloudflare.com", None),
    ("serveo.net", None),
    ("localhost.run", None),
    ("transfer.sh", None),
    ("file.io", None),
    ("gofile.io", None),
)


class JsExfilChannel(Signature):
    name = "js_exfil_channel"
    description = "A Node.js, Bun or Deno script contacted a bot API, webhook, paste site, file-sharing site or tunnel"
    severity = 2
    categories = ["exfiltration"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1567", "T1102", "T1572"]

    def run(self):
        seen = set()
        for event in _events(self.results):
            kind = event.get("event")
            if kind not in ("http_request", "ws_connect", "dns_query", "tcp_connect") or len(self.data) >= MAX_DATA:
                continue
            if kind in ("http_request", "ws_connect"):
                host, path = _host_path(event.get("url"))
            else:
                host, path = _text(event.get("host")).lower(), ""
            for domain, prefix in CHANNELS:
                if _in_domain(host, domain) and (prefix is None or (kind == "http_request" and path.startswith(prefix))):
                    if (host, path) not in seen:
                        seen.add((host, path))
                        self.data.append({"pid": _pid(event), "channel": domain, "target": _text(event.get("url")) or host})
                    break
        return bool(self.data)


class JsSelfDelete(Signature):
    name = "js_self_delete"
    description = "A Node.js, Bun or Deno script deleted the script it was started with"
    severity = 2
    categories = ["evasion"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1070.004"]

    def run(self):
        scripts = {}  # pid -> the script the process was started with
        for process in _processes(self.results):
            argv = process.get("argv")
            pid = _pid(process)
            if pid is not None and isinstance(argv, list) and len(argv) > 1 and _text(argv[1]).lower().endswith(SCRIPT_EXTENSIONS):
                scripts[pid] = _text(argv[1])
        for event in _events(self.results):
            pid = _pid(event)
            if event.get("event") != "file_delete" or pid not in scripts or len(self.data) >= MAX_DATA:
                continue
            path = _text(event.get("path"))
            script = scripts[pid]
            if ntpath.isabs(script):
                same = ntpath.normcase(path) == ntpath.normcase(script)
            else:
                same = ntpath.basename(ntpath.normcase(path)) == ntpath.basename(ntpath.normcase(script))
            if same:
                self.data.append({"pid": pid, "file": path})
        return bool(self.data)


class JsRawTcp(Signature):
    name = "js_raw_tcp"
    description = "A Node.js, Bun or Deno script sent data over TCP to a public IP address on an uncommon port"
    severity = 2
    categories = ["command"]
    authors = ["enzok"]
    minimum = "1.3"
    evented = False
    ttps = ["T1095", "T1571"]

    def run(self):
        # (pid, conn_id) -> (ip, port) for connections to a public IP literal on an uncommon port.
        targets = {}
        for event in _events(self.results):
            kind = event.get("event")
            key = (_pid(event), _ident(event))
            if kind == "tcp_connect":
                ip, port = _public_ip(event.get("host")), _port(event.get("port"))
                if ip and port and port not in COMMON_PORTS:
                    targets[key] = (ip, port)
            elif kind == "tcp_send" and key in targets and len(self.data) < MAX_DATA:
                ip, port = targets.pop(key)
                self.data.append({"pid": key[0], "ip": ip, "port": port})
        return bool(self.data)
