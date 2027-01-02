# Copyright (C) 2010-2015 Cuckoo Foundation, 2016-2026 CAPE developers.
# This file is part of CAPE Sandbox - http://www.capesandbox.com
# See the file 'docs/LICENSE' for copying permission.

"""Script content analysis for the ``scripts`` processing module.

Collects the script content a sample executes, from every source CAPE has,
reassembles it, links the layers and recovers what the code decodes.

Sources (PowerShell):
  * Script block logging (event 4104) from the evtx auxiliary export, both
    Microsoft-Windows-PowerShell/Operational and PowerShellCore/Operational.
    Multi-part blocks are reassembled by ScriptBlockId and MessageNumber.
  * AMSI content: AMSI ETW event 1101 (amsi_etw auxiliary) and capemon
    AmsiScanBuffer/AmsiScanString dumps (amsidump=1, CAPE payload types
    0x6A/0x6B).
  * -EncodedCommand arguments from process creation events in the evtx export
    (Sysmon event 1, Security event 4688).

Sources (JScript, VBScript):
  * AMSI ETW content with the jscript/vbscript app name, capemon amsidump
    buffers from wscript/cscript/mshta (language guessed from the content),
    mshta "javascript:" / "vbscript:" command lines and a submitted .js/.vbs.
  * String building: "a" + "b", String.fromCharCode, Chr()/ChrW() & ...,
    StrReverse, Array(...) byte lists.

Sources (.NET):
  * Assemblies passed to AMSI by Assembly.Load(byte[]) (.NET 4.8+), from AMSI
    ETW (DotNet/coreclr, saved with amsi_etw_assemblies=1; cut short above the
    ETW event size) and capemon amsidump buffers that are PE files.

Layers are linked when one layer's decoded content (or a string literal in it)
is another layer's text. Decoding is static: it never runs anything. The decode
steps are read from the script (FromBase64String, GzipStream, DeflateStream,
reversal, -bxor keys, simple string building), with blind fallbacks for
base64, reversed base64, gzip, deflate and single-byte XOR to a PE header.

Short or text output is kept as decoded strings. Larger binary output is a
payload candidate: known file types are accepted as payloads, anything else is
accepted as shellcode only when it disassembles as a coherent block of code
from its start, otherwise it is rejected.

The module records facts only. Detection belongs in signatures.
"""

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from contextlib import suppress
from datetime import datetime, timedelta, timezone

log = logging.getLogger(__name__)

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

try:
    import pefile

    HAVE_PEFILE = True
except ImportError:
    HAVE_PEFILE = False

try:
    import magic

    HAVE_MAGIC = True
except ImportError:
    HAVE_MAGIC = False

try:
    from evtx import PyEvtxParser  # evtx-rs

    HAVE_EVTX_RS = True
except ImportError:
    HAVE_EVTX_RS = False
    PyEvtxParser = None

try:
    import Evtx.Evtx as EvtxParser  # python-evtx

    HAVE_EVTX = True
except ImportError:
    HAVE_EVTX = False

# Keep the code-validity vocabulary identical to static_shellcode_check
try:
    from lib.cuckoo.common.integrations.shellcode_check import (
        COND_BRANCHES,
        CORE_MNEMONICS,
        FAR_TRANSFERS,
        RARE_MNEMONICS,
        SEED_PATTERNS,
    )
except Exception:  # pragma: no cover - fallback when shellcode_check is unavailable
    RARE_MNEMONICS = frozenset(
        "in out insb insw insd outsb outsw outsd hlt cli sti iret iretd iretq int1 arpl bound les lds into "
        "aaa aas daa das aam aad salc xlatb lgdt lidt lldt ltr clts rdmsr wrmsr invd wbinvd invlpg rsm lmsw "
        "sgdt sidt sldt lar lsl verr verw lss lfs lgs".split()
    )
    FAR_TRANSFERS = frozenset({"retf", "retfq", "ljmp", "lcall"})
    COND_BRANCHES = frozenset("ja jae jb jbe je jg jge jl jle jne jno jnp jns jo jp js jcxz jecxz jrcxz loop loope loopne".split())
    CORE_MNEMONICS = frozenset(
        "mov push pop call lea cmp test jmp ret xor sub movzx movsx movsxd shl shr sar imul nop inc dec cdq "
        "cqo leave lodsb lodsd stosb stosd ror rol xchg int3 sete setne cmove cmovne movabs movaps movups "
        "movdqa movdqu movq movd pushal popal pushfd popfd neg not bt div idiv mul syscall add and or".split()
    )
    SEED_PATTERNS = [
        re.compile(rb"\xfc\x48\x83\xe4\xf0"),
        re.compile(rb"\xfc\xe8.\x00\x00\x00", re.S),
        re.compile(rb"\xe8\x00\x00\x00\x00[\x58-\x5f]"),
        re.compile(rb"\x64\xa1\x30\x00\x00\x00"),
        re.compile(rb"\x65[\x48\x4c]\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x60\x00\x00\x00"),
    ]

# CAPE payload type codes for content recovered from scripts (host side only)
# Script engines: label, file extension for stored layers, and payload type codes
# (payload, shellcode). The engine is part of the payload type name.
ENGINES = {
    "powershell": {"label": "PowerShell", "ext": ".ps1", "codes": (0x2010, 0x2011)},
    "jscript": {"label": "JScript", "ext": ".js", "codes": (0x2012, 0x2013)},
    "vbscript": {"label": "VBScript", "ext": ".vbs", "codes": (0x2014, 0x2015)},
}
SCRIPT_PAYLOAD, SCRIPT_SHELLCODE = ENGINES["powershell"]["codes"]
SCRIPT_ENGINE = ENGINES["powershell"]["label"]
# .NET assemblies loaded from memory (Assembly.Load(byte[])), captured through AMSI
DOTNET_ASSEMBLY = 0x2016
SCRIPTS_CODE_MAPPING = {}
for _engine in ENGINES.values():
    SCRIPTS_CODE_MAPPING[_engine["codes"][0]] = f"{_engine['label']} Script Extracted Payload"
    SCRIPTS_CODE_MAPPING[_engine["codes"][1]] = f"{_engine['label']} Script Extracted Shellcode"
SCRIPTS_CODE_MAPPING[DOTNET_ASSEMBLY] = ".NET Assembly (AMSI)"
SCRIPT_SHELLCODE_CODES = tuple(engine["codes"][1] for engine in ENGINES.values())
# capemon AMSI dump types (see code_mapping in modules/processing/CAPE.py)
AMSI_DUMP_CODES = (0x6A, 0x6B)

PS_CHANNELS = ("Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational")
PS_IMAGES = ("powershell.exe", "pwsh.exe", "powershell_ise.exe")
# hosts that run JScript and VBScript (Windows Script Host, HTML applications)
WSH_IMAGES = ("wscript.exe", "cscript.exe", "mshta.exe")
DOTNET_APPS = ("dotnet", "coreclr")
EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

DEFAULTS = {
    # decoded binary content at least this size is a payload candidate; smaller is kept as a string
    "min_payload_size": 512,
    # characters of each layer's text kept in the report (the full text is always stored on disk)
    "max_report_text": 1048576,
    # decoded strings kept per layer, and characters kept of each
    "max_strings": 200,
    "max_string_len": 4096,
    # raw events kept in the report
    "max_events": 5000,
    # decode recursion depth (decoded text is searched for further encoded content)
    "max_depth": 4,
}
# cap gzip/zlib/deflate expansion to prevent decompression bombs OOMing processing
MAX_DECOMPRESSED_SIZE = 32 * 1024 * 1024
# reject attacker-controlled -replace patterns with nested quantifiers (ReDoS)
_UNSAFE_REGEX_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?{]")
_CS_DISASSEMBLERS = {}

# Script blocks PowerShell logs for its own housekeeping
BENIGN_BLOCKS = frozenset(
    {
        "prompt",
        "exit",
        "$global:?",
        "{ set-strictmode -version 1; $_.psmessagedetails }",
        "{ set-strictmode -version 1; $_.errorcategory_message }",
        "{ set-strictmode -version 1; $_.origininfo }",
        "{ set-strictmode -version 1; $this.exception.innerexception.psmessagedetails }",
        "{ set-strictmode -version 1; $_.errorcategory_activity }",
        "{ set-strictmode -version 1; $_.errorcategory_reason }",
        "{ set-strictmode -version 1; $_.errorcategory_targetname }",
        "{ set-strictmode -version 1; $_.errorcategory_targettype }",
        "{ set-strictmode -version 1; $_.errorcategory_targettypename }",
    }
)
BENIGN_PATH_RE = re.compile(
    r"^(?:[a-z]:\\windows\\system32\\windowspowershell\\v1\.0\\modules\\|"
    r"[a-z]:\\windows\\syswow64\\windowspowershell\\v1\.0\\modules\\|"
    r"[a-z]:\\program files( \(x86\))?\\(?:windowspowershell|powershell)\\)",
    re.I,
)

# -EncodedCommand accepts any unique prefix (-e, -ec, -enc ...) and /, - or dash characters
ENCODED_CMD_RE = re.compile(
    r"(?:^|\s)[-/\u2013\u2014\u2015](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
    r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?([A-Za-z0-9+/=]{8,})",
    re.I,
)

B64_RE = re.compile(r"^[A-Za-z0-9+/\-_]+={0,2}$")
HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")
NUM_ARRAY_RE = re.compile(r"(?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){15,}(?:0x[0-9a-fA-F]{1,2}|\d{1,3})")
CHAR_CONCAT_RE = re.compile(r"(?:\[char\]\s*(?:0x[0-9a-fA-F]+|\d+)\s*\+?\s*){4,}", re.I)
CHAR_ITEM_RE = re.compile(r"\[char\]\s*(0x[0-9a-fA-F]+|\d+)", re.I)
SQ_RE = re.compile(r"'((?:[^']|'')*)'")
DQ_RE = re.compile(r'"((?:[^"`]|`.|"")*)"', re.S)
HERE_SQ_RE = re.compile(r"@'\r?\n(.*?)\r?\n'@", re.S)
HERE_DQ_RE = re.compile(r'@"\r?\n(.*?)\r?\n"@', re.S)
ASSIGN_RE = re.compile(r"^\s*\$(?:script:|global:|local:)?([A-Za-z_][\w]*)\s*(\+?=)\s*(.+?)\s*$", re.S)
XOR_INT_RE = re.compile(r"-bxor\s*\(?\s*(0x[0-9a-fA-F]+|\d+)\b", re.I)
XOR_VAR_RE = re.compile(r"-bxor\s*\$([A-Za-z_]\w*)", re.I)

# decode hints read from the script that holds the blob
HINTS = {
    "base64": re.compile(r"frombase64|base64string|convert\]::frombase64", re.I),
    "gzip": re.compile(r"gzipstream|compression\.gzip|\bgzip\b", re.I),
    "deflate": re.compile(r"deflatestream|compression\.deflate", re.I),
    "reverse": re.compile(r"\]::reverse\(|\.reverse\(\)|\[\s*-\s*1\s*\.\.|\[\s*\(\s*-\s*1\s*\)\s*\.\.|\breverse\b", re.I),
    "xor": re.compile(r"-bxor", re.I),
}

# libmagic matches weak signatures on random bytes (Targa, MPEG ...): only accept clear formats
KNOWN_TYPE_RE = re.compile(
    r"^(?:PE32|MS-DOS executable|ELF |Zip archive|Java archive|Microsoft (?:Word|Excel|PowerPoint|OOXML|Cabinet)|"
    r"RAR archive|7-zip archive|gzip compressed|bzip2 compressed|XZ compressed|Composite Document File|PDF document|"
    r"Rich Text Format|MS Windows shortcut|Mach-O|ISO 9660|PNG image|JPEG image|GIF image)"
)


# --------------------------------------------------------------------------- helpers


def normalise(text):
    """Text form used to compare the same script seen by different sources."""
    return re.sub(r"\s+", " ", (text or "").replace("\x00", "")).strip()


def text_hash(text):
    return hashlib.sha256(normalise(text).encode("utf-8", "replace")).hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def is_printable_text(data, threshold=0.9):
    if not data:
        return False
    sample = data[:4096]
    good = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(sample) >= threshold


def looks_utf16le(data):
    if len(data) < 4 or len(data) % 2:
        return False
    sample = data[:4096]
    zeros = sum(1 for b in sample[1::2] if b == 0)
    return zeros / max(1, len(sample) // 2) >= 0.9 and is_printable_text(sample[0::2], 0.85)


def bytes_to_text(data):
    """Return text for byte content that is text (UTF-16LE or UTF-8/ASCII), else None."""
    if data[:2] == b"\xff\xfe":
        data = data[2:]
        with suppress(UnicodeDecodeError):
            return data.decode("utf-16le")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    if looks_utf16le(data):
        with suppress(UnicodeDecodeError):
            return data.decode("utf-16le")
    if is_printable_text(data):
        return data.decode("utf-8", "replace")
    return None


def parse_time(value):
    """Normalise event timestamps to 'YYYY-MM-DD HH:MM:SS.ffffff'."""
    if not value:
        return ""
    value = str(value).strip().replace("T", " ").rstrip("Z")
    value = re.sub(r"[+-]\d\d:\d\d$", "", value)
    if "." in value:
        head, frac = value.split(".", 1)
        value = f"{head}.{(frac + '000000')[:6]}"
    return value


def filetime_to_str(ts):
    with suppress(Exception):
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(ts) / 10)
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    return ""


def _int(value, default=0):
    with suppress(Exception):
        value = str(value).strip()
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    return default


# --------------------------------------------------------------------------- evtx


def _record_from_json(d):
    """Map an evtx-rs JSON record to {eid, channel, record_id, time, pid, data}."""
    ev = d.get("Event") or {}
    sysd = ev.get("System") or {}
    eid = sysd.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text") if eid.get("#text") is not None else eid.get("@_value")
    tc = sysd.get("TimeCreated") or {}
    raw_t = (tc.get("#attributes") or {}).get("SystemTime", "") if isinstance(tc, dict) else str(tc)
    execution = sysd.get("Execution") or {}
    pid = (execution.get("#attributes") or {}).get("ProcessID", 0) if isinstance(execution, dict) else 0
    data = ev.get("EventData") or {}
    if not isinstance(data, dict):
        data = {}
    data = {k: ("" if v is None else str(v)) for k, v in data.items() if not str(k).startswith("#")}
    return {
        "eid": str(eid) if eid is not None else "",
        "channel": str(sysd.get("Channel") or ""),
        "record_id": _int(sysd.get("EventRecordID")),
        "time": parse_time(raw_t),
        "pid": _int(pid),
        "data": data,
    }


def _record_from_xml(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    sys_elem = root.find(EVT_NS + "System")
    if sys_elem is None:
        return None

    def _text(tag):
        el = sys_elem.find(EVT_NS + tag)
        return el.text if el is not None and el.text else ""

    tc = sys_elem.find(EVT_NS + "TimeCreated")
    ex = sys_elem.find(EVT_NS + "Execution")
    data = {}
    ed = root.find(EVT_NS + "EventData")
    if ed is not None:
        for item in ed.findall(EVT_NS + "Data"):
            name = item.get("Name")
            if name:
                data[name] = item.text or ""
    return {
        "eid": _text("EventID"),
        "channel": _text("Channel"),
        "record_id": _int(_text("EventRecordID")),
        "time": parse_time(tc.get("SystemTime", "") if tc is not None else ""),
        "pid": _int(ex.get("ProcessID", 0) if ex is not None else 0),
        "data": data,
    }


def iter_evtx_records(evtx_path, wanted_eids):
    wanted = {str(e) for e in wanted_eids}
    if HAVE_EVTX_RS:
        try:
            parser = PyEvtxParser(evtx_path)
            for rec in parser.records_json():
                try:
                    out = _record_from_json(json.loads(rec["data"]))
                except Exception:
                    continue
                if out["eid"] in wanted:
                    yield out
            return
        except Exception as e:
            log.debug("evtx-rs failed for %s: %s, trying python-evtx", evtx_path, e)
    if not HAVE_EVTX:
        return
    try:
        with EvtxParser.Evtx(evtx_path) as ef:
            for rec in ef.records():
                try:
                    out = _record_from_xml(rec.xml())
                except Exception:
                    continue
                if out and out["eid"] in wanted:
                    yield out
    except Exception:
        log.debug("python-evtx failed for %s", evtx_path, exc_info=True)


def read_evtx_zip(zip_path, tmp_dir):
    """Return (ps_events, process_events) from the evtx auxiliary export.

    ps_events: 4104 records from the PowerShell operational channels.
    process_events: Sysmon 1 / Security 4688 records (command lines).
    """
    ps_events, proc_events = [], []
    if not os.path.exists(zip_path):
        return ps_events, proc_events
    if not (HAVE_EVTX_RS or HAVE_EVTX):
        log.warning(
            "scripts: %s exists but no evtx parser is installed on the host: install evtx (evtx-rs) or python-evtx", zip_path
        )
        return ps_events, proc_events
    real_tmp = os.path.realpath(tmp_dir)
    with zipfile.ZipFile(zip_path) as zf:
        for member in sorted(zf.namelist()):
            name = member.replace("%4", "/")
            # snapshot exports are named "<snapshot>_<channel>.evtx"
            channel = re.sub(r"^\d+_", "", os.path.basename(member)).replace("%4", "/")
            if "PowerShell" in name and "Operational" in name:
                wanted = ("4104",)
                target_list = ps_events
            elif "Sysmon" in name:
                wanted = ("1",)
                target_list = proc_events
            elif channel == "Security.evtx":
                wanted = ("4688",)
                target_list = proc_events
            else:
                continue
            target = os.path.realpath(os.path.join(tmp_dir, member))
            if not target.startswith(real_tmp + os.sep):
                log.warning("Skipping evtx zip entry outside the temp dir: %s", member)
                continue
            zf.extract(member, tmp_dir)
            target_list.extend(iter_evtx_records(target, wanted))
            with suppress(OSError):
                os.unlink(target)
    return ps_events, proc_events


# --------------------------------------------------------------------------- sources


def collect_processes(proc_events):
    """pid -> {image, command_line, time} from Sysmon 1 / Security 4688."""
    procs = {}
    for ev in proc_events:
        data = ev["data"]
        if ev["eid"] == "1":
            pid = _int(data.get("ProcessId"))
            image = data.get("Image", "")
            when = parse_time(data.get("UtcTime")) or ev["time"]
        else:
            pid = _int(data.get("NewProcessId"))
            image = data.get("NewProcessName", "")
            when = ev["time"]
        if pid:
            procs[pid] = {"image": image, "command_line": data.get("CommandLine", ""), "time": when}
    return procs


def _as_str(value):
    """Monitor log strings arrive as bytes; evtx strings as str."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return "" if value is None else str(value)


class _EnvironReader:
    """Minimal BsonParser target: keeps the process and environment messages of one log."""

    class Done(Exception):
        pass

    def __init__(self, fh):
        self.fh = fh
        self.info = {}

    def read(self, size):
        return self.fh.read(size)

    def seek(self, *args):
        return self.fh.seek(*args)

    def log_process(self, context, vmtime, pid, ppid, modulepath, procname):
        self.info.update({"pid": pid, "image": _as_str(modulepath), "time": vmtime.strftime("%Y-%m-%d %H:%M:%S.%f")})

    def log_environ(self, context, environdict):
        self.info["command_line"] = _as_str(environdict.get("CommandLine"))
        raise self.Done()

    def log_thread(self, *args, **kwargs):
        pass

    def log_anomaly(self, *args, **kwargs):
        pass

    def log_call(self, *args, **kwargs):
        pass


def collect_monitor_processes(logs_path, max_messages=5000):
    """pid -> {image, command_line, time} from the monitor's behaviour logs.

    Reads each logs/*.bson only until its __environ__ message (sent right after
    __process__), so the full command line is available without the evtx module.
    """
    procs = {}
    if not os.path.isdir(logs_path):
        return procs
    try:
        from lib.cuckoo.common.netlog import BsonParser
    except Exception as e:  # pragma: no cover
        log.debug("scripts: BsonParser unavailable: %s", e)
        return procs
    for file_name in sorted(os.listdir(logs_path)):
        if not file_name.endswith(".bson"):
            continue
        with suppress(OSError), open(os.path.join(logs_path, file_name), "rb") as fh:
            reader = _EnvironReader(fh)
            parser = BsonParser(reader)
            try:
                for _ in range(max_messages):
                    if not parser.read_next_message():
                        break
            except _EnvironReader.Done:
                pass
            except Exception as e:
                log.debug("scripts: could not read %s: %s", file_name, e)
            pid = reader.info.get("pid")
            if pid and reader.info.get("command_line"):
                procs[int(pid)] = {
                    "image": reader.info.get("image", ""),
                    "command_line": reader.info["command_line"],
                    "time": reader.info.get("time", ""),
                }
    return procs


def decode_encoded_command(command_line, with_raw=False):
    """Text of an -EncodedCommand argument (with_raw: (text, decoded UTF-16LE bytes))."""
    match = ENCODED_CMD_RE.search(command_line or "")
    if match:
        blob = match.group(1)
        blob += "=" * (-len(blob) % 4)
        with suppress(binascii.Error, ValueError):
            raw = base64.b64decode(blob, validate=False)
            text = raw.decode("utf-16le", "replace").strip("\x00")
            if text.strip():
                return (text, raw) if with_raw else text
    return (None, None) if with_raw else None


MSHTA_INLINE_RE = re.compile(r"\b(javascript|vbscript)\s*:\s*(.+)$", re.I | re.S)


def decode_mshta_inline(command_line):
    """(engine, code) for mshta "javascript:..." / "vbscript:..." command lines, else (None, None)."""
    match = MSHTA_INLINE_RE.search(command_line or "")
    if not match:
        return None, None
    code = match.group(2).strip()
    if len(code) >= 2 and code[-1] in "\"'" and code.count(code[-1]) % 2:
        code = code[:-1].rstrip()  # closing quote of the quoted argument
    if not code:
        return None, None
    return ("jscript" if match.group(1).lower() == "javascript" else "vbscript"), code


_VBS_HINTS = re.compile(
    r"(?im)^\s*(?:dim|set|sub|end sub|function .*\)\s*$|end function|on error resume next|wscript\.(?:createobject|echo)|createobject\()|\bthen\b|&\s*chrw?\(|\bnext\b"
)
_JS_HINTS = re.compile(r"(?m)\bvar\s|\bfunction\s*\w*\s*\(|new\s+ActiveXObject|;\s*$|\}|String\.fromCharCode|===?|\bthis\.")


def guess_wsh_language(text):
    """jscript or vbscript for content from a WSH/mshta process (AMSI buffers carry no app name)."""
    vbs = len(_VBS_HINTS.findall(text))
    js = len(_JS_HINTS.findall(text))
    return "vbscript" if vbs > js else "jscript"


def classify_amsi_app(app):
    """Engine for an AMSI ETW app name: powershell, jscript, vbscript, dotnet or None (not handled yet)."""
    name = str(app or "").lower()
    if name.startswith("powershell"):
        return "powershell"
    if name in DOTNET_APPS:
        return "dotnet"
    if "jscript" in name:
        return "jscript"
    if "vbscript" in name:
        return "vbscript"
    return None


def normalise_for_yara(data):
    """Encoding-only normalisation of a layer for YARA: UTF-16LE to UTF-8, nulls
    removed, line endings to \\n. Nothing that changes the script's meaning
    (no case folding, backticks and other escapes are kept)."""
    if data[:2] == b"\xff\xfe" or looks_utf16le(data[: len(data) - (len(data) % 2)]):
        body = data[2:] if data[:2] == b"\xff\xfe" else data
        body = body[: len(body) - (len(body) % 2)]
        data = body.decode("utf-16le", "replace").encode("utf-8", "replace")
    data = data.replace(b"\x00", b"")
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def reassemble_script_blocks(events):
    """Group 4104 events by ScriptBlockId and join the parts in MessageNumber order."""
    blocks = {}
    seen_parts = set()
    for ev in events:
        data = ev["data"]
        sbid = (data.get("ScriptBlockId") or "").strip("{}").lower()
        if not sbid:
            continue
        number = _int(data.get("MessageNumber"), 1) or 1
        total = _int(data.get("MessageTotal"), 1) or 1
        if (sbid, number) in seen_parts:
            continue
        seen_parts.add((sbid, number))
        block = blocks.setdefault(
            sbid,
            {
                "script_block_id": sbid,
                "pid": ev["pid"],
                "time": ev["time"],
                "path": data.get("Path", "") or "",
                "channel": ev["channel"],
                "total": total,
                "parts": {},
                "record_ids": [],
            },
        )
        block["parts"][number] = data.get("ScriptBlockText", "") or ""
        block["record_ids"].append(ev["record_id"])
        block["total"] = max(block["total"], total)
        if ev["time"] and (not block["time"] or ev["time"] < block["time"]):
            block["time"] = ev["time"]
    out = []
    for block in blocks.values():
        numbers = sorted(block["parts"])
        block["text"] = "".join(block["parts"][n] for n in numbers)
        block["parts_seen"] = len(numbers)
        block["complete"] = len(numbers) == block["total"]
        block["record_ids"] = sorted(block["record_ids"])
        del block["parts"]
        out.append(block)
    return out


def read_amsi_etw(aux_path):
    """AMSI ETW (amsi_etw auxiliary) content with its engine.

    Script engines give text; .NET (DotNet/coreclr) gives the assembly bytes, saved by
    the guest module only with amsi_etw_assemblies=1. ETW events are size limited, so
    content larger than about 64 KB arrives cut short (truncated) or not at all.
    """
    items = []
    jsonl = os.path.join(aux_path, "amsi_etw", "amsi.jsonl")
    if not os.path.exists(jsonl):
        return items
    base = os.path.realpath(os.path.join(aux_path, "amsi_etw"))
    with open(jsonl, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            app = str(event.get("appname", ""))
            engine = classify_amsi_app(app)
            if engine is None:
                continue
            dump_path = event.get("dump_path") or ""
            if not dump_path:
                continue
            path = os.path.realpath(os.path.join(base, os.path.basename(dump_path)))
            if not path.startswith(base + os.sep) or not os.path.exists(path):
                continue
            with open(path, "rb") as f:
                raw = f.read()
            header = event.get("EventHeader") or {}
            size = _int(event.get("contentsize"))
            if engine == "dotnet":
                items.append(
                    {
                        "engine": engine,
                        "data": raw,
                        "pid": _int(header.get("ProcessId")),
                        "time": filetime_to_str(header.get("TimeStamp", 0)),
                        "app": app,
                        "content_size": size,
                        "truncated": bool(size and len(raw) < size),
                        "source": "AMSI ETW",
                    }
                )
                continue
            text = raw.decode("utf-8", "replace")
            items.append(
                {
                    "engine": engine,
                    "text": text,
                    "pid": _int(header.get("ProcessId")),
                    "time": filetime_to_str(header.get("TimeStamp", 0)),
                    "app": app,
                    "content_name": event.get("contentname", ""),
                    # ETW events are size limited: content larger than the event carries is cut
                    "truncated": bool(size and len(text.encode("utf-16le")) < size),
                    "source": "AMSI ETW",
                    "raw": raw,
                }
            )
    return items


def read_amsi_dumps(analysis_path, files_metadata):
    """capemon amsidump buffers (CAPE payload types 0x6A/0x6B) with their engine.

    The dumps carry no AMSI app name: a PE buffer is a .NET assembly, text from a
    PowerShell process is PowerShell, text from wscript/cscript/mshta is JScript or
    VBScript (guessed from the content).
    """
    items = []
    if not os.path.exists(files_metadata):
        return items
    base = os.path.realpath(analysis_path)
    seen = set()
    with open(files_metadata, "rb") as fh:
        for line in fh:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            meta = (entry.get("metadata") or "").split(";?")
            if not meta or not meta[0].isdigit() or int(meta[0]) not in AMSI_DUMP_CODES:
                continue
            process_path = meta[1] if len(meta) > 1 else ""
            image = os.path.basename(process_path.replace("\\", "/")).lower()
            path = os.path.realpath(os.path.join(analysis_path, entry.get("path", "")))
            if not path.startswith(base + os.sep) or path in seen or not os.path.exists(path):
                continue
            seen.add(path)
            with open(path, "rb") as f:
                raw = f.read()
            pids = entry.get("pids") or [0]
            if raw[:2] == b"MZ":
                items.append(
                    {
                        "engine": "dotnet",
                        "data": raw,
                        "pid": _int(pids[0]),
                        "time": "",
                        "app": process_path,
                        "content_size": len(raw),
                        "truncated": False,
                        "source": "amsidump",
                    }
                )
                continue
            text = bytes_to_text(raw)
            if not text:
                continue
            if image in PS_IMAGES:
                engine = "powershell"
            elif image in WSH_IMAGES:
                engine = guess_wsh_language(text)
            else:
                continue
            items.append(
                {
                    "engine": engine,
                    "text": text,
                    "pid": _int(pids[0]),
                    "time": "",
                    "app": process_path,
                    "truncated": False,
                    "source": "amsidump",
                    "raw": raw,
                }
            )
    return items


# --------------------------------------------------------------------------- indicators

# Indicators in a layer's text and in what it decodes: (type, pattern)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
INDICATOR_PATTERNS = (
    ("url", re.compile(r"\b(?:https?|ftp)://[^\s'\"`<>(){}\[\]|\\^]+", re.I)),
    ("ip", re.compile(rf"(?<![\w.]){_OCTET}(?:\.{_OCTET}){{3}}(?![\w.])")),
    ("email", re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")),
    ("registry", re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+):?\\[^\s'\"`<>|;,]+", re.I)),
    ("path", re.compile(r"(?:\b[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\[\w.$-]+\\)[^\s'\"`<>|*?;,]+")),
)
_INDICATOR_TRAIL = ".,;:)]}'\"`"
_VERSION_BEFORE_RE = re.compile(r"(?:version\s*[=:]?\s*|\bv)$", re.I)


def extract_indicators(text, decoded=(), limit=100):
    """[{type, value, decoded}] found in a layer's text, then in its decoded strings.

    decoded is True when the indicator only appears in decoded content (deobfuscated).
    """
    found = {}
    chunks = [(False, text)] + [(True, d) for d in decoded if d]
    for kind, rx in INDICATOR_PATTERNS:
        for source_decoded, chunk in chunks:
            for m in rx.finditer(chunk):
                value = m.group(0).rstrip(_INDICATOR_TRAIL)
                if kind == "ip":
                    if value.startswith("0.") or value == "255.255.255.255":
                        continue
                    if _VERSION_BEFORE_RE.search(chunk[max(0, m.start() - 12) : m.start()]):
                        continue
                if kind in ("path", "registry") and len(value) < 6:
                    continue
                key = (kind, value.lower())
                if key not in found:
                    if len(found) >= limit:
                        return list(found.values())
                    found[key] = {"type": kind, "value": value, "decoded": source_decoded}
    return list(found.values())


# --------------------------------------------------------------------------- string recovery


def _unescape_dq(value):
    value = value.replace('""', '"')
    escapes = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "`": "`", '"': '"', "$": "$", "'": "'"}
    return re.sub(r"`(.)", lambda m: escapes.get(m.group(1), m.group(1)), value)


def string_literals(text):
    """Every quoted string in the script, unescaped."""
    out = [m.group(1) for m in HERE_SQ_RE.finditer(text)]
    out.extend(m.group(1) for m in HERE_DQ_RE.finditer(text))
    out.extend(m.group(1).replace("''", "'") for m in SQ_RE.finditer(text))
    out.extend(_unescape_dq(m.group(1)) for m in DQ_RE.finditer(text))
    return out


def _split_statements(text):
    """Split on newlines and semicolons outside quotes (good enough for assignments)."""
    statements, buf, quote = [], [], None
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in ";\n":
            statements.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    statements.append("".join(buf))
    return statements


_TOKEN_RE = re.compile(
    r"\s*(?:'((?:[^']|'')*)'|\"((?:[^\"`]|`.|\"\")*)\"|\$(?:script:|global:|local:)?([A-Za-z_]\w*)|(\+)|(\()|(\))|(,))",
    re.S,
)


def _eval_simple(expr, env):
    """Evaluate a string expression built only from literals, known variables, +,
    -join, -f, .Replace() and -replace. Returns None when anything else appears."""
    expr = expr.strip()
    # a single literal (checked first so operators inside it are not misread)
    m = re.fullmatch(r"'((?:[^']|'')*)'", expr, re.S)
    if m:
        return m.group(1).replace("''", "'")
    m = re.fullmatch(r"\"((?:[^\"`]|`.|\"\")*)\"", expr, re.S)
    if m:
        return None if re.search(r"(?<!`)\$", m.group(1)) else _unescape_dq(m.group(1))
    # 'fmt' -f 'a','b'
    m = re.match(r"^(.+?)\s+-f\s+(.+)$", expr, re.S)
    if m:
        fmt = _eval_simple(m.group(1), env)
        args = _eval_list(m.group(2), env)
        if fmt is None or args is None:
            return None
        with suppress(Exception):
            return re.sub(r"\{(\d+)(?:,[^}]*)?(?::[^}]*)?\}", lambda x: args[int(x.group(1))], fmt)
        return None
    # (list) -join 'sep'   |   -join (list)
    m = re.match(r"^-join\s*@?\((.+)\)$", expr, re.S)
    if m:
        items = _eval_list(m.group(1), env)
        return "".join(items) if items is not None else None
    m = re.match(r"^@?\((.+)\)\s*-join\s*(.+)$", expr, re.S)
    if m:
        items = _eval_list(m.group(1), env)
        sep = _eval_simple(m.group(2), env)
        return sep.join(items) if items is not None and sep is not None else None
    # trailing .Replace('a','b') / -replace 'a','b'
    m = re.match(r"^(.+)\.replace\(\s*('(?:[^']|'')*'|\"[^\"]*\")\s*,\s*('(?:[^']|'')*'|\"[^\"]*\")\s*\)$", expr, re.S | re.I)
    if m:
        base, old, new = _eval_simple(m.group(1), env), _eval_simple(m.group(2), env), _eval_simple(m.group(3), env)
        return base.replace(old, new) if None not in (base, old, new) else None
    m = re.match(r"^(.+?)\s+-(c?)replace\s+('(?:[^']|'')*'|\"[^\"]*\")\s*,\s*('(?:[^']|'')*'|\"[^\"]*\")$", expr, re.S | re.I)
    if m:
        base, old, new = _eval_simple(m.group(1), env), _eval_simple(m.group(3), env), _eval_simple(m.group(4), env)
        if None in (base, old, new):
            return None
        if len(old) > 256 or len(base) > 1_048_576 or _UNSAFE_REGEX_RE.search(old):
            return None
        flags = 0 if m.group(2) else re.I
        with suppress(re.error):
            return re.sub(old, new.replace("$", "\\"), base, flags=flags)
        return None
    # [char] concatenation
    if CHAR_CONCAT_RE.fullmatch(expr):
        with suppress(ValueError, OverflowError):
            return "".join(chr(_int(v)) for v in CHAR_ITEM_RE.findall(expr))
    # literal / variable concatenation with +
    pos, parts, expect_value = 0, [], True
    while pos < len(expr):
        tm = _TOKEN_RE.match(expr, pos)
        if not tm or tm.end() == pos:
            return None
        pos = tm.end()
        sq, dq, var, plus, lpar, rpar, comma = tm.groups()
        if lpar or rpar:
            continue
        if comma:
            return None
        if plus:
            if expect_value:
                return None
            expect_value = True
            continue
        if not expect_value:
            return None
        if sq is not None:
            parts.append(sq.replace("''", "'"))
        elif dq is not None:
            if re.search(r"(?<!`)\$", dq):
                return None  # interpolation
            parts.append(_unescape_dq(dq))
        elif var is not None:
            if var.lower() not in env:
                return None
            parts.append(env[var.lower()])
        expect_value = False
    return "".join(parts) if parts and not expect_value else None


def _eval_list(expr, env):
    items, depth, buf, quote = [], 0, [], None
    for ch in expr:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    items.append("".join(buf))
    values = [_eval_simple(item, env) for item in items if item.strip()]
    return None if any(v is None for v in values) else values


def resolve_variables(text, max_value=16 * 1024 * 1024):
    """Statically track simple string variables: $a='x'; $a+='y'; $b=$a+'z'; joins and formats.

    Returns (env, built): built holds the names whose value was assembled from pieces.
    """
    env, built = {}, set()
    for statement in _split_statements(text):
        m = ASSIGN_RE.match(statement)
        if not m:
            continue
        name, op, rhs = m.group(1).lower(), m.group(2), m.group(3)
        rhs = re.sub(r"^\[string\]\s*", "", rhs, flags=re.I)
        value = _eval_simple(rhs, env)
        if value is None:
            if op == "=":
                env.pop(name, None)
                built.discard(name)
            continue
        single = re.fullmatch(r"\s*(?:'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\")\s*", rhs, re.S) is not None
        if op == "+=":
            if name not in env:
                continue
            value = env[name] + value
            single = False
        if len(value) <= max_value:
            env[name] = value
            if single:
                built.discard(name)
            else:
                built.add(name)
    return env, built


INLINE_FORMAT_RE = re.compile(
    r"\(?\s*(\"(?:[^\"`]|`.)*\"|'(?:[^']|'')*')\s*-f\s*((?:\s*(?:'(?:[^']|'')*'|\"(?:[^\"`]|`.)*\")\s*,?)+)", re.S
)


def inline_expressions(text, env):
    """Strings built inline without a variable: ("{1}{0}" -f 'a','b') and [char]65+[char]66..."""
    out = []
    for m in INLINE_FORMAT_RE.finditer(text):
        value = _eval_simple(f"{m.group(1)} -f {m.group(2).rstrip().rstrip(',')}", env)
        if value:
            out.append(value)
    for m in CHAR_CONCAT_RE.finditer(text):
        with suppress(ValueError, OverflowError):
            out.append("".join(chr(_int(v)) for v in CHAR_ITEM_RE.findall(m.group(0))))
    return out


def decode_hints(text):
    hints = {name for name, rx in HINTS.items() if rx.search(text)}
    keys = []
    for m in XOR_INT_RE.finditer(text):
        k = _int(m.group(1), -1)
        if 0 < k < 256 and k not in keys:
            keys.append(k)
    return hints, keys


# --------------------------------------------------------------------------- JScript / VBScript strings

_JS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _js_unescape(value):
    def repl(m):
        esc = m.group(1)
        if esc[0] in "xu" and len(esc) > 1:
            with suppress(ValueError):
                return chr(int(esc[1:], 16))
        return _JS_ESCAPES.get(esc, esc)

    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", repl, value, flags=re.S)


JS_SQ_RE = re.compile(r"'((?:[^'\\\n]|\\.)*)'", re.S)
JS_DQ_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"', re.S)
VBS_DQ_RE = re.compile(r'"((?:[^"\n]|"")*)"')


def _int_any(value, default=-1):
    """Integer from decimal, 0x.. or VBScript &H.. notation."""
    value = str(value).strip()
    if value.lower().startswith("&h"):
        value = "0x" + value[2:]
    return _int(value, default)


def _lang_literals(text, lang):
    if lang == "vbscript":
        return [m.group(1).replace('""', '"') for m in VBS_DQ_RE.finditer(_vbs_strip_comments(text))]
    out = [_js_unescape(m.group(1)) for m in JS_SQ_RE.finditer(text)]
    out.extend(_js_unescape(m.group(1)) for m in JS_DQ_RE.finditer(text))
    return out


def _vbs_strip_comments(text):
    """Remove VBScript ' and REM comments (outside strings)."""
    out = []
    for line in text.splitlines():
        buf, in_str = [], False
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '"':
                in_str = not in_str
            elif not in_str and (ch == "'" or (line[i : i + 4].lower() == "rem " and not "".join(buf).strip())):
                break
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return "\n".join(out)


def _split_vbs_line(line):
    """Split a VBScript line on ':' outside double-quoted strings in O(N)."""
    parts, buf, in_str = [], [], False
    for ch in line:
        if ch == '"':
            in_str = not in_str
            buf.append(ch)
        elif ch == ":" and not in_str:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _lang_statements(text, lang):
    if lang == "vbscript":
        statements = []
        for line in _vbs_strip_comments(text).replace("_\r\n", " ").replace("_\n", " ").splitlines():
            statements.extend(_split_vbs_line(line))
        return statements
    return _split_statements(text)


_JS_TOKEN_RE = re.compile(
    r"""\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|String\.fromCharCode\s*\(([^()]*)\)|([A-Za-z_$][\w$]*)|(\+)|(\()|(\)))""",
    re.S,
)
_VBS_TOKEN_RE = re.compile(
    r"""\s*(?:"((?:[^"]|"")*)"|chr[wb]?\s*\(\s*(&h[0-9a-f]+|\d+)\s*\)|([A-Za-z_]\w*)|([&+])|(\()|(\)))""", re.I
)


def _eval_lang(expr, env, lang):
    """Join a JScript (+) or VBScript (& / +) expression made only of literals, known
    variables and character codes (String.fromCharCode / Chr / ChrW). None otherwise."""
    expr = expr.strip().rstrip(";").strip()
    pos, parts, expect_value = 0, [], True
    while pos < len(expr):
        if lang == "vbscript":
            m = _VBS_TOKEN_RE.match(expr, pos)
            if not m or m.end() == pos:
                return None
            lit, chrcode, ident, op, lpar, rpar = m.groups()
            fromcc = None
        else:
            m = _JS_TOKEN_RE.match(expr, pos)
            if not m or m.end() == pos:
                return None
            sq, dq, fromcc, ident, op, lpar, rpar = m.groups()
            lit = sq if sq is not None else dq
            chrcode = None
        pos = m.end()
        if lpar or rpar:
            continue
        if op:
            if expect_value:
                return None
            expect_value = True
            continue
        if not expect_value:
            return None
        if lit is not None:
            parts.append(lit.replace('""', '"') if lang == "vbscript" else _js_unescape(lit))
        elif chrcode is not None:
            with suppress(ValueError, OverflowError):
                parts.append(chr(_int_any(chrcode)))
                expect_value = False
                continue
            return None
        elif fromcc is not None:
            codes = [_int_any(c) for c in fromcc.split(",") if c.strip()]
            if not codes or any(c < 0 or c > 0x10FFFF for c in codes):
                return None
            parts.append("".join(chr(c) for c in codes))
        elif ident is not None:
            key = ident.lower() if lang == "vbscript" else ident
            if key not in env:
                return None
            parts.append(env[key])
        expect_value = False
    return "".join(parts) if parts and not expect_value else None


_JS_ASSIGN_RE = re.compile(r"^\s*(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*(\+?=)(?!=)\s*(.+?)\s*;?\s*$", re.S)
_VBS_ASSIGN_RE = re.compile(r"^\s*(?:set\s+|const\s+)?([A-Za-z_]\w*)\s*=\s*(.+?)\s*$", re.I | re.S)


def _lang_resolve(text, lang, max_value=16 * 1024 * 1024):
    """Track simple string variables in JScript/VBScript. Returns (env, built)."""
    env, built = {}, set()
    for statement in _lang_statements(text, lang):
        m = (_VBS_ASSIGN_RE if lang == "vbscript" else _JS_ASSIGN_RE).match(statement)
        if not m:
            continue
        if lang == "vbscript":
            name, op, rhs = m.group(1).lower(), "=", m.group(2)
        else:
            name, op, rhs = m.group(1), m.group(2), m.group(3)
        value = _eval_lang(rhs, env, lang)
        if value is None:
            if op == "=":
                env.pop(name, None)
                built.discard(name)
            continue
        single = len(_lang_literals(rhs, lang)) == 1 and re.fullmatch(r"\s*(['\"]).*\1\s*;?\s*", rhs, re.S) is not None
        if op == "+=":
            if name not in env:
                continue
            value = env[name] + value
            single = False
        if len(value) <= max_value:
            env[name] = value
            (built.discard if single else built.add)(name)
    return env, built


_JS_INLINE_RE = re.compile(
    r"String\.fromCharCode\s*\([^()]*\)|(?:(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")\s*\+\s*){1,}(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")",
    re.S,
)
_VBS_INLINE_RE = re.compile(
    r"(?:(?:\"(?:[^\"]|\"\")*\"|chr[wb]?\s*\(\s*(?:&h[0-9a-f]+|\d+)\s*\))\s*[&+]\s*){2,}(?:\"(?:[^\"]|\"\")*\"|chr[wb]?\s*\(\s*(?:&h[0-9a-f]+|\d+)\s*\))",
    re.I,
)


def _lang_inline(text, env, lang):
    """Strings built inline: String.fromCharCode(...), "a" + "b", Chr(65) & Chr(66) & ..."""
    out = []
    rx = _VBS_INLINE_RE if lang == "vbscript" else _JS_INLINE_RE
    for m in rx.finditer(_vbs_strip_comments(text) if lang == "vbscript" else text):
        value = _eval_lang(m.group(0), env, lang)
        if value:
            out.append(value)
    return out


_LANG_HINTS = {
    "base64": re.compile(r"base64|atob\s*\(", re.I),
    "reverse": re.compile(r"strreverse|\.reverse\s*\(\s*\)", re.I),
    "gzip": re.compile(r"gzip", re.I),
    "deflate": re.compile(r"deflate", re.I),
    "xor": re.compile(r"\bxor\b|\^", re.I),
}
_VBS_XOR_RE = re.compile(r"\bxor\s+(&h[0-9a-f]+|\d+)\b", re.I)
_JS_XOR_RE = re.compile(r"\^\s*\(?\s*(0x[0-9a-f]+|\d+)\b", re.I)


def _lang_hints(text, lang):
    hints = {name for name, rx in _LANG_HINTS.items() if rx.search(text)}
    keys = []
    for m in (_VBS_XOR_RE if lang == "vbscript" else _JS_XOR_RE).finditer(text):
        k = _int_any(m.group(1))
        if 0 < k < 256 and k not in keys:
            keys.append(k)
    return hints, keys


VBS_ARRAY_RE = re.compile(r"\barray\s*\(((?:\s*(?:&h[0-9a-f]{1,2}|\d{1,3})\s*,){15,}\s*(?:&h[0-9a-f]{1,2}|\d{1,3})\s*)\)", re.I)


def _vbs_number_arrays(text):
    out = []
    for m in VBS_ARRAY_RE.finditer(text):
        values = [_int_any(v) for v in m.group(1).split(",")]
        if all(0 <= v <= 255 for v in values):
            out.append((bytes(values), ["byte array"], False))
    return out


def _xor_keys_from_vars(text, env):
    keys = []
    for m in XOR_VAR_RE.finditer(text):
        value = env.get(m.group(1).lower())
        if value and 1 <= len(value) <= 64:
            keys.append(value.encode("latin-1", "replace"))
    return keys


def _b64(s):
    s = re.sub(r"[\r\n]+", "", s).strip()
    if len(s) < 16 or not B64_RE.match(s):
        return None
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    with suppress(binascii.Error, ValueError):
        return base64.b64decode(s, validate=True)
    return None


def _known_magic(data):
    return (
        data[:2] == b"MZ"
        or data[:2] == b"\x1f\x8b"
        or data[:4] in (b"PK\x03\x04", b"\x7fELF", b"%PDF")
        or data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    )


def _xor(data, key):
    if isinstance(key, int):
        return bytes(b ^ key for b in data)
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _blind_xor_pe(data):
    """Single-byte XOR key that turns the start into a PE (MZ ... PE\\0\\0)."""
    if len(data) < 0x40:
        return None
    key = data[0] ^ 0x4D
    if key == 0 or data[1] ^ key != 0x5A:
        return None
    e_lfanew = int.from_bytes(bytes(b ^ key for b in data[0x3C:0x40]), "little")
    if 0 < e_lfanew < len(data) - 4 and bytes(b ^ key for b in data[e_lfanew : e_lfanew + 4]) == b"PE\x00\x00":
        return key
    return None


def _decompress_bounded(data, wbits, max_size=None):
    """Decompress with a strict output cap to prevent decompression bombs."""
    if max_size is None:
        max_size = MAX_DECOMPRESSED_SIZE
    dobj = zlib.decompressobj(wbits)
    out = dobj.decompress(data, max_size + 1)
    if len(out) > max_size:
        return None
    tail = dobj.flush(max_size + 1 - len(out))
    if len(out) + len(tail) > max_size or dobj.unconsumed_tail:
        return None
    return out + tail


def unwrap_bytes(data, hints, xor_keys, chain):
    """Peel gzip / deflate / reversal / XOR layers off decoded bytes."""
    for _ in range(6):
        if data[:2] == b"\x1f\x8b":
            with suppress(zlib.error, OSError, EOFError):
                out = _decompress_bounded(data, 16 + zlib.MAX_WBITS)
                if out is not None:
                    data = out
                    chain.append("gzip")
                    continue
        if data[:1] == b"\x78" and data[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            with suppress(zlib.error):
                out = _decompress_bounded(data, zlib.MAX_WBITS)
                if out is not None:
                    data = out
                    chain.append("zlib")
                    continue
        if "deflate" in hints and not _known_magic(data):
            with suppress(zlib.error):
                out = _decompress_bounded(data, -zlib.MAX_WBITS)
                if out:
                    data = out
                    chain.append("deflate")
                    continue
        if "reverse" in hints and not _known_magic(data) and _known_magic(data[::-1]):
            data = data[::-1]
            chain.append("reverse bytes")
            continue
        if xor_keys and not _known_magic(data) and not is_printable_text(data):
            for key in xor_keys:
                out = _xor(data, key)
                if _known_magic(out) or is_printable_text(out) or looks_utf16le(out):
                    data = out
                    label = f"0x{key:02x}" if isinstance(key, int) else repr(key.decode("latin-1"))
                    chain.append(f"xor {label}")
                    break
            else:
                key = _blind_xor_pe(data)
                if key is None:
                    break
                data = _xor(data, key)
                chain.append(f"xor 0x{key:02x}")
            continue
        if not _known_magic(data) and not is_printable_text(data):
            key = _blind_xor_pe(data)
            if key is not None:
                data = _xor(data, key)
                chain.append(f"xor 0x{key:02x}")
                continue
        break
    return data


def decode_string(value, hints, xor_keys):
    """Try to decode one string. Returns (bytes, chain) or (None, None).

    Forward base64, reversed base64 and hex are all tried; the first that gives a
    meaningful result wins (a known file type or text, or, when the script itself
    decodes base64/hex or further layers were peeled, binary content worth checking).
    """
    attempts = []
    for s, pre in ((value, []), (value[::-1], ["reverse string"])):
        decoded = _b64(s)
        if decoded is not None:
            attempts.append((decoded, pre + ["base64"]))
    compact = re.sub(r"[\s,]", "", value)
    if len(compact) >= 32 and len(compact) % 2 == 0 and HEX_RE.match(compact) and not compact.isdigit():
        with suppress(ValueError):
            attempts.append((bytes.fromhex(compact[2:] if compact.lower().startswith("0x") else compact), ["hex"]))
    fallback = None
    for raw, chain in attempts:
        chain = list(chain)
        data = unwrap_bytes(raw, hints, xor_keys, chain)
        if _known_magic(data) or bytes_to_text(data) is not None:
            return data, chain
        if fallback is None and len(data) >= 64 and chain[0] != "reverse string":
            if "base64" in hints or chain[-1] not in ("base64", "hex") or chain == ["hex"]:
                fallback = (data, chain)
    return fallback if fallback else (None, None)


def number_arrays(text):
    """Byte arrays written as numbers: [Byte[]] $b = 0xfc,0x48,...  or @(77,90,...)."""
    out = []
    for m in NUM_ARRAY_RE.finditer(text):
        prefix = text[max(0, m.start() - 24) : m.start()].lower()
        values = [_int(v.strip(), 999) for v in m.group(0).split(",")]
        if any(v > 255 for v in values):
            continue
        data = bytes(values)
        if "[char" in prefix:
            out.append((data.decode("latin-1"), ["char array"], True))
        else:
            out.append((data, ["byte array"], False))
    return out


# --------------------------------------------------------------------------- payload checks


def file_type(data):
    """Describe known file types; None for unknown content."""
    if HAVE_PEFILE and data[:2] == b"MZ":
        with suppress(Exception):
            pe = pefile.PE(data=data, fast_load=True)
            is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
            is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
            clr = len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 and pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress
            desc = f"PE32{'+' if is_64 else ''} executable ({'DLL' if is_dll else 'EXE'})"
            if clr:
                desc += " .NET assembly"
            pe.close()
            return desc
    if HAVE_MAGIC:
        with suppress(Exception):
            desc = magic.from_buffer(data[:65536])
            if desc and KNOWN_TYPE_RE.match(desc):
                return desc
    signatures = {
        b"PK\x03\x04": "Zip archive data",
        b"\x7fELF": "ELF",
        b"%PDF": "PDF document",
        b"Rar!": "RAR archive data",
        b"7z\xbc\xaf": "7-zip archive data",
        b"\xd0\xcf\x11\xe0": "Composite Document File V2 Document",
    }
    for sig, desc in signatures.items():
        if data.startswith(sig):
            return desc
    return None


def _branch_target(op_str):
    op_str = op_str.strip()
    if re.fullmatch(r"0x[0-9a-f]+|\d+", op_str):
        return int(op_str, 0)
    return None


def _descend(data, mode, entry, max_insns=4000):
    md = _CS_DISASSEMBLERS.get(mode)
    if md is None:
        md = Cs(CS_ARCH_X86, CS_MODE_64 if mode == 64 else CS_MODE_32)
        _CS_DISASSEMBLERS[mode] = md
    stats = {"insns": 0, "rare": 0, "far": 0, "bad": 0, "core": 0, "memalu": 0, "flow": 0, "oob": 0}
    seen = set()
    queue = [entry]
    size = len(data)
    while queue and stats["insns"] < max_insns:
        off = queue.pop()
        while 0 <= off < size and off not in seen and stats["insns"] < max_insns:
            insn = next(md.disasm_lite(data[off : off + 16], off, 1), None)
            if insn is None:
                stats["bad"] += 1
                break
            seen.add(off)
            _, length, mnemonic, op_str = insn
            stats["insns"] += 1
            if mnemonic in RARE_MNEMONICS:
                stats["rare"] += 1
            if mnemonic in FAR_TRANSFERS:
                stats["far"] += 1
            if mnemonic in CORE_MNEMONICS:
                stats["core"] += 1
            if mnemonic in ("add", "or", "adc", "sbb", "and") and "[" in op_str:
                stats["memalu"] += 1
            if mnemonic in COND_BRANCHES or mnemonic in ("call", "jmp"):
                stats["flow"] += 1
                target = _branch_target(op_str)
                if target is not None:
                    if 0 <= target < size:
                        queue.append(target)
                    else:
                        stats["oob"] += 1
            if mnemonic in ("ret", "retn", "jmp", "hlt", "ud2", "int3") or mnemonic in FAR_TRANSFERS:
                break
            off += length
    return stats


def shellcode_validity(data):
    """Whether the blob is coherent x86/x64 code from its start (or a known entry seed near it).

    Random data decodes as x86 almost everywhere, so the check follows control flow
    from the entry and requires a clean island of real code: enough reachable
    instructions, no privileged or legacy opcodes, no undecodable bytes on the path,
    in-bounds branches and a realistic instruction mix.
    """
    result = {"valid": False, "arch": None, "entry": 0, "instructions": 0, "reason": ""}
    if not HAVE_CAPSTONE:
        result["reason"] = "capstone not installed"
        return result
    if len(data) < 32:
        result["reason"] = "too small"
        return result
    head = data[:256]
    if head.count(0) > len(head) * 0.6:
        result["reason"] = "mostly zero"
        return result
    entries = [0]
    for rx in SEED_PATTERNS:
        m = rx.search(data[:64])
        if m and m.start() not in entries:
            entries.append(m.start())
    # REX-prefixed moves/arithmetic: x64 code also decodes as x86 (inc/dec), so use them to pick
    rex_hits = len(re.findall(rb"[\x48\x49\x4c\x4d][\x01\x03\x29\x2b\x31\x33\x39\x3b\x83\x85\x89\x8b\x8d\xc7\xff]", data[:4096]))
    prefer = 64 if rex_hits >= 3 else 32
    best = None
    for entry in entries:
        for mode in (64, 32):
            st = _descend(data, mode, entry)
            n = st["insns"]
            if not n:
                continue
            valid = (
                n >= 16
                and st["rare"] == 0
                and st["far"] == 0
                and st["bad"] == 0
                and st["oob"] <= 1
                and st["flow"] >= 1
                and st["core"] / n >= 0.6
                and st["memalu"] / n <= 0.2
            )
            seeded = any(rx.match(data, entry) for rx in SEED_PATTERNS)
            score = (valid, seeded, mode == prefer, n - 10 * (st["rare"] + st["bad"] + st["far"]))
            if best is None or score > best[0]:
                best = (score, mode, entry, st)
    if best is None:
        result["reason"] = "no code"
        return result
    (valid, _, _, _), mode, entry, st = best
    result.update(
        {
            "valid": valid,
            "arch": "x64" if mode == 64 else "x86",
            "entry": entry,
            "instructions": st["insns"],
            "reason": "" if valid else "not coherent code",
        }
    )
    return result


# --------------------------------------------------------------------------- analysis


class ScriptAnalysis:
    """Build one engine's section of results['scripts'] (powershell, jscript or vbscript)."""

    def __init__(self, options=None, engine="powershell"):
        self.engine = engine if engine in ENGINES else "powershell"
        self.opts = dict(DEFAULTS)
        for key, value in (options or {}).items():
            if key in DEFAULTS:
                with suppress(TypeError, ValueError):
                    self.opts[key] = int(value)
        self.layers = []
        self.payloads = {}
        self.events = []
        self.pid_names = {}
        self._layer_hashes = set()
        self._by_hash = {}
        self._by_sha256 = {}

    # ---- layers

    def _new_layer(self, text, source, pid, time, raw=None, **extra):
        norm = normalise(text)
        layer = {
            "text": text,
            "_norm": norm,
            # every byte form the content was captured in, for YARA (as stored, UTF-8, UTF-16LE ...)
            "_raw": [text.encode("utf-8", "replace")] + ([raw] if raw else []),
            "hash": hashlib.sha256(norm.encode("utf-8", "replace")).hexdigest(),
            "sha256": sha256_text(text),
            "size": len(text.encode("utf-8", "replace")),
            "sources": [source],
            "pids": [pid] if pid else [],
            "first_seen": time or "",
            "script_block_ids": [],
            "record_ids": [],
            "parts": "",
            "complete": True,
            "path": "",
            "in_4104": source == "4104",
            "amsi_truncated": False,
            "benign": False,
            "parent": None,
            "relation": "",
            "decoded_from": [],
            "depth": 0,
            "children": [],
            "strings": [],
            "payloads": [],
            "urls": [],
        }
        layer.update(extra)
        self.layers.append(layer)
        self._by_hash.setdefault(layer["hash"], layer)
        self._by_sha256.setdefault(layer["sha256"], layer)
        return layer

    def _merge(self, layer, source, pid, time, raw=None):
        if raw and raw not in layer["_raw"]:
            layer["_raw"].append(raw)
        if source not in layer["sources"]:
            layer["sources"].append(source)
        if pid and pid not in layer["pids"]:
            layer["pids"].append(pid)
        if time and (not layer["first_seen"] or time < layer["first_seen"]):
            layer["first_seen"] = time

    def add_script_blocks(self, blocks):
        by_hash = {}
        for block in sorted(blocks, key=lambda b: (b["time"] or "", min(b["record_ids"] or [0]))):
            text = block["text"]
            if not text.strip():
                continue
            h = text_hash(text)
            layer = by_hash.get(h)
            if layer is None:
                layer = self._new_layer(text, "4104", block["pid"], block["time"])
                by_hash[h] = layer
            else:
                self._merge(layer, "4104", block["pid"], block["time"])
            layer["script_block_ids"].append(block["script_block_id"])
            layer["record_ids"].extend(block["record_ids"])
            layer["parts"] = f"{block['parts_seen']}/{block['total']}"
            layer["complete"] = layer["complete"] and block["complete"]
            layer["path"] = layer["path"] or block["path"]
            layer["benign"] = normalise(text).lower() in BENIGN_BLOCKS or bool(BENIGN_PATH_RE.match(block["path"] or ""))

    def _find_layer(self, text, pid):
        h = text_hash(text)
        found = self._by_hash.get(h)
        if found is not None:
            return found
        norm = normalise(text)
        # PowerShell matches captures against the logged script block; the other engines
        # have no script block log, so against the submitted file or another AMSI capture
        anchors = ("4104",) if self.engine == "powershell" else ("Submitted", "AMSI ETW", "amsidump")
        if len(norm) >= 64:
            for layer in self.layers:
                if any(a in layer["sources"] for a in anchors) and (not pid or not layer["pids"] or pid in layer["pids"]):
                    other = layer["_norm"]
                    # same script with small differences (encoding, trailing text): not a
                    # shorter string the script evaluated, which is a layer of its own
                    if min(len(norm), len(other)) / max(len(norm), len(other)) >= 0.9 and (norm in other or other in norm):
                        return layer
        return None

    def add_amsi(self, items):
        for item in sorted(items, key=lambda i: i["time"] or ""):
            text = item["text"]
            if not text.strip():
                continue
            layer = self._find_layer(text, item["pid"])
            if layer is None:
                layer = self._new_layer(text, item["source"], item["pid"], item["time"], raw=item.get("raw"))
            else:
                self._merge(layer, item["source"], item["pid"], item["time"], raw=item.get("raw"))
            layer["amsi_truncated"] = layer["amsi_truncated"] or item.get("truncated", False)
            m = re.search(r"([^\\/_]+\.exe)", item.get("app") or "", re.I)
            if m and item["pid"]:
                self.pid_names.setdefault(item["pid"], m.group(1))

    def add_command_lines(self, processes):
        if self.engine != "powershell":
            self._add_mshta_inline(processes)
            return
        for pid, proc in processes.items():
            image = os.path.basename(_as_str(proc.get("image")).replace("\\", "/")).lower()
            if image not in PS_IMAGES:
                continue
            text, raw = decode_encoded_command(_as_str(proc.get("command_line")), with_raw=True)
            if not text:
                continue
            layer = self._find_layer(text, pid)
            if layer is None:
                layer = self._new_layer(text, "Cmdline", pid, proc.get("time", ""), raw=raw)
                layer["decoded_from"] = ["-EncodedCommand (UTF-16LE base64)"]
            else:
                self._merge(layer, "Cmdline", pid, proc.get("time", ""), raw=raw)
                if not layer["decoded_from"]:
                    layer["decoded_from"] = ["-EncodedCommand (UTF-16LE base64)"]

    def _add_mshta_inline(self, processes):
        """mshta "javascript:..." / "vbscript:..." command lines (no AMSI or file needed)."""
        for pid, proc in processes.items():
            image = os.path.basename(_as_str(proc.get("image")).replace("\\", "/")).lower()
            if image != "mshta.exe":
                continue
            engine, text = decode_mshta_inline(_as_str(proc.get("command_line")))
            if engine != self.engine or not text:
                continue
            layer = self._find_layer(text, pid)
            if layer is None:
                layer = self._new_layer(text, "Cmdline", pid, proc.get("time", ""))
                layer["decoded_from"] = [f"mshta {self.engine.replace('jscript', 'javascript')}: command line"]
            else:
                self._merge(layer, "Cmdline", pid, proc.get("time", ""))

    def add_submitted(self, raw, name=""):
        """The submitted script itself (merged with its 4104/AMSI copy when they match)."""
        text = bytes_to_text(raw) or raw.decode("utf-8", "replace")
        if not text.strip():
            return
        text = text.lstrip("\ufeff")
        layer = self._find_layer(text, 0)
        if layer is None:
            layer = self._new_layer(text, "Submitted", 0, "", raw=raw)
            layer["path"] = name
        else:
            self._merge(layer, "Submitted", 0, "", raw=raw)

    def yara_variants(self, layer):
        """Unique byte forms of a layer to scan: each captured form and its normalised copy."""
        out = {}
        for raw in layer.get("_raw") or [layer["text"].encode("utf-8", "replace")]:
            for data in (raw, normalise_for_yara(raw)):
                if data:
                    out.setdefault(hashlib.sha256(data).hexdigest(), data)
        return out

    # ---- decoding

    def _decode_layer(self, layer):
        """Recover decoded strings and payload candidates from one layer."""
        results = []  # (kind, value, chain) kind: text|bytes
        self._decode_text(layer["text"], [], 0, results, set())
        seen = set()
        for kind, value, chain in results:
            if kind == "text":
                key = ("t", text_hash(value))
                if key in seen:
                    continue
                seen.add(key)
                if len(layer["strings"]) < self.opts["max_strings"]:
                    is_layer = key[1] in self._layer_hashes and key[1] != layer["hash"]
                    limit = 200 if is_layer else self.opts["max_string_len"]
                    layer["strings"].append(
                        {
                            "value": value[:limit],
                            "length": len(value),
                            "truncated": len(value) > limit,
                            "chain": chain,
                            "_full": value,
                            "_layer_hash": key[1] if is_layer else None,
                        }
                    )
            else:
                key = ("b", hashlib.sha256(value).hexdigest())
                if key in seen:
                    continue
                seen.add(key)
                if len(value) >= self.opts["min_payload_size"]:
                    self._payload_candidate(layer, value, chain)
                elif len(layer["strings"]) < self.opts["max_strings"]:
                    layer["strings"].append(
                        {
                            "value": value[:64].hex(" "),
                            "length": len(value),
                            "truncated": len(value) > 64,
                            "chain": chain,
                            "binary": True,
                        }
                    )
        layer["indicators"] = extract_indicators(layer["text"], [s.get("_full") for s in layer["strings"] if s.get("_full")])
        layer["urls"] = [i["value"] for i in layer["indicators"] if i["type"] == "url"][:50]

    def _decode_text(self, text, chain, depth, results, visited):
        if depth > self.opts["max_depth"]:
            return
        h = text_hash(text)
        if h in visited:
            return
        visited.add(h)
        if self.engine == "powershell":
            hints, keys = decode_hints(text)
            env, built = resolve_variables(text)
            keys = keys + _xor_keys_from_vars(text, env)
            assembled = [env[name] for name in built] + inline_expressions(text, env)
            literals = string_literals(text)
            arrays = number_arrays(text)
        else:
            hints, keys = _lang_hints(text, self.engine)
            env, built = _lang_resolve(text, self.engine)
            assembled = [env[name] for name in built] + _lang_inline(text, env, self.engine)
            literals = _lang_literals(text, self.engine)
            arrays = number_arrays(text) + (_vbs_number_arrays(text) if self.engine == "vbscript" else [])
        assembled_set = set(assembled)
        values = list(dict.fromkeys(literals + list(env.values()) + assembled))
        long_assembled = [v for v in assembled if len(v) >= 32]
        for value in values:
            if (
                value not in assembled_set
                and len(value) >= 16
                and any(len(v) > len(value) and value in v for v in long_assembled)
            ):
                continue  # a piece of a string built later: decode the whole, not the pieces
            pre = ["string building"] if value in assembled_set else []
            data, steps = (None, None) if len(value) < 16 else decode_string(value, hints, keys)
            if data is not None:
                self._emit(data, chain + pre + steps, depth, results, visited)
            elif pre and len(value) >= 4:
                # deobfuscated text that was never encoded (joins, formats, char codes)
                results.append(("text", value, chain + pre))
                self._decode_text(value, chain + pre, depth + 1, results, visited)
        for value, steps, is_text in arrays:
            if is_text:
                results.append(("text", value, chain + steps))
                self._decode_text(value, chain + steps, depth + 1, results, visited)
            else:
                arr_steps = list(steps)
                data = unwrap_bytes(value, hints, keys, arr_steps)
                self._emit(data, chain + arr_steps, depth, results, visited)

    def _emit(self, data, chain, depth, results, visited):
        decoded_text = None if _known_magic(data) else bytes_to_text(data)
        if decoded_text is not None:
            results.append(("text", decoded_text, chain))
            # decoded text that is itself a logged layer is analysed as that layer
            if text_hash(decoded_text) not in self._layer_hashes:
                self._decode_text(decoded_text, chain, depth + 1, results, visited)
        else:
            results.append(("bytes", data, chain))

    def _payload_candidate(self, layer, data, chain):
        sha256 = hashlib.sha256(data).hexdigest()
        layer["payloads"].append(sha256)
        if sha256 in self.payloads:
            return
        record = {
            "sha256": sha256,
            "size": len(data),
            "chain": chain,
            "layer": layer["sha256"],
            "pid": layer["pids"][0] if layer["pids"] else 0,
            "type": "",
            "validation": "",
            "status": "",
            "reason": "",
            "_data": data,
        }
        payload_code, shellcode_code = ENGINES[self.engine]["codes"]
        ftype = file_type(data)
        if ftype:
            record.update({"type": ftype, "validation": "Known file type", "status": "candidate", "code": payload_code})
        else:
            check = shellcode_validity(data)
            if check["valid"]:
                record.update(
                    {
                        "type": f"Shellcode {check['arch']}",
                        "validation": f"Valid {check['arch']} code from offset {check['entry']:#x} ({check['instructions']} instructions reached)",
                        "status": "candidate",
                        "code": shellcode_code,
                        "arch": check["arch"],
                    }
                )
            else:
                record.update(
                    {
                        "type": "Data",
                        "validation": f"Not a known file type; not valid code ({check['reason']})",
                        "status": "rejected",
                        "reason": check["reason"],
                    }
                )
        self.payloads[sha256] = record

    # ---- linking

    def _link(self):
        order = sorted(range(len(self.layers)), key=lambda i: (self.layers[i]["first_seen"] or "~", i))
        # decoded text produced by each layer, by normalised hash
        produced = {}
        for i in order:
            layer = self.layers[i]
            for s in layer["strings"]:
                full = s.get("_full")
                if full:
                    produced.setdefault(text_hash(full), (i, s["chain"]))
        literal_index = {}
        for i in order:
            text = self.layers[i]["text"]
            for lit in string_literals(text) if self.engine == "powershell" else _lang_literals(text, self.engine):
                if len(lit) >= 32:
                    literal_index.setdefault(text_hash(lit), i)
        for j in order:
            child = self.layers[j]
            if child["parent"] is not None:
                continue
            h = child["hash"]
            hit = produced.get(h)
            if hit and hit[0] != j:
                self._set_parent(child, hit[0], "decoded", hit[1])
                continue
            k = literal_index.get(h)
            if k is not None and k != j:
                self._set_parent(child, k, "literal", ["string literal"])
                continue
            norm = child["_norm"]
            if len(norm) < 64:
                continue
            for i in order:
                if i == j:
                    continue
                parent = self.layers[i]
                if parent["first_seen"] and child["first_seen"] and parent["first_seen"] > child["first_seen"]:
                    continue
                for s in parent["strings"]:
                    full = s.get("_full")
                    if full and len(full) > len(norm):
                        if "_norm" not in s:
                            s["_norm"] = normalise(full)
                        if norm in s["_norm"]:
                            self._set_parent(child, i, "decoded", s["chain"])
                            break
                if child["parent"] is not None:
                    break
                if len(parent["_norm"]) > len(norm) and norm in parent["_norm"]:
                    self._set_parent(child, i, "nested", [])
                    break
        # depth: decoded/literal relations add a layer, nested blocks share their parent's depth
        index = {layer["sha256"]: layer for layer in self.layers}

        def depth_of(layer, guard=0):
            if layer["parent"] is None or guard > 32:
                return 1
            parent = index.get(layer["parent"])
            if parent is None:
                return 1
            return depth_of(parent, guard + 1) + (0 if layer["relation"] == "nested" else 1)

        for layer in self.layers:
            layer["depth"] = depth_of(layer)

    def _set_parent(self, child, parent_index, relation, chain):
        parent = self.layers[parent_index]
        # never create a cycle
        cursor, guard = parent, 0
        while cursor is not None and guard < 64:
            if cursor is child:
                return
            cursor = self._by_sha256.get(cursor["parent"])
            guard += 1
        child["parent"] = parent["sha256"]
        child["relation"] = relation
        if relation != "nested" and not child["decoded_from"]:
            child["decoded_from"] = chain
        parent["children"].append(child["sha256"])

    # ---- output

    def run(self, ps_events=None, amsi_items=None, processes=None, submitted=None):
        ps_events = (ps_events or []) if self.engine == "powershell" else []
        amsi_items = [i for i in amsi_items or [] if i.get("engine", "powershell") == self.engine]
        blocks = reassemble_script_blocks(ps_events)
        self.add_script_blocks(blocks)
        self.add_amsi(amsi_items or [])
        self.add_command_lines(processes or {})
        if submitted:
            self.add_submitted(*submitted)
        self._layer_hashes = {layer["hash"] for layer in self.layers}
        for layer in self.layers:
            self._decode_layer(layer)
        self._link()

        logged_pids = {b["pid"] for b in blocks}
        for layer in self.layers:
            amsi = any(s in ("AMSI ETW", "amsidump") for s in layer["sources"])
            layer["missing_4104"] = bool(amsi and not layer["in_4104"] and any(p in logged_pids for p in layer["pids"]))
            pid = layer["pids"][0] if layer["pids"] else 0
            proc = (processes or {}).get(pid)
            name = os.path.basename(_as_str(proc["image"]).replace("\\", "/")) if proc and proc.get("image") else ""
            layer["process"] = name or self.pid_names.get(pid, "")

        self.layers.sort(key=lambda layer: (layer["first_seen"] or "~", layer["depth"]))
        for n, layer in enumerate(self.layers, 1):
            layer["id"] = n

        self.events = [
            {
                "record_id": ev["record_id"],
                "channel": ev["channel"],
                "eid": ev["eid"],
                "pid": ev["pid"],
                "time": ev["time"],
                "script_block_id": (ev["data"].get("ScriptBlockId") or "").strip("{}").lower(),
                "part": f"{ev['data'].get('MessageNumber', '1')}/{ev['data'].get('MessageTotal', '1')}",
            }
            for ev in sorted(ps_events, key=lambda e: (e["time"], e["record_id"]))[: self.opts["max_events"]]
        ]
        return self

    def report(self):
        """The results['scripts'][<engine>] section (JSON safe, without file content)."""
        layers = []
        ids = {layer["sha256"]: layer["id"] for layer in self.layers}
        by_hash = {x["hash"]: x["id"] for x in self.layers}
        for layer in self.layers:
            out = {k: v for k, v in layer.items() if k != "hash" and not k.startswith("_")}
            out["parent_id"] = ids.get(layer["parent"]) if layer["parent"] else None
            out["children_ids"] = [ids[c] for c in dict.fromkeys(layer["children"]) if c in ids]
            text = layer["text"]
            out["text_truncated"] = len(text) > self.opts["max_report_text"]
            out["text"] = text[: self.opts["max_report_text"]]
            out["strings"] = []
            for s in layer["strings"]:
                item = {k: v for k, v in s.items() if not k.startswith("_")}
                if s.get("_layer_hash"):
                    item["layer_id"] = by_hash.get(s["_layer_hash"])
                out["strings"].append(item)
            out["payloads"] = list(dict.fromkeys(layer["payloads"]))
            out["engine"] = self.engine
            out["ext"] = ENGINES[self.engine]["ext"]
            layers.append(out)
        payloads = []
        for p in self.payloads.values():
            item = {k: v for k, v in p.items() if not k.startswith("_")}
            item["layer_id"] = ids.get(p["layer"])
            payloads.append(item)
        visible = [layer for layer in self.layers if not layer["benign"]]
        return {
            "engine": self.engine,
            "label": ENGINES[self.engine]["label"],
            "layers": layers,
            "payloads": payloads,
            "events": self.events,
            "script_block_logging": bool(self.events),
            "summary": {
                "layers": len(visible),
                "benign_hidden": len(self.layers) - len(visible),
                "script_blocks": sum(len(layer["script_block_ids"]) for layer in self.layers),
                "events": len(self.events),
                "processes": len({p for layer in visible for p in layer["pids"]}),
                "max_depth": max((layer["depth"] for layer in visible), default=0),
                "sources": sorted({s for layer in self.layers for s in layer["sources"]}),
            },
        }

    def payload_data(self):
        """(record, bytes) for every accepted payload candidate."""
        return [(p, p["_data"]) for p in self.payloads.values() if p["status"] != "rejected"]


# --------------------------------------------------------------------------- .NET assemblies


def assembly_info(data):
    """Assembly name, version and module from the .NET metadata (dnfile, optional)."""
    info = {"name": "", "version": "", "module": ""}
    try:
        import dnfile
    except ImportError:
        return info
    for name in ("dnfile", "dnfile.stream"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        dn = dnfile.dnPE(data=data)
        tables = getattr(getattr(dn, "net", None), "mdtables", None)
        if tables is None:
            return info
        rows = getattr(getattr(tables, "Assembly", None), "rows", None) or []
        if rows:
            row = rows[0]
            info["name"] = str(row.Name or "")
            info["version"] = f"{row.MajorVersion}.{row.MinorVersion}.{row.BuildNumber}.{row.RevisionNumber}"
        modules = getattr(getattr(tables, "Module", None), "rows", None) or []
        if modules:
            info["module"] = str(modules[0].Name or "")
    except Exception as e:  # malformed or truncated metadata
        log.debug("dnfile could not parse assembly: %s", e)
    return info


class DotNetAnalysis:
    """results['scripts']['dotnet']: assemblies passed to AMSI by Assembly.Load(byte[]).

    The AMSI buffer is the assembly itself, so there is nothing to decode: each unique
    assembly is identified, linked to the script that produced it (same SHA256 as a
    blob extracted from a script layer) and offered as a payload. Content cut short by
    the ETW event size limit is reported but never added to Payloads.
    """

    def __init__(self, options=None):
        self.opts = dict(DEFAULTS)
        for key, value in (options or {}).items():
            if key in DEFAULTS:
                with suppress(TypeError, ValueError):
                    self.opts[key] = int(value)
        self.assemblies = {}
        self.payloads = {}

    def run(self, amsi_items=None, processes=None, script_reports=None):
        processes = processes or {}
        extracted = {}
        for engine, report in (script_reports or {}).items():
            for p in report.get("payloads", []):
                extracted.setdefault(
                    p["sha256"], {"engine": engine, "label": report.get("label", engine), "layer_id": p.get("layer_id")}
                )
        for item in sorted((i for i in amsi_items or [] if i.get("engine") == "dotnet"), key=lambda i: i["time"] or ""):
            data = item["data"]
            if not data:
                continue
            sha256 = hashlib.sha256(data).hexdigest()
            is_truncated = bool(item.get("truncated"))
            content_size = item.get("content_size") or len(data)
            # a truncated ETW capture and a complete amsidump capture have different SHA256s;
            # match them by prefix so the complete capture supersedes the truncated one
            if is_truncated:
                complete = next(
                    (
                        a
                        for a in self.assemblies.values()
                        if not a["truncated"]
                        and a["size"] >= len(data)
                        and (not content_size or a["size"] == content_size)
                        and a["_data"].startswith(data)
                    ),
                    None,
                )
                if complete is not None:
                    if item["source"] not in complete["sources"]:
                        complete["sources"].append(item["source"])
                    continue
            else:
                for trunc_sha, trunc_entry in list(self.assemblies.items()):
                    if (
                        trunc_entry["truncated"]
                        and len(data) >= trunc_entry["size"]
                        and (not trunc_entry["content_size"] or trunc_entry["content_size"] == len(data))
                        and data.startswith(trunc_entry["_data"])
                    ):
                        existing = self.assemblies.pop(trunc_sha)
                        entry = self.assemblies.get(sha256)
                        if entry is None:
                            existing.update(
                                {
                                    "sha256": sha256,
                                    "size": len(data),
                                    "content_size": content_size,
                                    "truncated": False,
                                    "type": file_type(data) or "Data",
                                    "loaded_by": existing["loaded_by"] or extracted.get(sha256),
                                    "_data": data,
                                }
                            )
                            existing.update(assembly_info(data))
                            self.assemblies[sha256] = existing
                        else:
                            for src in existing["sources"]:
                                if src not in entry["sources"]:
                                    entry["sources"].append(src)
                        break
            entry = self.assemblies.get(sha256)
            if entry is None:
                proc = processes.get(item["pid"]) or {}
                image = os.path.basename(_as_str(proc.get("image")).replace("\\", "/")) if proc.get("image") else ""
                if not image:
                    m = re.search(r"([^\\/_]+\.exe)", item.get("app") or "", re.I)
                    image = m.group(1) if m else ""
                entry = {
                    "id": len(self.assemblies) + 1,
                    "sha256": sha256,
                    "size": len(data),
                    "content_size": content_size,
                    "truncated": is_truncated,
                    "pid": item["pid"],
                    "process": image,
                    "time": item["time"],
                    "sources": [],
                    "type": file_type(data) or "Data",
                    "loaded_by": extracted.get(sha256),
                    "_data": data,
                }
                entry.update(assembly_info(data))
                self.assemblies[sha256] = entry
            if item["source"] not in entry["sources"]:
                entry["sources"].append(item["source"])
            if entry["truncated"] and not is_truncated:
                entry.update({"truncated": False, "size": len(data), "_data": data})
        for n, entry in enumerate(self.assemblies.values(), 1):
            entry["id"] = n
        for entry in self.assemblies.values():
            record = {
                "sha256": entry["sha256"],
                "size": entry["size"],
                "chain": ["Assembly.Load (AMSI)"],
                "layer": "",
                "pid": entry["pid"],
                "type": entry["type"],
                "code": DOTNET_ASSEMBLY,
                "assembly_id": entry["id"],
                "_data": entry["_data"],
            }
            if entry["truncated"]:
                record.update(
                    {
                        "validation": f"Truncated by the ETW event size limit ({entry['size']} of {entry['content_size']} bytes)",
                        "status": "rejected",
                        "reason": "truncated",
                    }
                )
            elif entry["_data"][:2] != b"MZ":
                record.update({"validation": "Not a PE file", "status": "rejected", "reason": "not a PE file"})
            else:
                record.update({"validation": "Complete assembly from AMSI", "status": "candidate", "reason": ""})
            self.payloads[entry["sha256"]] = record
        return self

    def report(self):
        assemblies = [{k: v for k, v in a.items() if not k.startswith("_")} for a in self.assemblies.values()]
        payloads = [{k: v for k, v in p.items() if not k.startswith("_")} for p in self.payloads.values()]
        return {
            "engine": "dotnet",
            "label": ".NET",
            "assemblies": assemblies,
            "payloads": payloads,
            "summary": {
                "assemblies": len(assemblies),
                "truncated": sum(1 for a in assemblies if a["truncated"]),
                "processes": len({a["pid"] for a in assemblies if a["pid"]}),
                "sources": sorted({s for a in assemblies for s in a["sources"]}),
            },
        }

    def payload_data(self):
        return [(p, p["_data"]) for p in self.payloads.values() if p["status"] != "rejected"]
