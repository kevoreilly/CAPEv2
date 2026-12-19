# Copyright (C) 2015 Kevin O'Reilly kevin.oreilly@contextis.co.uk
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import collections
import copy
import hashlib
import json
import logging
import os
import re
import tempfile
import timeit
from contextlib import suppress
from pathlib import Path

from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.cape_utils import (
    cape_name_from_yara,
    is_duplicated_binary,
    pe_map,
    sort_dumps_by_detection,
    static_config_parsers,
)
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.integrations.file_extra_info import DuplicatesType, static_file_info
from lib.cuckoo.common.integrations.shellcode_utils import (
    SHELLCODE_CODE_MAPPING,
    extract_shellcode_payloads,
    process_file_shellcode,
)
from lib.cuckoo.common.objects import File
from lib.cuckoo.common.path_utils import path_exists, path_get_size
from lib.cuckoo.common.process_timeout import reset_task_budgets
from lib.cuckoo.common.replace_patterns_utils import _clean_path
from lib.cuckoo.common.utils import (
    add_family_detection,
    convert_to_printable_and_truncate,
    get_clamav_consensus,
    get_files_storage_path,
    get_options,
    make_bytes,
    texttypes,
    wide2str,
)
from dev_utils.mongodb import mongo_find_one

processing_conf = Config("processing")
integrations_conf = Config("integrations")
externalservices_conf = Config("externalservices")
reporting_conf = Config("reporting")

HAVE_VIRUSTOTAL = False
if processing_conf.virustotal.enabled and not processing_conf.virustotal.on_demand:
    with suppress(ImportError):
        from lib.cuckoo.common.integrations.virustotal import vt_lookup
        HAVE_VIRUSTOTAL = True

HAVE_FLARE_CAPA = False
# required to not load not enabled dependencies
if integrations_conf.flare_capa.enabled and not integrations_conf.flare_capa.on_demand:
    from lib.cuckoo.common.integrations.capa import HAVE_FLARE_CAPA, flare_capa_details

MISP_HASH_LOOKUP = False
if externalservices_conf.misp.enabled:
    with suppress(Exception):
        from lib.cuckoo.common.integrations.misp import MISP_HASH_LOOKUP, misp_hash_lookup

# CAPE output types. To correlate with cape\cape.h in monitor
COMPRESSION = 2
TYPE_STRING = 0x100

log = logging.getLogger(__name__)

code_mapping = {
    # UPX
    0x1000: "Unpacked PE Image",
    0x6A: "AMSI Buffer",
    0x6B: "AMSI Stream",
    # recovered statically by static_shellcode_check from a shellcode payload
    **SHELLCODE_CODE_MAPPING,
}

inject_map = {
    3: "Injected PE Image",
    4: "Injected Shellcode/Data",
}

unpack_map = {
    8: "Unpacked PE Image",
    9: "Unpacked Shellcode",
}

_DUMP_CREATED_RE = re.compile(
    r"(?:(?:Payload|Unpacked image|Monitor dump) successfully created|Process dump output file):\s*(.+?)(?:\s*\(size\s+\d+\s+bytes\))?\s*$"
)
_DUMP_ON_API_CALL_RE = re.compile(r"Dump-on-API:\s*(\S+)\s+call detected")
_DUMP_ON_API_DUMPED_RE = re.compile(
    r"Dump-on-API:\s*Dumped memory region at\s*(0x[0-9a-fA-F]+)\s+due to\s+(\S+)\s+call\.?"
)
_BREAKPOINT_HIT_RE = re.compile(r"Breakpoint\s+(\d+)\s+at\s+(0x[0-9a-fA-F]+)")
_ACTION_DISPATCHER_DUMP_RE = re.compile(
    r"ActionDispatcher:\s*Dumped\s+(?:region|breaking module|image)\s+at\s+(0x[0-9a-fA-F]+)"
)
_PROCESS_OEP_DUMP_RE = re.compile(
    r"ProcessOEP:\s*Dumped module with OEP at\s+(0x[0-9a-fA-F]+),\s*base\s+(0x[0-9a-fA-F]+)"
)
_YARA_HIT_RE = re.compile(r"YaraScan hit:\s*(\S+)")
_YARA_DUMP_RE = re.compile(r"YaraScan:\s*Dump of region at\s+(0x[0-9a-fA-F]+)\s+triggered by Yara")


def _normalize_hex_addr(addr: str) -> str:
    if not addr or not isinstance(addr, str):
        return ""
    addr = addr.strip().lower()
    if addr.startswith("0x"):
        try:
            return hex(int(addr, 16))
        except ValueError:
            return addr
    return addr


def _normalize_guest_path(path: str) -> str:
    if not path or not isinstance(path, str):
        return ""
    return path.strip().replace("/", "\\").lower()


def extract_dump_triggers(log_path: str = "", analysis_path: str = "", options_str: str = "") -> dict:
    """Correlate CAPE payload dumps with the debugger breakpoint or dump-on-api option that generated them."""
    by_guest_path = {}
    by_address = {}
    opts = get_options(options_str or "")

    def _format_bp_trigger(bp_idx: str, bp_addr: str) -> str:
        opt_key = f"bp{bp_idx}"
        br_key = f"br{bp_idx}"
        action_key = f"action{bp_idx}"
        label = f"{opt_key}={opts[opt_key]}" if opt_key in opts else (f"{br_key}={opts[br_key]}" if br_key in opts else f"bp{bp_idx}")
        if bp_addr:
            label = f"{label} ({bp_addr})"
        if action_key in opts:
            label = f"{label} -> {action_key}={opts[action_key]}"
        return label

    log_files = []
    if log_path and path_exists(log_path):
        log_files.append(log_path)
    if analysis_path:
        debugger_dir = os.path.join(analysis_path, "debugger")
        if path_exists(debugger_dir):
            try:
                for fname in sorted(os.listdir(debugger_dir)):
                    if fname.endswith(".log"):
                        log_files.append(os.path.join(debugger_dir, fname))
            except OSError:
                pass

    for lpath in log_files:
        pending_api = ""
        last_bp = ""
        last_yara = ""
        last_created_keys = []
        try:
            with open(lpath, "r", encoding="utf-8", errors="ignore") as f:
                for raw_line in f:
                    line = raw_line.strip()
                    if not line:
                        continue

                    m_api_call = _DUMP_ON_API_CALL_RE.search(line)
                    if m_api_call:
                        pending_api = m_api_call.group(1).rstrip(".")
                        continue

                    m_bp = _BREAKPOINT_HIT_RE.search(line)
                    if m_bp:
                        last_bp = _format_bp_trigger(m_bp.group(1), m_bp.group(2))
                        continue

                    m_yara = _YARA_HIT_RE.search(line)
                    if m_yara:
                        last_yara = m_yara.group(1).rstrip(".")
                        continue

                    m_created = _DUMP_CREATED_RE.search(line)
                    if m_created:
                        gpath = _normalize_guest_path(m_created.group(1))
                        gbase = gpath.rsplit("\\", 1)[-1] if gpath else ""
                        last_created_keys = [k for k in (gpath, gbase) if k]
                        if pending_api:
                            for k in last_created_keys:
                                by_guest_path[k] = f"dump-on-api={pending_api}"
                        elif last_bp:
                            for k in last_created_keys:
                                by_guest_path.setdefault(k, last_bp)
                        continue

                    m_api_dumped = _DUMP_ON_API_DUMPED_RE.search(line)
                    if m_api_dumped:
                        addr = _normalize_hex_addr(m_api_dumped.group(1))
                        api_name = m_api_dumped.group(2).rstrip(".")
                        trigger = f"dump-on-api={api_name}"
                        if addr:
                            by_address[addr] = trigger
                        for k in last_created_keys:
                            by_guest_path[k] = trigger
                        pending_api = ""
                        last_created_keys = []
                        continue

                    m_act = _ACTION_DISPATCHER_DUMP_RE.search(line)
                    if m_act:
                        addr = _normalize_hex_addr(m_act.group(1))
                        trigger = last_bp or "ActionDispatcher"
                        if addr:
                            by_address[addr] = trigger
                        for k in last_created_keys:
                            by_guest_path[k] = trigger
                        last_created_keys = []
                        continue

                    m_oep = _PROCESS_OEP_DUMP_RE.search(line)
                    if m_oep:
                        oep = m_oep.group(1)
                        base = _normalize_hex_addr(m_oep.group(2))
                        trigger = f"{last_bp} (OEP {oep})" if last_bp else f"OEP ({oep})"
                        if base:
                            by_address[base] = trigger
                        for k in last_created_keys:
                            by_guest_path[k] = trigger
                        last_created_keys = []
                        continue

                    m_ydump = _YARA_DUMP_RE.search(line)
                    if m_ydump:
                        addr = _normalize_hex_addr(m_ydump.group(1))
                        trigger = f"YARA: {last_yara}" if last_yara else "YARA"
                        if addr:
                            by_address[addr] = trigger
                        for k in last_created_keys:
                            by_guest_path[k] = trigger
                        last_created_keys = []
                        continue
        except OSError:
            continue

    return {"by_guest_path": by_guest_path, "by_address": by_address}



class CAPE(Processing):
    """CAPE output file processing."""

    key = "CAPE"

    def add_family_detections(self, file_info, cape_names):
        for cape_name in cape_names:
            if cape_name != "UPX" and cape_name:
                if processing_conf.detections.yara:
                    add_family_detection(self.results, cape_name, "Yara", file_info["sha256"])
            if file_info.get("pid"):
                self.detect2pid(str(file_info["pid"]), cape_name)

    def detect2pid(self, pid: str, cape_name: str):
        self.results.setdefault("detections2pid", {}).setdefault(pid, [])
        if cape_name not in self.results["detections2pid"][pid]:
            self.results["detections2pid"][pid].append(cape_name)

    @staticmethod
    def ensure_config_key(cape_name, config):
        """Make sure that the cape_name is the top-level key of the config.
        Return the resulting config.
        """
        if cape_name not in config:
            config = {cape_name: config}
        return config

    def _cape_type_string(self, type_strings, file_info, append_file):
        if file_info["cape_type_code"] in code_mapping:
            file_info["cape_type"] = code_mapping[file_info["cape_type_code"]]
            append_file = True
        if any(i in type_strings for i in ("PE32+", "PE32")):
            if not file_info["cape_type"]:
                return append_file
            pe_type = "PE32+" if "PE32+" in type_strings else "PE32"
            file_info["cape_type"] += pe_map[pe_type]
            file_info["cape_type"] += "DLL" if type_strings[2] == ("(DLL)") else "executable"
        elif type_strings[0] == "MS-DOS":
            file_info["cape_type"] = "DOS MZ image: executable"
        else:
            file_info["cape_type"] = file_info["cape_type"] or "unknown"
        return append_file

    def _metadata_processing(self, metadata, file_info, append_file):
        type_string = ""
        file_info["cape_type_code"] = 0
        file_info["cape_type"] = ""

        metastrings = metadata.get("metadata", "").split(";?")
        if len(metastrings) > 2:
            file_info["process_path"] = _clean_path(metastrings[1], self.options.replace_patterns)
            file_info["process_name"] = metastrings[1].rsplit("\\", 1)[-1]
        if len(metastrings) > 3:
            file_info["module_path"] = _clean_path(metastrings[2], self.options.replace_patterns)

        if metadata.get("pids"):
            file_info["pid"] = metadata["pids"][0] if len(metadata["pids"]) == 1 else ",".join(str(p) for p in metadata["pids"])

        if metastrings and metastrings[0] and metastrings[0].isdigit():
            file_info["cape_type_code"] = int(metastrings[0])
            if file_info["cape_type_code"] == TYPE_STRING:
                if len(metastrings) > 4:
                    type_string = metastrings[3]

            elif file_info["cape_type_code"] == COMPRESSION:
                file_info["cape_type"] = "Decompressed PE Image"

            elif file_info["cape_type_code"] in inject_map:
                file_info["cape_type"] = inject_map[file_info["cape_type_code"]]
                if len(metastrings) > 4:
                    file_info["target_path"] = metastrings[3]
                    file_info["target_process"] = metastrings[3].rsplit("\\", 1)[-1]
                    file_info["target_pid"] = metastrings[4]

            elif file_info["cape_type_code"] in unpack_map:
                file_info["cape_type"] = unpack_map[file_info["cape_type_code"]]
                if len(metastrings) > 4:
                    file_info["virtual_address"] = metastrings[3]
                if len(metastrings) > 5 and metastrings[4]:
                    file_info["dump_trigger"] = metastrings[4]

            type_strings = file_info["type"].split()
            append_file = self._cape_type_string(type_strings, file_info, append_file)

        if not file_info.get("dump_trigger"):
            trigger = self._resolve_dump_trigger(metadata, file_info)
            if trigger:
                file_info["dump_trigger"] = trigger

        return type_string, append_file

    def _resolve_dump_trigger(self, metadata: dict, file_info: dict) -> str:
        triggers = getattr(self, "_dump_triggers", None) or {}
        by_guest_path = triggers.get("by_guest_path") or {}
        by_address = triggers.get("by_address") or {}

        guest_filepath = _normalize_guest_path(metadata.get("filepath", ""))
        if guest_filepath:
            if guest_filepath in by_guest_path:
                return by_guest_path[guest_filepath]
            guest_base = guest_filepath.rsplit("\\", 1)[-1]
            if guest_base and guest_base in by_guest_path:
                return by_guest_path[guest_base]

        vaddr = _normalize_hex_addr(file_info.get("virtual_address", ""))
        if vaddr and vaddr in by_address:
            return by_address[vaddr]

        return ""

    def _maybe_rebuild_dotnet_pe(self, file_path: str, metadata: dict, category: str) -> str | None:
        """Rebuild a memory-mapped .NET PE into a temporary file without mutating the source directory."""
        if not processing_conf.CAPE.get("dotnet_rebuild", False) or category not in ("procdump", "dropped", "CAPE"):
            return None

        type_string = ""
        raw_meta = metadata.get("metadata")
        metastrings = raw_meta.split(";?") if isinstance(raw_meta, str) else []
        if len(metastrings) > 0 and metastrings[0].isdigit() and int(metastrings[0]) == TYPE_STRING:
            if len(metastrings) > 4:
                type_string = metastrings[3]

        if ".NET" not in type_string and category != "procdump":
            return None

        temp_rebuilt_path = None
        try:
            file_size_limit = int(processing_conf.CAPE.get("max_file_size", 90) or 90) * 1024 * 1024
            if os.path.getsize(file_path) < file_size_limit:
                with open(file_path, "rb") as f_in:
                    pe_data = f_in.read()

                if pe_data.startswith(b"MZ") and b"BSJB" in pe_data:
                    from lib.cuckoo.common.dotnet_utils import rebuild_dotnet_pe

                    rebuilt_data = rebuild_dotnet_pe(pe_data)
                    if rebuilt_data and rebuilt_data != pe_data:
                        with tempfile.NamedTemporaryFile(
                            prefix="cape_dotnet_rebuilt_",
                            suffix=".bin",
                            delete=False,
                        ) as f_out:
                            f_out.write(rebuilt_data)
                            temp_rebuilt_path = f_out.name
                        log.debug("Successfully rebuilt .NET PE headers for %s", file_path)
        except Exception as e:
            if temp_rebuilt_path:
                with suppress(OSError):
                    os.unlink(temp_rebuilt_path)
                temp_rebuilt_path = None
            log.error("Failed to execute .NET PE rebuilder on %s: %s", file_path, e)

        return temp_rebuilt_path

    def process_file(self, file_path, append_file, metadata: dict, *, category: str, duplicated: DuplicatesType) -> dict:
        """Process file.
        @return: file_info
        """

        if not path_exists(file_path):
            log.debug("file doesn't exist: %s", file_path)
            return

        orig_file_path = file_path
        temp_rebuilt_path = self._maybe_rebuild_dotnet_pe(file_path, metadata, category)
        active_path = temp_rebuilt_path or file_path
        try:
            return self._process_file_inner(
                active_path,
                append_file,
                metadata,
                category=category,
                duplicated=duplicated,
                metadata_key=orig_file_path,
            )
        finally:
            if temp_rebuilt_path:
                with suppress(OSError):
                    os.unlink(temp_rebuilt_path)

    def _process_file_inner(
        self,
        file_path,
        append_file,
        metadata: dict,
        *,
        category: str,
        duplicated: DuplicatesType,
        metadata_key: str,
    ) -> dict:
        cape_names = set()
        buf_size = self.options.get("buffer", 8192)
        # ToDo filename argument for procdump

        # Optimize to not load all if duplicated, it stores sha256 in file object
        f = File(file_path, metadata.get("metadata", ""))
        sha256 = f.get_sha256()

        if sha256 in duplicated["sha256"]:
            log.debug("Skipping file that has already been processed: %s", sha256)
            return
        else:
            duplicated["sha256"].add(sha256)

        cached = False
        pefile_object = None
        run_static = True
        preview_configs_by_name = {}

        # Calculate options hash to prevent poisoning
        opts = get_options(self.task.get("options", ""))
        sorted_opts = json.dumps(opts, sort_keys=True)
        options_hash = hashlib.sha256(sorted_opts.encode()).hexdigest()

        if processing_conf.CAPE.file_cache or (reporting_conf.mongodb.enabled and category in ("static", "file")):
            try:
                db_file = mongo_find_one("files", {"_id": sha256})
                if db_file and (
                    processing_conf.CAPE.file_cache
                    or self.task.get("id") in db_file.get("_task_ids", [])
                    or bool(db_file.get("static_preview_enriched"))
                ):
                    for cfg in db_file.get("static_preview_malware_conf") or []:
                        if isinstance(cfg, dict):
                            for k, v in cfg.items():
                                if k != "_associated_config_hashes" and isinstance(v, dict):
                                    preview_configs_by_name[k] = v
                    # Security Fix: Update path immediately
                    db_file["path"] = file_path
                    for internal_key in ("_id", "_task_ids", "static_preview_malware_conf", "static_preview_enriched"):
                        db_file.pop(internal_key, None)

                    yara_match = db_file.get("yara_hash", "") == File.yara_rules_hash
                    options_match = db_file.get("options_hash", "") == options_hash
                    file_info = db_file
                    cached = True
                    if processing_conf.CAPE.file_cache and yara_match and options_match:
                        run_static = False
                        if HAVE_VIRUSTOTAL:
                            # We might want to refresh VT based on cache policy
                            vt_details = vt_lookup("file", sha256, self.results, file_category=category)
                            if vt_details:
                                file_info["virustotal"] = vt_details
                    else:
                        # We need to re-run static/tools
                        run_static = True

                    if not yara_match:
                        # Update YARA
                        file_info["yara"] = f.get_yara()
                        file_info["cape_yara"] = f.get_yara(category="CAPE")
                        file_info["yara_hash"] = File.yara_rules_hash

                    if "options_hash" not in file_info:
                        file_info["options_hash"] = options_hash
                    if "yara_hash" not in file_info:
                        file_info["yara_hash"] = File.yara_rules_hash

                    if processing_conf.CAPE.pefile_store:
                        # Populate internal pe object for self.results["pefiles"]
                        f.get_type()
                        pefile_object = f.pe

            except Exception as e:
                log.exception(e)

        if not cached:
            file_info, pefile_object = f.get_all()
            file_info["yara_hash"] = File.yara_rules_hash
            run_static = True

        if "type" not in file_info:
            file_info["type"] = f.get_type()
        # `file_info` can come straight from the mongo file cache, which may
        # predate magika being enabled (or a model change). Backfill it.
        magika_cfg = getattr(processing_conf, "magika", None)
        if magika_cfg and getattr(magika_cfg, "enabled", False) and "magika" not in file_info and hasattr(f, "get_magika"):
            magika_result = f.get_magika()
            if magika_result:
                file_info["magika"] = magika_result
        if "name" not in file_info:
            file_info["name"] = f.get_name()
        if "guest_paths" not in file_info:
            file_info["guest_paths"] = f.guest_paths

        file_info["options_hash"] = options_hash

        if category in ("static", "file"):
            file_info["name"] = Path(self.task["target"]).name

        if pefile_object:
            self.results.setdefault("pefiles", {}).setdefault(file_info["sha256"], pefile_object)

        if file_info.get("clamav") and processing_conf.detections.clamav:
            clamav_detection = get_clamav_consensus(file_info["clamav"])
            if clamav_detection:
                add_family_detection(self.results, clamav_detection, "ClamAV", file_info["sha256"])

        # should we use dropped path here?
        if run_static:
            static_file_info(
                file_info,
                file_path,
                str(self.task["id"]),
                self.task.get("package", ""),
                self.task.get("options", ""),
                self.self_extracted,
                self.results,
                duplicated,
                category=category,
            )

        type_string, append_file = self._metadata_processing(metadata, file_info, append_file)
        if metadata.get("extracted_from"):
            file_info["extracted_from"] = metadata["extracted_from"]
        else:
            file_info.pop("extracted_from", None)

        if category in ("static", "file"):
            if MISP_HASH_LOOKUP:
                misp_hash_lookup(file_info["sha256"], str(self.task["id"]), file_info)

            self.results["target"] = {
                "category": category,
                "file": file_info,
            }

            if not path_exists(self.task["target"]):
                log.error("Target file doesn't exist anymore. That will prevent data to be shown on webgui")
        elif processing_conf.CAPE.dropped and category in ("dropped", "package"):
            if category == "dropped":
                file_info.update(metadata.get(file_info["path"][0], {}))
                file_info["guest_paths"] = list(
                    dict.fromkeys(
                        _clean_path(path.get("filepath", ""), self.options.replace_patterns)
                        for path in metadata.get(metadata_key, [])
                        if path.get("filepath")
                    )
                )
                if not file_info["guest_paths"] and category == "dropped" and "CAPE" not in metadata.get("filepath", ""):
                    file_info["guest_paths"] = [_clean_path(metadata.get("filepath", ""), self.options.replace_patterns)]
                file_info["name"] = list(
                    dict.fromkeys(
                        path.get("filepath", "").rsplit("\\", 1)[-1]
                        for path in metadata.get(metadata_key, [])
                        if path.get("filepath")
                    )
                ) or [metadata.get("filepath", "").rsplit("\\", 1)[-1]]
                if category == "dropped":
                    with suppress(UnicodeDecodeError):
                        with open(file_info["path"], "r") as drop_open:
                            filedata = drop_open.read(buf_size + 1)
                            filedata = wide2str(filedata)
                            # ToDo doesn't work. +12 is: " <truncated>"
                            file_info["data"] = convert_to_printable_and_truncate(filedata, buf_size)[: buf_size + 12]

            self.results.setdefault("dropped", []).append(file_info)
        elif processing_conf.CAPE.procdump and category == "procdump":
            if any(texttype in file_info["type"] for texttype in texttypes):
                with suppress(UnicodeDecodeError):
                    with open(file_info["path"], "r") as drop_open:
                        filedata = drop_open.read(buf_size + 1)
                        # ToDo doesn't work. +12 is: " <truncated>"
                        file_info["data"] = convert_to_printable_and_truncate(filedata, buf_size)[: buf_size + 12]
            if file_info.get("pid"):
                _ = cape_name_from_yara(file_info, file_info["pid"], self.results)

            # ToDo https://github.com/mandiant/capa/issues/2620
            if (
                HAVE_FLARE_CAPA
                and "flare_capa" not in file_info
                and ("PE32" in file_info["type"] or "MS-DOS executable" in file_info["type"])
                and int(path_get_size(file_path) / (1024 * 1024)) <= int(processing_conf.CAPE.get("max_file_size", 90) or 90)
            ):
                pretime = timeit.default_timer()
                capa_details = flare_capa_details(file_path, "procdump")
                if capa_details:
                    file_info["flare_capa"] = capa_details
                self.add_statistic_tmp("flare_capa", "time", pretime)

            self.results.setdefault(category, []).append(file_info)

        # Process CAPE Yara hits
        # Prefilter extracted data + beauty is better than oneliner:
        all_files = []
        for _, value in file_info.get("selfextract", {}).items():
            for file in value.get("extracted_files", []):
                if not file.get("cape_yara", []):
                    continue
                if file.get("data", b""):
                    extracted_file_data = make_bytes(file["data"])
                else:
                    extracted_path = file.get("path", "")
                    if not (extracted_path and path_exists(extracted_path)) and file.get("sha256"):
                        candidate = os.path.join(self.self_extracted, file["sha256"]) if self.self_extracted else ""
                        if candidate and path_exists(candidate):
                            extracted_path = candidate
                        else:
                            with suppress(ValueError):
                                storage_candidate = get_files_storage_path(file["sha256"])
                                if path_exists(storage_candidate):
                                    extracted_path = storage_candidate
                    if not (extracted_path and path_exists(extracted_path)):
                        continue
                    extracted_file_data = Path(extracted_path).read_bytes()
                for yara in file["cape_yara"]:
                    all_files.append(
                        (
                            f"[{file.get('sha256', '')}]{file_info['path']}",
                            extracted_file_data,
                            yara,
                        )
                    )

        # Get the file data
        file_data = None
        if path_exists(file_info["path"]):
            file_data = Path(file_info["path"]).read_bytes()
            for yara in file_info["cape_yara"]:
                all_files.append((file_info["path"], file_data, yara))

        executed_config_parsers = collections.defaultdict(set)
        for tmp_path, tmp_data, hit in all_files:
            # Check for a payload or config hit
            cape_name = None
            try:
                if File.yara_hit_provides_detection(hit):
                    file_info["cape_type"] = hit["meta"]["cape_type"]
                    cape_name = File.get_cape_name_from_yara_hit(hit)
                    cape_names.add(cape_name)
            except Exception as e:
                log.error("Cape type error: %s", str(e))
            type_strings = file_info["type"].split()
            if "-bit" not in file_info["cape_type"]:
                append_file = self._cape_type_string(type_strings, file_info, append_file)

            if cape_name and cape_name not in executed_config_parsers[tmp_path]:
                if tmp_path == file_info["path"] and cape_name in preview_configs_by_name:
                    tmp_config = {cape_name: copy.deepcopy(preview_configs_by_name[cape_name])}
                else:
                    tmp_config = static_config_parsers(cape_name, tmp_path, tmp_data)
                self.update_cape_configs(cape_name, tmp_config, file_info)
                executed_config_parsers[tmp_path].add(cape_name)

        if type_string:
            file_info["cape_type"] = type_string
            if "config" in type_string.lower():
                append_file = False
            cape_name = File.get_cape_name_from_cape_type(type_string)
            if cape_name and cape_name not in executed_config_parsers and file_data:
                tmp_config = static_config_parsers(cape_name, file_info["path"], file_data)
                if tmp_config:
                    cape_names.add(cape_name)
                    log.debug("CAPE: config returned for: %s", cape_name)
                    self.update_cape_configs(cape_name, tmp_config, file_info)

        shellcode_payloads = process_file_shellcode(
            file_info,
            file_data,
            category=category,
            task=self.task,
            opts=opts,
            results=self.results,
            detect2pid=self.detect2pid,
            add_statistic=self.add_statistic_tmp,
        )

        self.link_configs_to_analysis()
        self.add_family_detections(file_info, cape_names)

        # Remove duplicate payloads from web ui
        for cape_file in self.cape["payloads"] or []:
            if file_info["size"] == cape_file["size"]:
                append_file = is_duplicated_binary(file_info, cape_file, append_file)

        if append_file:
            # ToDo https://github.com/mandiant/capa/issues/2620
            if (
                HAVE_FLARE_CAPA
                and category == "CAPE"
                and "flare_capa" not in file_info
                and ("PE32" in file_info["type"] or "MS-DOS executable" in file_info["type"])
                and int(path_get_size(file_path) / (1024 * 1024)) <= int(processing_conf.CAPE.get("max_file_size", 90) or 90)
            ):
                pretime = timeit.default_timer()
                capa_details = flare_capa_details(file_path, "cape")
                if capa_details:
                    file_info["flare_capa"] = capa_details
                self.add_statistic_tmp("flare_capa", "time", pretime=pretime)
            self.cape["payloads"].append(file_info)

        if metadata_key != file_path and file_info.get("path") == file_path:
            file_info["path"] = metadata_key

        if shellcode_payloads:
            deferred = getattr(self, "_deferred_shellcode_payloads", None)
            if deferred is not None:
                deferred.append((file_info, shellcode_payloads))
            else:
                extract_shellcode_payloads(
                    file_info,
                    shellcode_payloads,
                    self_extracted_dir=self.self_extracted,
                    process_file_cb=lambda path, append, meta: self.process_file(
                        path, append, meta, category="CAPE", duplicated=duplicated
                    ),
                )

    def _set_dict_keys(self):
        self.cape = {"payloads": [], "configs": []}

    def run(self):
        """Run analysis.
        @return: list of CAPE output files with related information.
        """
        reset_task_budgets()
        self._set_dict_keys()
        self._deferred_shellcode_payloads = []
        self._dump_triggers = extract_dump_triggers(
            getattr(self, "log_path", ""),
            getattr(self, "analysis_path", ""),
            self.task.get("options", "") if hasattr(self, "task") and isinstance(self.task, dict) else "",
        )
        meta = {}
        # Required to control files extracted by integrations.conf as we store them in dropped
        duplicated: DuplicatesType = collections.defaultdict(set)
        if path_exists(self.files_metadata):
            for line in open(self.files_metadata, "rb"):
                entry = json.loads(line)

                # ignore ransom files
                if entry["filepath"] in self.results.get("ransom_exclude_files", []):
                    continue

                filepath = os.path.join(self.analysis_path, entry["path"])
                if filepath in meta:
                    for p in entry.get("pids") or []:
                        if p not in meta[filepath]["pids"]:
                            meta[filepath]["pids"].append(p)
                    for p in entry.get("ppids") or []:
                        if p not in meta[filepath]["ppids"]:
                            meta[filepath]["ppids"].append(p)
                    meta[filepath][filepath].append(entry)
                else:
                    meta[filepath] = {
                        "pids": list(entry.get("pids") or []),
                        "ppids": list(entry.get("ppids") or []),
                        "filepath": entry.get("filepath", ""),
                        "metadata": entry.get("metadata", {}),
                        filepath: [entry],
                    }

        # Pre-scan ClamAV in parallel for every file we're about to process.
        # The sequential single-thread `allmatchscan` over 10-20 dropped /
        # extracted files is the dominant cost in CAPE.run() on heavy tasks
        # (~58% of total in profiling). clamd is multi-threaded server-side,
        # so fanning out N parallel scans cuts that wall-clock from
        # `sum_of_per_file_scans` to roughly `slowest_single_scan`.
        prefetch_paths = []
        if self.task["category"] in ("file", "static") and self.file_path:
            prefetch_paths.append(self.file_path)
        for folder in ("CAPE_path", "procdump_path", "dropped_path", "package_files"):
            if hasattr(self, folder):
                for dir_name, _, file_names in os.walk(getattr(self, folder)):
                    for file_name in file_names:
                        prefetch_paths.append(os.path.join(dir_name, file_name))
        if prefetch_paths:
            try:
                from lib.cuckoo.common.integrations.clamav import (
                    clear_clamav_cache, prefetch_clamav,
                )
                clear_clamav_cache()
                prefetch_clamav(prefetch_paths)
            except Exception:
                # Don't let a clamav prefetch error block analysis — the
                # legacy serial fallback inside get_clamav() still works.
                log.debug("clamav prefetch failed", exc_info=True)

        # Same lifecycle contract as the clamav cache: drop per-path magika
        # results at the task boundary so a long-lived worker can't serve a
        # stale prediction for a path that has been reused by another task.
        magika_cfg = getattr(processing_conf, "magika", None)
        if magika_cfg and getattr(magika_cfg, "enabled", False):
            try:
                from lib.cuckoo.common.integrations.magika import clear_magika_cache

                clear_magika_cache()
            except Exception:
                log.debug("magika cache clear failed", exc_info=True)

        #  Static processing of submitted file
        if self.task["category"] in ("file", "static"):
            self.process_file(
                self.file_path, False, meta.get(self.file_path, {}), category=self.task["category"], duplicated=duplicated
            )
            if "target" not in self.results:
                target_restored = False
                try:
                    db_analysis = mongo_find_one("analysis", {"info.id": int(self.task["id"])}, {"target": 1, "_id": 0})
                    if db_analysis and "target" in db_analysis:
                        self.results["target"] = db_analysis["target"]
                        target_restored = True
                        log.info("Restored missing target info from MongoDB analysis collection")
                except Exception as e:
                    log.error("Failed to restore target info from MongoDB: %s", e)

                if not target_restored:
                    json_path = os.environ.get("CAPE_REPORT") or os.path.join(self.reports_path, "report.json")
                    if path_exists(json_path):
                        try:
                            with open(json_path, "r", encoding="utf-8") as f:
                                report_data = json.load(f)
                                if "target" in report_data:
                                    self.results["target"] = report_data["target"]
                                    log.info("Restored missing target info from existing report.json")
                        except Exception as e:
                            log.error("Failed to restore target info from existing report: %s", e)

        for folder in ("CAPE_path", "procdump_path", "dropped_path", "package_files"):
            category = folder.replace("_path", "").replace("_files", "")
            if hasattr(self, folder):
                # Process dynamically dumped CAPE/procdumps files/dropped might
                # be detected as payloads and trigger config parsing
                for dir_name, _, file_names in os.walk(getattr(self, folder)):
                    for file_name in file_names:
                        filepath = os.path.join(dir_name, file_name)
                        # We want to exclude duplicate files from display in ui
                        if folder not in ("procdump_path", "dropped_path") and len(file_name) <= 64:
                            self.process_file(filepath, True, meta.get(filepath, {}), category=category, duplicated=duplicated)
                        else:
                            # We set append_file to False as we don't wan't to include
                            # the files by default in the CAPE tab
                            self.process_file(filepath, False, meta.get(filepath, {}), category=category, duplicated=duplicated)
        deferred, self._deferred_shellcode_payloads = self._deferred_shellcode_payloads, None
        for parent_info, payloads in deferred:
            extract_shellcode_payloads(
                parent_info,
                payloads,
                self_extracted_dir=self.self_extracted,
                process_file_cb=lambda path, append, meta: self.process_file(
                    path, append, meta, category="CAPE", duplicated=duplicated
                ),
            )
        if self.cape.get("payloads"):
            self.cape["payloads"] = sort_dumps_by_detection(self.cape["payloads"])
        for category_key in ("procdump", "dropped"):
            if self.results.get(category_key):
                self.results[category_key] = sort_dumps_by_detection(self.results[category_key])
        return self.cape

    def update_cape_configs(self, cape_name, config, file_obj):
        """Add the given config to self.cape["configs"]."""
        if not config:
            return

        # look for an existing config matching this cape_name; merge them if found
        for existing_config in self.cape["configs"]:
            if cape_name in existing_config:
                log.debug("CAPE: existing config found for: %s, merging - data loss may occur", cape_name)
                existing_config[cape_name].update(config[cape_name])
                config = existing_config
                self.link_configs_to_hashes(config, file_obj)
                return

        # first time a config for this cape_name was seen
        log.debug("CAPE: new config found for: %s", cape_name)
        self.cape["configs"].append(config)
        self.link_configs_to_hashes(config, file_obj)


    def link_configs_to_hashes(self, config, file_obj):
        """Link the config to the hashes it was generated from.
        Store it in a list so that the keys of the dict are fixed and not dynamic, which, if
        storing the report in ElasticSearch, could otherwise create tons of keys in the index.
        """
        sha256 = file_obj.get("sha256", "")
        current_hashes = config.setdefault("_associated_config_hashes", [])
        for hashes in current_hashes:
            if sha256 == hashes["sha256"]:
                # We've already stored this set of hashes for the config.
                break
        else:
            current_hashes.append(
                {hashtype: file_obj.get(hashtype, "") for hashtype in ("md5", "sha1", "sha256", "sha512", "sha3_384")}
            )

    def link_configs_to_analysis(self):
        """Embed associated_analysis_hashes in each config.

        This links the configs to the analysis hashes that generated it.
        """
        if self.results.get("target", {}).get("category", "") not in ("static", "file"):
            return

        target_file = self.results["target"]["file"]
        associated_analysis_hashes = {
            hashtype: target_file.get(hashtype, "") for hashtype in ("md5", "sha1", "sha256", "sha512", "sha3_384")
        }
        for config in self.cape["configs"]:
            config["_associated_analysis_hashes"] = associated_analysis_hashes
