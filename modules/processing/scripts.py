# Copyright (C) 2010-2015 Cuckoo Foundation, 2016-2026 CAPE developers.
# This file is part of CAPE Sandbox - http://www.capesandbox.com
# See the file 'docs/LICENSE' for copying permission.

"""Scripts: the script content a sample executed, its layers and what it decodes.

Engines: PowerShell, JScript, VBScript and .NET (assemblies loaded from memory). Inputs:
  * the monitor's behaviour logs: process command lines (-EncodedCommand, mshta
    javascript:/vbscript:), always available
  * auxiliary evtx: script block logging (4104) and process command lines
  * auxiliary amsi_etw: AMSI ETW content (all engines; .NET assemblies need
    amsi_etw_assemblies=1)
  * amsidump=1: capemon AmsiScanBuffer/AmsiScanString dumps
  * the submitted file when it is a .ps1/.js/.vbs script

Payloads recovered from the scripts are written to the CAPE folder and listed in
files.json before the CAPE module runs (order 0), so they are processed like any
other payload (YARA, configs, static_shellcode_check, ...). Payloads CAPE already
has from memory, injection, process dumps or dropped files are not added again.

Results go to results["scripts"][<engine>] for every engine with content, listed
in results["scripts"]["engines"]; see script_analysis.py.
"""

import hashlib
import json
import logging
import os
import shutil
import tempfile
from contextlib import suppress
from pathlib import Path

from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.integrations.script_analysis import (
    ENGINES,
    SCRIPTS_CODE_MAPPING,
    DotNetAnalysis,
    ScriptAnalysis,
    collect_monitor_processes,
    collect_processes,
    read_amsi_dumps,
    read_amsi_etw,
    read_evtx_zip,
)
from lib.cuckoo.common.objects import File
from lib.cuckoo.common.utils import add_family_detection, deduplicate_file_to_storage, get_cape_external_dir

log = logging.getLogger(__name__)

# folders whose files count as "already captured by CAPE" (relative to the analysis folder)
CAPTURE_FOLDERS = {"CAPE": "CAPE payload", "procdump": "Process dump", "files": "Dropped file", "selfextracted": "Extracted file"}

# submitted files treated as a script layer, by engine (extension, or package prefix)
PS_SCRIPT_EXTENSIONS = (".ps1", ".psm1", ".psd1")
SUBMITTED_SCRIPTS = {
    "powershell": (PS_SCRIPT_EXTENSIONS, ("ps1",)),
    "jscript": ((".js", ".jse"), ("js", "jse")),
    "vbscript": ((".vbs", ".vbe"), ("vbs", "vbe")),
}
# encoded scripts (.jse/.vbe, Script Encoder) are not decoded: their layer is the encoded text
# JavaScript runtimes (js_console analysis): a .js run by these is not Windows Script Host JScript
JS_RUNTIME_PACKAGES = ("nodejs", "bun", "deno")
ENGINE_ORDER = ("powershell", "jscript", "vbscript", "dotnet")
MAX_SUBMITTED_SCRIPT = 32 * 1024 * 1024


def yara_category_has_rules(category):
    """True when data/yara/<category> or custom/yara/<category> holds a rule file.

    get_yara() on a category with no compiled rules forces a full recompile of every
    category and then backs off with a warning, so optional categories are only
    scanned when they have rules. Mirrors the walk in File.init_yara().
    """
    for root_dir in (os.path.join(CUCKOO_ROOT, "data", "yara", category), os.path.join(CUCKOO_ROOT, "custom", "yara", category)):
        if not os.path.isdir(root_dir):
            continue
        for root, _, file_names in os.walk(root_dir, followlinks=True):
            if root.endswith("deprecated"):
                continue
            if any(name.endswith((".yar", ".yara")) for name in file_names):
                return True
    return False


def merge_yara_hits(merged, hits):
    """Merge hits by rule name: one entry per rule, strings from whichever copy matched,
    and every rule category (binaries, scripts, CAPE) the rule matched from."""
    for hit in hits or []:
        current = merged.get(hit["name"])
        category = hit.get("category")
        if current is None:
            merged[hit["name"]] = {
                **hit,
                "strings": list(hit.get("strings") or []),
                "addresses": dict(hit.get("addresses") or {}),
                "categories": [category] if category else [],
            }
            merged[hit["name"]].pop("category", None)
            continue
        if category and category not in current["categories"]:
            current["categories"].append(category)
        for string in hit.get("strings") or []:
            if string not in current["strings"]:
                current["strings"].append(string)
        for key, value in (hit.get("addresses") or {}).items():
            current["addresses"].setdefault(key, value)


class Scripts(Processing):
    """Reassemble executed script content, link its layers and recover decoded payloads."""

    key = "scripts"
    # before CAPE (order 1) so recovered payloads go through normal payload processing
    order = 0

    def _options(self):
        opts = {}
        for name in ("min_payload_size", "max_report_text", "max_strings", "max_string_len", "max_events", "max_depth"):
            value = self.options.get(name)
            if value not in (None, ""):
                opts[name] = value
        return opts

    def _own_payload_paths(self):
        """Payload files this module wrote on an earlier run (reprocessing)."""
        own = set()
        if not os.path.exists(self.files_metadata):
            return own
        codes = tuple(str(code) for code in SCRIPTS_CODE_MAPPING)
        with open(self.files_metadata, "rb") as fh:
            for line in fh:
                with suppress(ValueError):
                    entry = json.loads(line)
                    if (entry.get("metadata") or "").split(";?")[0] in codes:
                        own.add(os.path.realpath(os.path.join(self.analysis_path, entry.get("path", ""))))
        return own

    def _captured(self, sizes):
        """sha256 -> where CAPE already holds a file of that content (size-filtered hashing)."""
        found = {}
        if not sizes:
            return found
        own = self._own_payload_paths()
        for folder, label in CAPTURE_FOLDERS.items():
            base = os.path.join(self.analysis_path, folder)
            if not os.path.isdir(base):
                continue
            for dir_name, _, file_names in os.walk(base):
                for file_name in file_names:
                    path = os.path.join(dir_name, file_name)
                    if os.path.realpath(path) in own:
                        continue
                    try:
                        if os.path.getsize(path) not in sizes:
                            continue
                        digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
                    except OSError:
                        continue
                    found.setdefault(digest, {"category": label, "path": os.path.relpath(path, self.analysis_path)})
        return found

    def _add_payload(self, record, data, process_path, layer_id=None, engine="powershell"):
        """Write a payload to CAPE/ and files.json so the CAPE module processes it."""
        os.makedirs(self.CAPE_path, exist_ok=True)
        sha256 = record["sha256"]
        path = os.path.join(self.CAPE_path, sha256)
        if os.path.exists(path):
            return
        Path(path).write_bytes(data)
        with suppress(ValueError, OSError):
            cuckoo_abs = os.path.abspath(CUCKOO_ROOT)
            if os.path.commonpath([cuckoo_abs, os.path.abspath(path)]) == cuckoo_abs:
                deduplicate_file_to_storage(path, sha256, path)
        pids = [record["pid"]] if record.get("pid") else []
        entry = {
            "path": os.path.join("CAPE", sha256),
            "filepath": sha256,
            "pids": pids,
            "ppids": [],
            "metadata": f"{record['code']};?{process_path};?;?",
            "category": "CAPE",
        }
        if record.get("layer"):
            # shown on the payload card: the script layer (buffer) it was decoded from
            entry["extracted_from_script"] = {"engine": ENGINES[engine]["label"], "layer_id": layer_id, "sha256": record["layer"]}
        with open(self.files_metadata, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def _identify(self, analysis):
        """libmagic file type and Magika label for every extracted blob (accepted or not)."""
        with tempfile.TemporaryDirectory(prefix="scripts_type_", dir=get_cape_external_dir()) as tmp_dir:
            for record in analysis.payloads.values():
                if "file_type" in record:
                    continue
                path = os.path.join(tmp_dir, record["sha256"])
                Path(path).write_bytes(record["_data"])
                info = File(path)
                with suppress(Exception):
                    record["file_type"] = info.get_type() or ""
                with suppress(Exception):
                    magika = info.get_magika()
                    if magika:
                        record["magika"] = magika

    def _write_scripts(self, analysis):
        folder = os.path.join(self.analysis_path, "scripts")
        os.makedirs(folder, exist_ok=True)
        ext = ENGINES[analysis.engine]["ext"]
        for layer in analysis.layers:
            path = os.path.join(folder, f"{layer['sha256']}{ext}")
            if not os.path.exists(path):
                Path(path).write_text(layer["text"], encoding="utf-8", errors="replace")

    def _enabled(self, name, default=True):
        value = self.options.get(name, default) if self.options else default
        if isinstance(value, str):
            return value.strip().lower() in ("yes", "true", "on", "1")
        return bool(value)

    def _submitted_script(self):
        """(engine, (bytes, name)) of the submitted file when it is a script, else (None, None)."""
        task = self.task or {}
        if task.get("category") not in (None, "file"):
            return None, None
        name = os.path.basename(str(task.get("target") or ""))
        package = str(task.get("package") or "").lower()
        if package in JS_RUNTIME_PACKAGES:
            return None, None
        for engine, (extensions, packages) in SUBMITTED_SCRIPTS.items():
            if (
                name.lower().endswith(extensions)
                or (package and package in packages)
                or (engine == "powershell" and package.startswith("ps1"))
            ):
                break
        else:
            return None, None
        if not os.path.isfile(self.file_path) or os.path.getsize(self.file_path) > MAX_SUBMITTED_SCRIPT:
            return None, None
        return engine, (Path(self.file_path).read_bytes(), name)

    def _scan_layers(self, analysis):
        """YARA over each unique layer: binaries + scripts -> "yara", CAPE -> "cape_yara".

        Every captured byte form of a layer and its encoding-normalised copy are scanned
        (deduplicated by SHA-256, so content seen by several sources is scanned once) and
        the hits merged by rule name. Files are named <layer sha256>.<ps1|js|vbs> so the
        standard filename external applies.
        """
        ext = ENGINES[analysis.engine]["ext"]
        categories = ["binaries"]
        if yara_category_has_rules("scripts"):
            categories.append("scripts")
        scripts_dir = os.path.join(self.analysis_path, "scripts")
        cache = {}
        with tempfile.TemporaryDirectory(prefix="scripts_yara_", dir=get_cape_external_dir()) as tmp_dir:
            for layer in analysis.layers:
                file_name = f"{layer['sha256']}{ext}"
                stored = os.path.join(scripts_dir, file_name)
                yara_hits, cape_hits = {}, {}
                for digest, data in analysis.yara_variants(layer).items():
                    if digest not in cache:
                        if digest == layer["sha256"] and os.path.exists(stored):
                            path = stored
                        else:
                            os.makedirs(os.path.join(tmp_dir, digest), exist_ok=True)
                            path = os.path.join(tmp_dir, digest, file_name)
                            Path(path).write_bytes(data)
                        scanner = File(path)
                        found = []
                        for category in categories:
                            found.extend({**hit, "category": category} for hit in scanner.get_yara(category=category))
                        cape = [{**hit, "category": "CAPE"} for hit in scanner.get_yara(category="CAPE")]
                        cache[digest] = (found, cape)
                    found, cape = cache[digest]
                    merge_yara_hits(yara_hits, found)
                    merge_yara_hits(cape_hits, cape)
                layer["yara"] = list(yara_hits.values())
                layer["cape_yara"] = list(cape_hits.values())

    def _family_detections(self, analysis):
        """CAPE-category hits on layers set the family, as payload cape_yara hits do."""
        detections_conf = Config("processing").get("detections") or {}
        if not detections_conf.get("yara", True):
            return
        for layer in analysis.layers:
            families = []
            for hit in layer.get("cape_yara") or []:
                if not File.yara_hit_provides_detection(hit):
                    continue
                family = File.get_cape_name_from_yara_hit(hit)
                if not family or family == "UPX" or family in families:
                    continue
                families.append(family)
                add_family_detection(self.results, family, "Yara", layer["sha256"])
                for pid in layer.get("pids") or []:
                    detected = self.results.setdefault("detections2pid", {}).setdefault(str(pid), [])
                    if family not in detected:
                        detected.append(family)
            layer["families"] = families

    def run(self):
        evtx_zip = os.path.join(self.analysis_path, "evtx", "evtx.zip")
        tmp_dir = tempfile.mkdtemp(prefix="scripts_", dir=get_cape_external_dir())
        try:
            ps_events, proc_events = read_evtx_zip(evtx_zip, tmp_dir)
        except Exception as e:
            log.error("scripts: failed to read %s: %s", evtx_zip, e)
            ps_events, proc_events = [], []
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        amsi_items = read_amsi_etw(self.aux_path) + read_amsi_dumps(self.analysis_path, self.files_metadata)
        submitted_engine, submitted = self._submitted_script()
        # command lines: the monitor's process logs (always there), then evtx process events
        processes = collect_monitor_processes(self.logs_path)
        for pid, proc in collect_processes(proc_events).items():
            processes.setdefault(pid, proc)
        if not ps_events and not amsi_items and not processes and not submitted:
            return None

        yara_enabled = self._enabled("yara")
        add_payloads = self._enabled("add_payloads")
        reports = {}
        work = []  # (engine, analysis, layer ids)
        for engine in ENGINES:
            analysis = ScriptAnalysis(self._options(), engine=engine).run(
                ps_events, amsi_items, processes, submitted if submitted_engine == engine else None
            )
            if not analysis.layers:
                continue
            self._write_scripts(analysis)
            if yara_enabled:
                self._scan_layers(analysis)
                if self._enabled("malfamily"):
                    self._family_detections(analysis)
            self._identify(analysis)
            work.append((engine, analysis, {layer["sha256"]: layer.get("id") for layer in analysis.layers}))

        captured = self._captured(
            {len(data) for _, analysis, _ in work for _, data in analysis.payload_data()}
            | {len(i["data"]) for i in amsi_items if i.get("engine") == "dotnet"}
        )
        for engine, analysis, layer_ids in work:
            self._store_payloads(engine, analysis, layer_ids, processes, captured, add_payloads, analysis.pid_names)
            report = analysis.report()
            self._summarise(report, yara_enabled)
            reports[engine] = report

        dotnet = DotNetAnalysis(self._options()).run(amsi_items, processes, reports)
        if dotnet.assemblies:
            self._identify(dotnet)
            self._store_payloads("dotnet", dotnet, {}, processes, captured, add_payloads, {})
            report = dotnet.report()
            counts = {"added": 0, "already_captured": 0, "rejected": 0, "not_added": 0}
            status = {p["sha256"]: p["status"] for p in report["payloads"]}
            for record in report["payloads"]:
                counts[record["status"]] = counts.get(record["status"], 0) + 1
            for assembly in report["assemblies"]:
                payload = dotnet.payloads.get(assembly["sha256"], {})
                assembly["status"] = status.get(assembly["sha256"], "")
                for key in ("file_type", "magika", "captured", "cape_type", "validation"):
                    if payload.get(key):
                        assembly[key] = payload[key]
            report["summary"]["payloads"] = counts
            reports["dotnet"] = report

        if not reports:
            return None
        engines = [engine for engine in ENGINE_ORDER if engine in reports]
        result = {"engines": engines, "summary": {engine: reports[engine]["summary"] for engine in engines}}
        result.update(reports)
        return result

    def _store_payloads(self, engine, analysis, layer_ids, processes, captured, add_payloads, pid_names):
        for record, data in analysis.payload_data():
            where = captured.get(record["sha256"])
            if where:
                record["status"] = "already_captured"
                record["captured"] = where
                continue
            if not add_payloads:
                record["status"] = "not_added"
                continue
            pid = record.get("pid") or 0
            proc = processes.get(pid) or {}
            process_path = proc.get("image") or pid_names.get(pid, "")
            try:
                self._add_payload(record, data, process_path, layer_ids.get(record["layer"]), engine=engine)
                record["status"] = "added"
                record["cape_type"] = SCRIPTS_CODE_MAPPING[record["code"]]
                # the same blob from another engine is already in CAPE/ now
                captured.setdefault(
                    record["sha256"], {"category": "Scripts payload", "path": os.path.join("CAPE", record["sha256"])}
                )
            except OSError as e:
                log.error("scripts: failed to store payload %s: %s", record["sha256"], e)
                record["status"] = "not_added"
                record["reason"] = str(e)

    @staticmethod
    def _summarise(report, yara_enabled):
        counts = {"added": 0, "already_captured": 0, "rejected": 0, "not_added": 0}
        for record in report["payloads"]:
            counts[record["status"]] = counts.get(record["status"], 0) + 1
        report["summary"]["payloads"] = counts
        report["summary"]["strings"] = sum(len(layer["strings"]) for layer in report["layers"])
        report["summary"]["yara"] = {
            "enabled": yara_enabled,
            "rules": sorted({hit["name"] for layer in report["layers"] for hit in layer.get("yara") or []}),
            "cape_rules": sorted({hit["name"] for layer in report["layers"] for hit in layer.get("cape_yara") or []}),
            "families": sorted({f for layer in report["layers"] for f in layer.get("families") or []}),
        }
