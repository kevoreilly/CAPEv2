# Copyright (C) 2010-2012 Cuckoo Sandbox Developers.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import datetime
import json
import logging
import os
import shutil
import subprocess
import time
from contextlib import suppress

from data.safelist.domains import domain_passlist_re
from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.objects import File
from lib.cuckoo.common.path_utils import path_delete, path_exists, path_read_file, path_write_file
from lib.cuckoo.common.suricata_detection import et_categories, get_suricata_family
from lib.cuckoo.common.utils import add_family_detection, convert_to_printable_and_truncate
from modules.processing.decryptpcap import resolve_processing_pcap_path

processing_cfg = Config("processing")

try:
    import orjson

    HAVE_ORJSON = True
except ImportError:
    HAVE_ORJSON = False

try:
    import re2 as re
except ImportError:
    import re

log = logging.getLogger(__name__)

# Pre-compile the static base safelist once at import (pure CPU on a constant list,
# no I/O or config) so _compile_passlist() doesn't recompile it on every run.
_BASE_PASSLIST_RE = []
for _pattern in domain_passlist_re:
    try:
        _BASE_PASSLIST_RE.append(re.compile(_pattern))
    except re.error:
        log.warning("Suricata: invalid base passlist regex %r; skipping", _pattern)


class Suricata(Processing):
    """Suricata processing."""

    def _resolve_pcap_path(self):
        pcapsrc = self.options.get("pcapsrc", "auto") if self.options else "auto"
        return resolve_processing_pcap_path(self.analysis_path, self.pcap_path, pcapsrc=pcapsrc)

    def cmd_wrapper(self, cmd, cwd=None):
        if isinstance(cmd, str):
            import shlex

            cmd = shlex.split(cmd)
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, cwd=cwd)
        stdout, stderr = p.communicate()
        return p.returncode, stdout, stderr

    def sort_by_timestamp(self, unsorted):
        # Convert time string into a datetime object for sorting
        return sorted(unsorted, key=lambda k: datetime.datetime.strptime(k["timestamp"][:-5], "%Y-%m-%d %H:%M:%S.%f"))

    def json_default(self, obj):
        if isinstance(obj, bytes):
            return obj.decode()
        raise TypeError

    @staticmethod
    def _compile_passlist(enabled_passlist, passlist_file):
        """Return the DNS passlist as compiled regex patterns, built per run.

        Starts from the pre-compiled base safelist and appends the optional
        passlist file, NEVER mutating the imported module-global
        ``domain_passlist_re``: a reused worker process (pebble ``-mc0`` never
        recycles a worker) would otherwise re-append the whole file every task,
        growing the per-event match loop in run() without bound until Suricata
        processing stalls for minutes and looks like a deadlock. Pre-compiling
        also removes the per-event recompile cost that dominated that loop.
        Invalid file entries are skipped rather than aborting the run.
        """
        patterns = list(_BASE_PASSLIST_RE)
        if enabled_passlist and passlist_file:
            comment_re = re.compile(r"\s*#.*")
            data = path_read_file(os.path.join(CUCKOO_ROOT, passlist_file), mode="text")
            for domain in data.splitlines():
                domain = comment_re.sub("", domain).strip()
                if not domain:
                    continue
                try:
                    patterns.append(re.compile(domain))
                except re.error:
                    log.warning("Suricata: invalid passlist domain regex %r; skipping", domain)
        return patterns

    def run(self):
        """Run Suricata.
        @return: hash with alerts
        """
        self.pcap_path = self._resolve_pcap_path()
        self.key = "suricata"
        # General
        SURICATA_CONF = self.options.get("conf")
        SURICATA_EVE_LOG = self.options.get("evelog")
        SURICATA_ALERT_LOG = self.options.get("alertlog")
        SURICATA_TLS_LOG = self.options.get("tlslog")
        SURICATA_HTTP_LOG = self.options.get("httplog")
        SURICATA_SSH_LOG = self.options.get("sshlog")
        SURICATA_DNS_LOG = self.options.get("dnslog")
        SURICATA_FILE_LOG = self.options.get("fileslog")
        SURICATA_FILES_DIR = self.options.get("filesdir")
        SURICATA_RUNMODE = self.options.get("runmode")
        SURICATA_FILE_BUFFER = self.options.get("buffer", 8192)
        Z7_PATH = os.path.join(CUCKOO_ROOT, self.options.get("7zbin"))
        FILES_ZIP_PASS = self.options.get("zippass")

        # Socket
        SURICATA_SOCKET_PATH = self.options.get("socket_file") or "/run/suricata/suricata-command.socket"
        SURICATA_SOCKET_TIMEOUT = float(self.options.get("socket_timeout", 120))
        SURICATA_SOCKET_POLL_INTERVAL = float(self.options.get("socket_poll_interval", 0.5))

        # Command Line
        SURICATA_BIN = self.options.get("bin")

        suricata = {
            "alerts": [],
            "tls": [],
            "perf": [],
            "files": [],
            "http": [],
            "dns": [],
            "ssh": [],
            "fileinfo": [],
            "eve_log_full_path": None,
            "alert_log_full_path": None,
            "tls_log_full_path": None,
            "http_log_full_path": None,
            "file_log_full_path": None,
            "ssh_log_full_path": None,
            "dns_log_full_path": None,
        }

        tls_items = ("fingerprint", "issuerdn", "version", "subject", "sni", "ja3", "ja3s", "serial", "notbefore", "notafter")

        SURICATA_ALERT_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_ALERT_LOG}"
        SURICATA_TLS_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_TLS_LOG}"
        SURICATA_HTTP_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_HTTP_LOG}"
        SURICATA_SSH_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_SSH_LOG}"
        SURICATA_DNS_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_DNS_LOG}"
        SURICATA_EVE_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_EVE_LOG}"
        SURICATA_FILE_LOG_FULL_PATH = f"{self.logs_path}/{SURICATA_FILE_LOG}"
        SURICATA_FILES_DIR_FULL_PATH = f"{self.logs_path}/{SURICATA_FILES_DIR}"

        separate_log_paths = (
            ("alert_log_full_path", SURICATA_ALERT_LOG_FULL_PATH),
            ("tls_log_full_path", SURICATA_TLS_LOG_FULL_PATH),
            ("http_log_full_path", SURICATA_HTTP_LOG_FULL_PATH),
            ("ssh_log_full_path", SURICATA_SSH_LOG_FULL_PATH),
            ("dns_log_full_path", SURICATA_DNS_LOG_FULL_PATH),
        )

        # handle reprocessing
        all_log_paths = [x[1] for x in separate_log_paths] + [SURICATA_EVE_LOG_FULL_PATH, SURICATA_FILE_LOG_FULL_PATH]
        for log_path in all_log_paths:
            if path_exists(log_path):
                with suppress(Exception):
                    path_delete(log_path)
        if os.path.isdir(SURICATA_FILES_DIR_FULL_PATH):
            with suppress(Exception):
                shutil.rmtree(SURICATA_FILES_DIR_FULL_PATH, ignore_errors=True)

        # Prefer the mixed (original + decrypted TLS) pcap if available
        mixed_pcap_path = os.path.join(self.analysis_path, "dump_mixed.pcap")
        if path_exists(mixed_pcap_path) and os.path.getsize(mixed_pcap_path) > 24:
            log.info("Using mixed pcap with decrypted TLS traffic for Suricata: %s", mixed_pcap_path)
            self.pcap_path = mixed_pcap_path

        if not path_exists(SURICATA_CONF):
            log.warning("Unable to Run Suricata: Conf File %s does not exist", SURICATA_CONF)
            return suricata
        if not path_exists(self.pcap_path):
            log.debug(
                "Unable to Run Suricata: Pcap file %s does not exist. Did you run analysis with live connection?", self.pcap_path
            )
            return suricata

        # Add to this if you wish to ignore any SIDs for the suricata alert logs
        # Useful for ignoring SIDs without disabling them. Ex: surpress an alert for
        # a SID which is a dependent of another. (Bad TCP data for HTTP(S) alert)
        sid_blacklist = (
            # SURICATA FRAG IPv6 Fragmentation overlap
            2200074,
            # ET INFO InetSim Response from External Source Possible SinkHole
            2017363,
            # SURICATA UDPv4 invalid checksum
            2200075,
            # ET POLICY SSLv3 outbound connection from client vulnerable to POODLE attack
            2019416,
        )

        if SURICATA_RUNMODE == "socket":
            try:
                # from suricatasc import SuricataSC
                from lib.cuckoo.common.suricatasc import SuricataSC
            except Exception as e:
                log.warning("Failed to import suricatasc lib: %s", e)
                return suricata

            loopsleep = SURICATA_SOCKET_POLL_INTERVAL if SURICATA_SOCKET_POLL_INTERVAL > 0 else 0.5
            maxloops = max(1, int(SURICATA_SOCKET_TIMEOUT / loopsleep))
            loopcnt = 0
            current_pcap = None

            # Suricata --unix-socket requires absolute paths for pcap-file
            pcap_path = os.path.abspath(self.pcap_path)
            output_dir = os.path.abspath(self.logs_path)
            args = {
                "filename": pcap_path,
                "output-dir": output_dir,
            }

            with SuricataSC(SURICATA_SOCKET_PATH) as suris:
                try:
                    suris.connect()
                    ret = suris.send_command("pcap-file", args)
                    if not isinstance(ret, dict) or ret.get("return") != "OK":
                        log.warning(
                            "Suricata rejected pcap-file for %s on %s: %s",
                            pcap_path,
                            SURICATA_SOCKET_PATH,
                            ret.get("message") if isinstance(ret, dict) else ret,
                        )
                        return suricata
                except Exception as e:
                    log.warning("Failed to connect to socket and send command %s: %s", SURICATA_SOCKET_PATH, e)
                    return suricata
                while loopcnt < maxloops:
                    try:
                        # Query pcap-file-list before pcap-current so a file popped from
                        # the queue into active processing between the two calls is still seen.
                        pcap_flist = suris.send_command("pcap-file-list")
                        current_pcap = suris.send_command("pcap-current")
                        log.debug("pcapfile list: %s current pcap: %s", pcap_flist, current_pcap)

                        flist_msg = pcap_flist.get("message") if isinstance(pcap_flist, dict) else None
                        queued_files = flist_msg.get("files", []) if isinstance(flist_msg, dict) else []
                        active_pcap = current_pcap.get("message") if isinstance(current_pcap, dict) else None

                        if pcap_path not in queued_files and active_pcap != pcap_path:
                            log.debug("Pcap not in list and not current pcap lets assume it's processed")
                            break
                        else:
                            loopcnt += 1
                            time.sleep(loopsleep)
                    except Exception as e:
                        log.warning("Failed to get pcap status breaking out of loop: %s", e)
                        break

                if loopcnt == maxloops:
                    log.warning(
                        "Loop timeout of %d sec occurred waiting for file %s to finish processing",
                        int(maxloops * loopsleep),
                        current_pcap,
                    )
                    return suricata
        elif SURICATA_RUNMODE == "cli":
            if not path_exists(SURICATA_BIN):
                log.warning("Unable to Run Suricata: Bin File %s does not exist", SURICATA_BIN)
                return suricata
            cmd = [SURICATA_BIN, "-c", SURICATA_CONF, "-k", "none", "-l", self.logs_path, "-r", self.pcap_path]
            ret, _, stderr = self.cmd_wrapper(cmd)
            if ret != 0:
                log.warning("Suricata returned a Exit Value Other than Zero: %s", stderr)
                return suricata

        else:
            log.warning("Unknown Suricata Runmode")
            return suricata

        datalist = []
        if path_exists(SURICATA_EVE_LOG_FULL_PATH):
            suricata["eve_log_full_path"] = SURICATA_EVE_LOG_FULL_PATH
            with open(SURICATA_EVE_LOG_FULL_PATH, "rb") as eve_log:
                datalist.append(eve_log.read())
        else:
            for path in separate_log_paths:
                if path_exists(path[1]):
                    suricata[path[0]] = path[1]
                    with open(path[1], "rb") as the_log:
                        datalist.append(the_log.read())

        if not datalist:
            log.warning("Suricata: Failed to find usable Suricata log file")

        enabled_passlist = processing_cfg.network.dnswhitelist
        passlist_file = processing_cfg.network.dnswhitelist_file
        # Build the DNS passlist fresh and pre-compiled per run. Never append to the
        # imported module-global domain_passlist_re — in a reused worker (pebble
        # -mc0) that accumulates the whole passlist every task and stalls the loop
        # below. See _compile_passlist for the full rationale.
        task_passlist_re = self._compile_passlist(enabled_passlist, passlist_file)

        filter_event_types = {"alert": "", "http": "hostname", "tls": "sni", "dns": "rrname", "ssh": "hostname", "fileinfo": ""}

        parsed_files = []
        for data in datalist:
            for line in data.splitlines():
                try:
                    parsed = json.loads(line)
                except Exception:
                    log.warning("Suricata: Failed to parse line %s as json", line)
                    continue

                skip_event = False
                if "event_type" in parsed:
                    event_key = parsed["event_type"]
                    filter_key = event_key
                    if enabled_passlist and event_key in filter_event_types:
                        if event_key in ("alert", "fileinfo"):
                            filter_key = "http"
                        search_value = parsed.get(event_key, {}).get(filter_event_types[filter_key], "")
                        # Suricata 8 defaults to DNS EVE v3 where queried domains live under dns.queries[].rrname
                        if not search_value and filter_key == "dns":
                            queries = parsed.get("dns", {}).get("queries")
                            if isinstance(queries, list) and queries and isinstance(queries[0], dict):
                                search_value = queries[0].get("rrname", "")
                        # HTTP/2: hostname is in request_headers as :authority
                        if not search_value and filter_key == "http" and parsed.get("http", {}).get("version") == "2":
                            for h in parsed.get("http", {}).get("request_headers", []):
                                if h.get("name") == ":authority":
                                    search_value = h.get("value", "")
                                    break

                        for reject in task_passlist_re:
                            if reject.search(search_value):
                                skip_event = True
                                break

                    if skip_event:
                        continue

                    if (
                        parsed["event_type"] == "alert"
                        and parsed["alert"]["signature_id"] not in sid_blacklist
                        and not parsed["alert"]["signature"].startswith("SURICATA STREAM")
                    ):
                        alog = {
                            "gid": parsed["alert"]["gid"] or None,
                            "rev": parsed["alert"]["rev"] or None,
                            "severity": parsed["alert"]["severity"] or None,
                            "sid": parsed["alert"]["signature_id"],
                        }
                        try:
                            alog["srcport"] = parsed["src_port"]
                        except Exception:
                            alog["srcport"] = None
                        alog["srcip"] = parsed["src_ip"]
                        try:
                            alog["dstport"] = parsed["dest_port"]
                        except Exception:
                            alog["dstport"] = None
                        alog["dstip"] = parsed["dest_ip"]
                        alog["protocol"] = parsed["proto"]
                        alog["timestamp"] = parsed["timestamp"].replace("T", " ")
                        alog["category"] = parsed["alert"]["category"] or None
                        alog["signature"] = parsed["alert"]["signature"]
                        suricata["alerts"].append(alog)

                    elif parsed["event_type"] == "http":
                        hlog = {
                            "srcport": parsed["src_port"],
                            "srcip": parsed["src_ip"],
                            "dstport": parsed["dest_port"],
                            "dstip": parsed["dest_ip"],
                            "timestamp": parsed["timestamp"].replace("T", " "),
                        }
                        http_data = parsed.get("http", {})
                        if http_data.get("version") == "2" and "request_headers" not in http_data:
                            # HTTP/2 control frame (SETTINGS, WINDOW_UPDATE, etc.) — skip
                            continue
                        if http_data.get("version") == "2" and "request_headers" in http_data:
                            # HTTP/2: extract fields from pseudo-headers and header arrays
                            req_headers = {
                                h["name"]: h["value"] for h in http_data.get("request_headers", []) if "name" in h and "value" in h
                            }
                            # Skip HTTP/2 control frames (SETTINGS, WINDOW_UPDATE, etc.) that have no :method
                            if ":method" not in req_headers:
                                continue
                            resp_headers = {
                                h["name"]: h["value"] for h in http_data.get("response_headers", []) if "name" in h and "value" in h
                            }
                            hlog["hostname"] = req_headers.get(":authority", None)
                            hlog["uri"] = req_headers.get(":path", None)
                            hlog["http_method"] = req_headers.get(":method", None)
                            hlog["ua"] = req_headers.get("user-agent", None)
                            hlog["referrer"] = req_headers.get("referer", None)
                            hlog["contenttype"] = resp_headers.get("content-type", None)
                            try:
                                hlog["status"] = int(resp_headers.get(":status", 0)) or None
                            except (ValueError, TypeError):
                                hlog["status"] = None
                            try:
                                hlog["length"] = int(resp_headers.get("content-length", 0)) or http_data.get("length", None)
                            except (ValueError, TypeError):
                                hlog["length"] = http_data.get("length", None)
                            hlog["protocol"] = "HTTP/2"
                        else:
                            # HTTP/1.x: extract fields from top-level keys
                            keyword = ("uri", "length", "hostname", "status", "http_method", "contenttype", "ua", "referrer")
                            keyword_suri = (
                                "url",
                                "length",
                                "hostname",
                                "status",
                                "http_method",
                                "http_content_type",
                                "http_user_agent",
                                "http_refer",
                            )
                            for key, key_s in zip(keyword, keyword_suri):
                                try:
                                    hlog[key] = http_data.get(key_s, None)
                                except Exception:
                                    hlog[key] = None
                        suricata["http"].append(hlog)

                    elif parsed["event_type"] == "tls":
                        tlog = {
                            "srcport": parsed["src_port"],
                            "srcip": parsed["src_ip"],
                            "dstport": parsed["dest_port"],
                            "dstip": parsed["dest_ip"],
                            "timestamp": parsed["timestamp"].replace("T", " "),
                        }
                        for key in tls_items:
                            if key in parsed["tls"]:
                                tlog[key] = parsed["tls"][key]
                        suricata["tls"].append(tlog)

                    elif parsed["event_type"] == "ssh":
                        suricata["ssh"].append(parsed)
                    elif parsed["event_type"] == "dns":
                        suricata["dns"].append(parsed)
                    elif parsed["event_type"] == "fileinfo":
                        flog = {
                            "http_host": parsed.get("http", {}).get("hostname", ""),
                            "http_uri": parsed.get("http", {}).get("url", ""),
                            "http_referer": parsed.get("http", {}).get("referer", ""),
                            "http_user_agent": parsed.get("http", {}).get("http_user_agent", ""),
                            "protocol": parsed.get("proto", ""),
                            "magic": parsed.get("fileinfo", {}).get("magic", ""),
                            "size": parsed.get("fileinfo", {}).get("size", ""),
                            "stored": parsed.get("fileinfo", {}).get("stored", ""),
                            "sha256": parsed.get("fileinfo", {}).get("sha256", ""),
                            "md5": parsed.get("fileinfo", {}).get("md5", ""),
                            "filename": parsed.get("fileinfo", {}).get("filename", ""),
                            "file_info": {},
                        }
                        if "/" in flog["filename"]:
                            flog["filename"] = flog["filename"].rsplit("/", 1)[-1]
                        parsed_files.append(flog)

        if parsed_files:
            for sfile in parsed_files:
                if sfile.get("stored", False):
                    filename = sfile["sha256"]
                    src_file = f"{SURICATA_FILES_DIR_FULL_PATH}/{filename[0:2]}/{filename}"
                    dst_file = f"{SURICATA_FILES_DIR_FULL_PATH}/{filename}"
                    if path_exists(src_file):
                        try:
                            shutil.move(src_file, dst_file)
                        except OSError as e:
                            log.warning("Unable to move suricata file: %s", e)
                            break
                        file_info, pefile_object = File(file_path=dst_file).get_all()
                        if pefile_object:
                            self.results.setdefault("pefiles", {})
                            self.results["pefiles"].setdefault(file_info["sha256"], pefile_object)
                        with suppress(UnicodeDecodeError):
                            with open(file_info["path"], "r") as drop_open:
                                filedata = drop_open.read(SURICATA_FILE_BUFFER + 1)
                            file_info["data"] = convert_to_printable_and_truncate(filedata, SURICATA_FILE_BUFFER)
                        if file_info:
                            sfile["file_info"] = file_info
                    suricata["files"].append(sfile)

            if HAVE_ORJSON:
                _ = path_write_file(
                    SURICATA_FILE_LOG_FULL_PATH,
                    orjson.dumps(suricata["files"], option=orjson.OPT_INDENT_2, default=self.json_default),
                )  # orjson.OPT_SORT_KEYS |
            else:
                with open(SURICATA_FILE_LOG_FULL_PATH, "w") as drop_log:
                    json.dump(suricata["files"], drop_log, indent=4)

            # Cleanup file subdirectories left behind by messy Suricata
            for d in (
                dirpath
                for dirpath, dirnames, filenames in os.walk(SURICATA_FILES_DIR_FULL_PATH)
                if len(dirnames) == 0 == len(filenames)
            ):
                try:
                    shutil.rmtree(d)
                except OSError as e:
                    log.warning("Unable to delete suricata file subdirectories: %s", e)

        if SURICATA_FILES_DIR_FULL_PATH and path_exists(SURICATA_FILES_DIR_FULL_PATH) and Z7_PATH and path_exists(Z7_PATH):
            # /opt/CAPEv2/data/7zz a -pinfected -y files.zip files-json.log files
            cmd = [Z7_PATH, "a", f"-p{FILES_ZIP_PASS}", "-y", "files.zip", SURICATA_FILE_LOG, SURICATA_FILES_DIR]
            ret, _, stderr = self.cmd_wrapper(cmd, cwd=self.logs_path)
            if ret > 1:
                log.warning("Suricata: Failed to create %s/files.zip - Error %d", self.logs_path, ret)

        suricata["alerts"] = self.sort_by_timestamp(suricata["alerts"])
        suricata["http"] = self.sort_by_timestamp(suricata["http"])
        suricata["tls"] = self.sort_by_timestamp(suricata["tls"])

        if processing_cfg.detections.suricata:
            for alert in suricata.get("alerts", []):
                if alert.get("signature", "").startswith(et_categories):
                    family = get_suricata_family(alert["signature"])
                    if family:
                        add_family_detection(self.results, family, "Suricata", alert["signature"])

        return suricata
