# Copyright (C) 2010-2015 Cuckoo Foundation, Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import datetime
import json
import logging
import mmap
import os
import struct
from collections import defaultdict
from contextlib import suppress

from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.compressor import CuckooBsonCompressor
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.netlog import BsonParser
from lib.cuckoo.common.network_utils import (
    _get_call_args_dict,
    _get_arg_any,
    _norm_ip,
    _looks_like_http,
    _http_host_from_buf,
    _extract_first_url,
    _host_from_url,
    _add_http_host,
    _extract_domain_from_call,
    _extract_tls_server_name,
    _parse_behavior_ts,
    _norm_domain,
    _safe_int,
    DNS_APIS,
    HTTP_HINT_APIS,
    TLS_HINT_APIS,
    _get_call_ret_handle,
    _winhttp_get_proc_state,
    _call_ok,
    winhttp_update_from_call,
    winhttp_finalize_sessions,
)
from lib.cuckoo.common.path_utils import path_exists
from lib.cuckoo.common.replace_patterns_utils import _clean_path, check_deny_pattern
from lib.cuckoo.common.utils import (
    bytes2str,
    convert_to_printable,
    default_converter,
    get_options,
    logtime,
    pretty_print_arg,
    pretty_print_retval,
)

log = logging.getLogger(__name__)
cfg = Config()
integrations_conf = Config("integrations")

HAVE_FLARE_CAPA = False
# required to not load not enabled dependencies
if integrations_conf.flare_capa.enabled and integrations_conf.flare_capa.behavior:
    from lib.cuckoo.common.integrations.capa import HAVE_FLARE_CAPA, flare_capa_details


class ParseProcessLog(list):
    """Parses process log file."""

    def __init__(self, log_path, options):
        """@param log_path: log file path."""
        self._log_path = log_path
        self.fd = None
        self.parser = None

        self.reporting_mode = False
        self.process_id = None
        self.process_name = None
        self.parent_id = None
        self.module_path = None
        # Using an empty initializer here allows the assignment of current_log.threads in the Processes run()
        # method to get a reference to the threads list we eventually build up by fully parsing a log
        # via the behavior analysis that happens later.  By the time the results dict is used later
        # to extract this information, it will finally have valid info.
        self.threads = []
        self.first_seen = None
        self.calls = self
        self.lastcall = None
        self.environdict = {}
        self.api_count = 0
        self.call_id = 0
        self.conversion_cache = {}
        self.options = options
        self.options.ram_mmap = self.options.ram_mmap if self.options.ram_mmap else False
        # Limit of API calls per process
        self.api_limit = self.options.analysis_call_limit

        if path_exists(log_path) and os.stat(log_path).st_size > 0:
            self.parse_first_and_reset()

        if self.options.ram_boost:
            self.api_call_cache = []
            self.api_pointer = 0

            with suppress(StopIteration):
                while True:
                    i = self.cacheless_next()
                    self.api_call_cache.append(i)
            self.api_call_cache.append(None)

            # Close mmap and file descriptor after reading all data into cache
            self.close()

    def close(self):
        if hasattr(self, "mv") and self.mv:
            self.mv.release()
            self.mv = None
        if hasattr(self, "mm") and self.mm:
            self.mm.close()
            self.mm = None
        if self.fd:
            self.fd.close()
            self.fd = None

    def parse_first_and_reset(self):
        """Open file and init Bson Parser. Read till first process"""
        if not self._log_path.endswith(".bson"):
            return

        self.fd = open(self._log_path, "rb")

        self.use_mmap = False
        self.mm = None
        self.mv = None
        self.mm_pos = 0

        if self.options.ram_mmap:
            try:
                self.mm = mmap.mmap(self.fd.fileno(), 0, access=mmap.ACCESS_READ)
                self.mv = memoryview(self.mm)
                self.use_mmap = True
            except (ValueError, OSError) as e:
                log.debug("mmap failed, falling back to standard file reading: %s", e)

        self.parser = BsonParser(self)

        # Get the process information from file
        # Note that we have to read in all messages until we
        # get all the information we need, so the invariant below
        # should involve the last process-related bit of
        # information logged
        # Environment info will be filled in as the log is read
        # and will be stored by reference into the results dict
        while not self.process_id:
            self.parser.read_next_message()

        if self.use_mmap:
            self.mm_pos = 0
        elif self.fd:
            self.fd.seek(0)

    def read(self, length):
        """Read data from log file

        @param length: Length in byte to read
        """
        if not length or length < 0:
            return b""

        if self.use_mmap:
            if self.mm_pos + length > len(self.mm):
                raise EOFError()
            buf = self.mv[self.mm_pos : self.mm_pos + length]
            self.mm_pos += length
            return buf

        buf = self.fd.read(length)
        if not buf or len(buf) != length:
            raise EOFError()
        return buf

    def __iter__(self):
        # import inspect
        # log.debug("iter called by: %s", inspect.stack()[1])
        # import code; code.interact(local=dict(locals(), **globals()))
        return self

    def __repr__(self):
        return f"<ParseProcessLog log-path: {self._log_path}>"

    def __bool__(self):
        if self.options.ram_boost:
            return bool(self.api_call_cache) and self.api_call_cache[0] is not None
        if not self.fd or not self.parser:
            return False
        return self.wait_for_lastcall()

    def reset(self):
        """Reset fd"""
        if self.use_mmap:
            self.mm_pos = 0
        elif self.fd:
            self.fd.seek(0)
        self.api_count = 0
        self.lastcall = None
        self.call_id = 0
        self.api_pointer = 0

    def compare_calls(self, a, b):
        """Compare two calls for equality. Same implementation as before netlog.
        @param a: call a
        @param b: call b
        @return: True if a == b else False
        """
        return (
            a["api"] == b["api"] and a["status"] == b["status"] and a["arguments"] == b["arguments"] and a["return"] == b["return"]
        )

    def wait_for_lastcall(self):
        """If there is no lastcall, iterate through messages till a call is found or EOF.
        To get the next call, set self.lastcall to None before calling this function

        @return: True if there is a call, False on EOF
        """
        while not self.lastcall:
            try:
                if not self.parser.read_next_message():
                    return False
            except EOFError:
                return False

        return True

    def cacheless_next(self):
        if not self.fd:
            raise StopIteration()

        if not self.wait_for_lastcall():
            self.reset()
            raise StopIteration()

        self.api_count += 1
        if self.api_limit and self.api_count > self.api_limit:
            self.reset()
            raise StopIteration()

        nextcall, self.lastcall = self.lastcall, None

        self.wait_for_lastcall()
        while self.lastcall and self.compare_calls(nextcall, self.lastcall):
            nextcall["repeated"] += self.lastcall["repeated"] + 1
            self.lastcall = None
            self.wait_for_lastcall()

        nextcall["id"] = self.call_id
        self.call_id += 1

        return nextcall

    def __next__(self):
        """Just accessing the cache"""

        if not self.options.ram_boost:
            return self.cacheless_next()
        res = self.api_call_cache[self.api_pointer]
        if res is None:
            self.reset()
            raise StopIteration()
        self.api_pointer += 1
        return res

    def log_process(self, context, timestring, pid, ppid, modulepath, procname):
        """log process information parsed from data file

        @param context: ignored
        @param timestring: Process first seen time
        @param pid: PID
        @param ppid: Parent PID
        @param modulepath: ignored
        @param procname: Process name
        """
        self.process_id, self.parent_id, self.process_name = pid, ppid, procname
        self.module_path = modulepath
        self.first_seen = timestring

    def log_thread(self, context, pid):
        pass

    def log_environ(self, context, environdict):
        """log user/process environment information for later use in behavioral signatures

        @param context: ignored
        @param environdict: dict of the various collected information, which will expand over time
        """
        environdict = bytes2str(environdict)
        if self.options.replace_patterns:
            for key in ("UserName", "ComputerName", "TempPath", "CommandLine"):
                environdict[key] = _clean_path(environdict[key], self.options.replace_patterns)
        self.environdict.update(environdict)

    def log_anomaly(self, subcategory, tid, funcname, msg):
        """log an anomaly parsed from data file

        @param subcategory:
        @param tid: Thread ID
        @param funcname:
        @param msg:
        """
        self.lastcall = {
            "thread_id": tid,
            "category": "anomaly",
            "api": "",
            "subcategory": subcategory,
            "funcname": funcname,
            "msg": msg,
        }

    def log_call(self, context, apiname, category, arguments):
        """log an api call from data file
        @param context: containing additional api info
        @param apiname: name of the api
        @param category: win32 function category
        @param arguments: arguments to the api call
        """
        apiindex, repeated, status, returnval, tid, timediff, caller, parentcaller = context

        current_time = self.first_seen + datetime.timedelta(0, 0, timediff * 1000)
        timestring = logtime(current_time)

        self.lastcall = self._parse(
            [timestring, tid, caller, parentcaller, category, apiname, repeated, status, returnval] + arguments
        )

    def log_error(self, emsg):
        """Log an error"""
        log.warning("ParseProcessLog error condition on log %s: %s", self._log_path, emsg)

    def begin_reporting(self):
        self.reporting_mode = True
        if self.options.ram_boost:
            idx = 0
            ent = self.api_call_cache[idx]
            while ent:
                # remove the values we don't want to encode in reports
                for arg in ent["arguments"]:
                    with suppress(KeyError):
                        if "raw_value" in arg:
                            del arg["raw_value"]
                        elif "raw_value_string" in arg:
                            del arg["raw_value_string"]
                idx += 1
                ent = self.api_call_cache[idx]

    def _parse(self, row):
        """Parse log row.
        @param row: row data.
        @return: parsed information dict.
        """
        arguments = []

        try:
            timestamp = row[0]  # Timestamp of current API call invocation.
            thread_id = row[1]  # Thread ID.
            caller = row[2]  # non-system DLL return address
            parentcaller = row[3]  # non-system DLL parent of non-system-DLL return address
            category = row[4]  # Win32 function category.
            api_name = row[5]  # Name of the Windows API.
            repeated = row[6]  # Times log repeated
            status_value = row[7]  # Success or Failure?
            return_value = row[8]  # Value returned by the function.
        except IndexError as e:
            log.debug("Unable to parse process log row: %s", e)
            return None

        # Now walk through the remaining columns, which will contain API arguments.

        for api_arg in row[9:]:
            # Split the argument name with its value based on the separator.
            try:
                arg_name, arg_value = api_arg
            except ValueError as e:
                log.debug("Unable to parse analysis row argument (row=%s): %s", api_arg, e)
                continue

            argument = {"name": arg_name}
            arg_value_raw = arg_value
            if isinstance(arg_value, bytes):
                arg_value = bytes2str(arg_value)

            if arg_value and isinstance(arg_value, list) and len(arg_value) >= 1 and isinstance(arg_value[0], bytes):
                arg_value = " ".join(bytes2str(arg_value))

            try:
                argument["value"] = convert_to_printable(arg_value, self.conversion_cache)
            except Exception:
                log.exception(arg_value)
                continue
            if not self.reporting_mode:
                if isinstance(arg_value_raw, bytes):
                    argument["raw_value"] = bytes.hex(arg_value_raw)
                elif isinstance(arg_value_raw, int) and arg_value_raw > 0x7FFFFFFFFFFFFFFF:
                    # Mongo can't support ints larger than this.
                    argument["raw_value_string"] = str(arg_value_raw)
                else:
                    argument["raw_value"] = arg_value

            pretty = pretty_print_arg(category, api_name, arg_name, argument["value"])
            if pretty:
                argument["pretty_value"] = pretty

            arguments.append(argument)

        call = {
            "timestamp": timestamp,
            "thread_id": str(thread_id),
            "caller": f"0x{default_converter(caller):08x}",
            "parentcaller": f"0x{default_converter(parentcaller):08x}",
            "category": category,
            "api": api_name,
            "status": bool(int(status_value)),
        }

        if isinstance(return_value, int):
            call["return"] = f"0x{default_converter(return_value):08x}"
        else:
            call["return"] = convert_to_printable(str(return_value), self.conversion_cache)

        prettyret = pretty_print_retval(call["status"], call["return"])
        if prettyret:
            call["pretty_return"] = prettyret

        call["arguments"] = arguments
        call["repeated"] = repeated

        # add the thread id to our thread set
        if call["thread_id"] not in self.threads:
            self.threads.append(call["thread_id"])

        if (
            api_name == "DllLoadNotification"
            and len(arguments) == 3
            and arguments[-1].get("name", "") == "DllBase"
            and arguments[0].get("value", "") == "load"
            and "DllBase" not in self.environdict
            and _clean_path(arguments[1]["value"], self.options.replace_patterns) in self.environdict.get("CommandLine", "")
        ):
            self.environdict.setdefault("DllBase", arguments[-1]["value"])

        return call


class Processes:
    """Processes analyzer."""

    def __init__(self, logs_path, task, options):
        """@param  logs_path: logs path."""
        self.task = task
        self._logs_path = logs_path
        self.options = options

    def run(self):
        """Run analysis.
        @return: processes infomartion list.
        """
        results = []

        if not path_exists(self._logs_path):
            log.warning('Analysis results folder does not exist at path "%s"', self._logs_path)
            return results

        # TODO: this should check the current analysis configuration and raise a warning
        # if injection is enabled and there is no logs folder.
        if len(os.listdir(self._logs_path)) == 0:
            log.debug("Analysis results folder does not contain any file or injection was disabled")
            return results

        for file_name in os.listdir(self._logs_path):
            file_path = os.path.join(self._logs_path, file_name)

            if self.options.loop_detection:
                self.compress_log_file(file_path)

            if os.path.isdir(file_path):
                continue

            # Skipping the current log file if it's too big
            if os.stat(file_path).st_size > cfg.processing.analysis_size_limit:
                log.warning("Behavioral log %s too big to be processed, skipped", file_name)
                continue

            # Invoke parsing of current log file (if ram_boost is enabled, otherwise parsing is done on-demand)
            current_log = ParseProcessLog(file_path, self.options)
            if current_log.process_id is None:
                continue

            # If the current log actually contains any data, add its data to the results list.
            results.append(
                {
                    "process_id": current_log.process_id,
                    "process_name": bytes2str(current_log.process_name),
                    "parent_id": current_log.parent_id,
                    "module_path": _clean_path(bytes2str(current_log.module_path), self.options.replace_patterns),
                    "first_seen": logtime(current_log.first_seen),
                    "calls": current_log.calls,
                    "threads": current_log.threads,
                    "environ": current_log.environdict,
                    "file_activities": {"read_files": [], "write_files": [], "delete_files": []},
                }
            )

        # Sort the items in the results list chronologically. In this way we
        # can have a sequential order of spawned processes.
        results.sort(key=lambda process: process["first_seen"])

        return results

    def compress_log_file(self, file_path):
        if file_path.endswith(".bson") and os.stat(file_path).st_size:
            try:
                if not CuckooBsonCompressor().run(file_path, use_mmap=self.options.ram_mmap):
                    log.debug("Could not execute loop detection analysis")
                else:
                    log.debug("BSON was compressed successfully")
                    return True
            except Exception as e:
                log.error("BSON compression failed on file %s: %s", file_path, e)
        else:
            log.debug("Nonexistent or empty BSON file %s", file_path)

        return False


class _UniqueList:
    """Insertion-ordered collection whose membership test is O(1).

    ``Summary`` guards almost every append with ``value not in self.<list>``, once per
    matching API call. Against a plain list that is a linear scan of a structure that
    reaches thousands of entries on a normal sample. Only the operations ``Summary`` and
    ``check_deny_pattern`` actually use are implemented, so an accidental slice or index
    fails loudly instead of silently reintroducing a scan.
    """

    __slots__ = ("_items", "_seen")

    def __init__(self):
        self._items = []
        self._seen = set()

    def append(self, value):
        if value not in self._seen:
            self._seen.add(value)
            self._items.append(value)

    def mark_seen(self, value):
        """Record a raw value as seen without appending it to the backing list."""
        self._seen.add(value)

    def __contains__(self, value):
        return value in self._seen

    def __iter__(self):
        return iter(self._items)

    def __len__(self):
        return len(self._items)

    def __eq__(self, other):
        if isinstance(other, _UniqueList):
            return self._items == other._items
        return self._items == other

    def __repr__(self):
        return repr(self._items)

    def as_list(self):
        """The backing list, for serialisation at the reporting boundary."""
        return self._items


class Summary:
    """Generates summary information."""

    key = "summary"
    DEFAULT_APISPAM_LIMIT = 2000

    def __init__(self, options, task=None):
        self.keys = _UniqueList()
        self.read_keys = _UniqueList()
        self.write_keys = _UniqueList()
        self.delete_keys = _UniqueList()
        self.mutexes = _UniqueList()
        self.files = _UniqueList()
        self.read_files = _UniqueList()
        self.write_files = _UniqueList()
        self.delete_files = _UniqueList()
        self.started_services = _UniqueList()
        self.created_services = _UniqueList()
        self.executed_commands = _UniqueList()
        self.resolved_apis = _UniqueList()
        self.api_counts = defaultdict(lambda: defaultdict(int))
        self.options = options
        self.task = task

        raw_detect = (
            self.options.get("detect_apispam", True)
            if hasattr(self.options, "get")
            else getattr(self.options, "detect_apispam", True)
        )
        if raw_detect is None:
            self.detect_apispam = True
        elif isinstance(raw_detect, str):
            self.detect_apispam = raw_detect.strip().lower() not in ("0", "false", "no", "off")
        else:
            self.detect_apispam = bool(raw_detect)

        raw_limit = (
            self.options.get("apispam_limit", self.DEFAULT_APISPAM_LIMIT)
            if hasattr(self.options, "get")
            else getattr(self.options, "apispam_limit", self.DEFAULT_APISPAM_LIMIT)
        )
        try:
            self.apispam_limit = int(raw_limit if raw_limit is not None else self.DEFAULT_APISPAM_LIMIT)
        except (ValueError, TypeError):
            self.apispam_limit = self.DEFAULT_APISPAM_LIMIT

        self.dispatch = {
            "NtCreateKey": self._handle_NtCreateKey,
            "NtDeleteValueKey": self._handle_NtDeleteKey,
            "NtDeleteKey": self._handle_NtDeleteKey,
            "NtQueryValueKey": self._handle_NtQueryValueKey,
            "NtQueryMultipleValueKey": self._handle_NtQueryValueKey,
            "SHGetFileInfoW": self._handle_SHGetFileInfoW,
            "ShellExecuteExW": self._handle_ShellExecuteExW,
            "NtSetInformationFile": self._handle_NtSetInformationFile,
            "NtDeleteFile": self._handle_DeleteFile,
            "LdrGetProcedureAddress": self._handle_LdrGetProcedureAddress,
            "MoveFileWithProgressW": self._handle_MoveFile,
            "MoveFileWithProgressTransactedW": self._handle_MoveFile,
            "CreateProcessInternalW": self._handle_CreateProcess,
            "NtCreateUserProcess": self._handle_CreateProcess,
            "CreateProcessWithTokenW": self._handle_CreateProcess,
            "CreateProcessWithLogonW": self._handle_CreateProcess,
            "NtSetValueKey": self._handle_RegSetValue,
        }

    def get_argument(self, call, argname, strip=False):
        return next(
            (arg["value"].strip() if strip else arg["value"] for arg in call["arguments"] if arg["name"] == argname),
            None,
        )

    def get_raw_argument(self, call, argname):
        return next(
            (arg["raw_value"] for arg in call["arguments"] if arg["name"] == argname),
            None,
        )

    def _filtering_helper(self, source_list, pattern):
        if not pattern:
            return
        if self.options.replace_patterns:
            check_deny_pattern(source_list, pattern)
            if isinstance(source_list, _UniqueList):
                source_list.mark_seen(pattern)
        else:
            source_list.append(pattern)

    def _add_file_activity(self, process, key, filename):
        if not filename:
            return
        if self.options.file_activities:
            process["file_activities"][key].append(filename)

    def _handle_RegOpenKey(self, call, process):
        name = self.get_argument(call, "FullName")
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)

    def _handle_RegSetValue(self, call, process):
        name = self.get_argument(call, "FullName")
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)
        if name and name not in self.write_keys:
            self._filtering_helper(self.write_keys, name)

    def _handle_NtCreateKey(self, call, process):
        name = self.get_argument(call, "ObjectAttributes")
        disposition = int(self.get_argument(call, "Disposition"))
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)
        # if disposition == 1 then we created a new key
        if name and disposition == 1 and name not in self.write_keys:
            self.write_keys.append(name)

    def _handle_RegCreateKey(self, call, process):
        name = self.get_argument(call, "FullName")
        disposition = int(self.get_argument(call, "Disposition"))
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)
        # if disposition == 1 then we created a new key
        if name and disposition == 1 and name not in self.write_keys:
            self.write_keys.append(name)

    def _handle_NtDeleteKey(self, call, process):
        name = self.get_argument(call, "FullName")
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)
        if name and name not in self.delete_keys:
            self.delete_keys.append(name)

    def _handle_NtOpenKey(self, call, process):
        name = self.get_argument(call, "ObjectAttributes")
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)

    def _handle_NtQueryValueKey(self, call, process):
        name = self.get_argument(call, "FullName")
        if name and name not in self.keys:
            self._filtering_helper(self.keys, name)
        if name and name not in self.read_keys:
            self._filtering_helper(self.read_keys, name)

    def _handle_SHGetFileInfoW(self, call, process):
        filename = self.get_argument(call, "Path")
        if filename and (len(filename) < 2 or filename[1] != ":"):
            filename = None
        if filename and filename not in self.files:
            self._filtering_helper(self.files, filename)

    def _handle_ShellExecuteExW(self, call, process):
        filename = self.get_argument(call, "FilePath")
        if len(filename) < 2 or filename[1] != ":":
            filename = None
        if filename and filename not in self.files:
            self._filtering_helper(self.files, filename)
        path = self.get_argument(call, "FilePath", strip=True)
        params = self.get_argument(call, "Parameters", strip=True)
        cmdline = f"{path} {params}" if path else None
        if cmdline and cmdline not in self.executed_commands:
            self._filtering_helper(self.executed_commands, cmdline)

    def _handle_NtSetInformationFile(self, call, process):
        filename = self.get_argument(call, "HandleName")
        infoclass = int(self.get_argument(call, "FileInformationClass"))
        fileinfo = self.get_raw_argument(call, "FileInformation")
        if filename and infoclass and infoclass == 13 and fileinfo and len(fileinfo) > 0:
            if not isinstance(fileinfo, bytes):
                fileinfo = fileinfo.encode()
            disp = struct.unpack_from("B", fileinfo)[0]
            if disp and filename not in self.delete_files:
                self._filtering_helper(self.delete_files, filename)
                self._add_file_activity(process, "delete_files", filename)

    def _handle_DeleteFile(self, call, process):
        filename = self.get_argument(call, "FileName")
        if not filename:
            filename = self.get_argument(call, "DirectoryName")
        if filename:
            if filename not in self.files:
                self._filtering_helper(self.files, filename)
            if filename not in self.delete_files:
                self._filtering_helper(self.delete_files, filename)
                self._add_file_activity(process, "delete_files", filename)

    def _handle_StartService(self, call, process):
        servicename = self.get_argument(call, "ServiceName", strip=True)
        if servicename and servicename not in self.started_services:
            self._filtering_helper(self.started_services, servicename)

    def _handle_CreateService(self, call, process):
        servicename = self.get_argument(call, "ServiceName", strip=True)
        if servicename and servicename not in self.created_services:
            self._filtering_helper(self.created_services, servicename)

    def _handle_CreateProcess(self, call, process):
        cmdline = self.get_argument(call, "CommandLine", strip=True)
        appname = self.get_argument(call, "ApplicationName", strip=True)
        if appname and cmdline:
            base = appname.rsplit("\\", 1)[-1].rsplit(".", 1)[0]
            firstarg = ""
            if cmdline[0] == '"':
                firstarg = cmdline[1:].split('"', 1)[0]
            else:
                firstarg = cmdline.split(" ", 1)[0]
            if base not in firstarg:
                cmdline = f"{appname} {cmdline}"
        if cmdline and cmdline not in self.executed_commands:
            self._filtering_helper(self.executed_commands, cmdline)

    def _handle_LdrGetProcedureAddress(self, call, process):
        if call["status"]:
            dllname = self.get_argument(call, "ModuleName").lower()
            funcname = self.get_argument(call, "FunctionName")
            if not funcname:
                funcname = f"#{self.get_argument(call, 'Ordinal')}"
            combined = f"{dllname}.{funcname}"
            if combined not in self.resolved_apis:
                self.resolved_apis.append(combined)

    def _handle_NtCreateProcess(self, call, process):
        cmdline = self.get_argument(call, "FileName")
        if cmdline and cmdline not in self.executed_commands:
            self._filtering_helper(self.executed_commands, cmdline)

    def _handle_MoveFile(self, call, process):
        origname = self.get_argument(call, "ExistingFileName")
        newname = self.get_argument(call, "NewFileName")
        if origname:
            if origname not in self.files:
                self._filtering_helper(self.files, origname)
            if origname not in self.delete_files:
                self._filtering_helper(self.delete_files, origname)
                self._add_file_activity(process, "delete_files", origname)
        if newname:
            if newname not in self.files:
                self._filtering_helper(self.files, newname)
            if newname not in self.write_files:
                self._filtering_helper(self.write_files, newname)
                self._add_file_activity(process, "write_files", newname)

    def event_apicall(self, call, process):
        """Generate processes list from streamed calls/processes.
        @return: None.
        """
        api = call.get("api")
        if self.detect_apispam and self.apispam_limit > 0 and api:
            try:
                repeated = max(0, int(call.get("repeated", 0) or 0))
            except (ValueError, TypeError):
                repeated = 0
            pid = process.get("process_id") if isinstance(process, dict) else None
            self.api_counts[pid][api] += 1 + repeated
        if not api:
            return
        handler = self.dispatch.get(api)
        if handler:
            handler(call, process)
            return

        if api.startswith("RegOpenKeyEx"):
            self._handle_RegOpenKey(call, process)
        elif api.startswith("RegSetValue"):
            self._handle_RegSetValue(call, process)
        elif api.startswith("RegCreateKeyEx"):
            self._handle_RegCreateKey(call, process)
        elif api.startswith("RegDeleteValue"):
            self._handle_NtDeleteKey(call, process)
        elif api.startswith("NtOpenKey"):
            self._handle_NtOpenKey(call, process)
        elif api.startswith("RegQueryValue"):
            self._handle_NtQueryValueKey(call, process)
        elif api.startswith("DeleteFile") or api.startswith("RemoveDirectory"):
            self._handle_DeleteFile(call, process)
        elif api.startswith("StartService"):
            self._handle_StartService(call, process)
        elif api.startswith("CreateService"):
            self._handle_CreateService(call, process)
        elif api.startswith("NtCreateProcess"):
            self._handle_NtCreateProcess(call, process)
        elif call["category"] == "filesystem":
            filename = self.get_argument(call, "FileName")
            if not filename:
                filename = self.get_argument(call, "DirectoryName")
            srcfilename = self.get_argument(call, "ExistingFileName")
            dstfilename = self.get_argument(call, "NewFileName")
            accessval = self.get_argument(call, "DesiredAccess")
            access = int(accessval, 16) if accessval else None
            if filename:
                if (
                    access
                    and (access & 0x80000000 or access & 0x10000000 or access & 0x02000000 or access & 0x1)
                    and filename not in self.read_files
                ):
                    self._filtering_helper(self.read_files, srcfilename or filename)
                    self._add_file_activity(process, "read_files", srcfilename or filename)
                if (
                    access
                    and (access & 0x40000000 or access & 0x10000000 or access & 0x02000000 or access & 0x6)
                    and filename not in self.write_files
                ):
                    self._filtering_helper(self.write_files, srcfilename or filename)
                    self._add_file_activity(process, "write_files", srcfilename or filename)
                if filename not in self.files:
                    self._filtering_helper(self.files, filename)
            if srcfilename:
                if srcfilename not in self.read_files:
                    self._filtering_helper(self.read_files, srcfilename)
                    self._add_file_activity(process, "read_files", srcfilename)
                if srcfilename not in self.files:
                    self._filtering_helper(self.files, srcfilename)
            if dstfilename:
                if dstfilename not in self.write_files:
                    self._filtering_helper(self.write_files, dstfilename)
                    self._add_file_activity(process, "write_files", dstfilename)
                if dstfilename not in self.files:
                    self._filtering_helper(self.files, dstfilename)

        elif call["category"] == "synchronization":
            value = self.get_argument(call, "MutexName")
            if value and value not in self.mutexes:
                self._filtering_helper(self.mutexes, value)

    def run(self):
        """Get registry keys, mutexes and files.
        @return: Summary of keys, read keys, written keys, mutexes and files.
        """
        apispam = []
        apispam_exclude_apis = []

        if self.detect_apispam and self.apispam_limit > 0:
            apispam = sorted(
                {
                    api
                    for counts in self.api_counts.values()
                    for api, count in counts.items()
                    if count >= self.apispam_limit
                }
            )

            if apispam:
                existing = []
                if isinstance(self.task, dict):
                    task_options = self.task.get("options", "")
                    if isinstance(task_options, str):
                        parsed_options = get_options(task_options)
                    elif isinstance(task_options, dict):
                        parsed_options = task_options
                    else:
                        parsed_options = {}
                    existing_exclude = parsed_options.get("exclude-apis", "")
                    if isinstance(existing_exclude, str) and existing_exclude:
                        existing = [item for item in existing_exclude.split(":") if item]
                apispam_exclude_apis = sorted(set(existing + apispam))

        # Unwrap to plain lists: everything downstream (json, orjson, bson, the web UI)
        # expects a list, and nothing after this point needs the membership index.
        return {
            "files": self.files.as_list(),
            "read_files": self.read_files.as_list(),
            "write_files": self.write_files.as_list(),
            "delete_files": self.delete_files.as_list(),
            "keys": self.keys.as_list(),
            "read_keys": self.read_keys.as_list(),
            "write_keys": self.write_keys.as_list(),
            "delete_keys": self.delete_keys.as_list(),
            "executed_commands": self.executed_commands.as_list(),
            "resolved_apis": self.resolved_apis.as_list(),
            "mutexes": self.mutexes.as_list(),
            "created_services": self.created_services.as_list(),
            "started_services": self.started_services.as_list(),
            "apispam": apispam,
            "apispam_exclude_apis": apispam_exclude_apis,
        }


class Enhanced:
    """Generates a more extensive high-level representation than Summary."""

    key = "enhanced"

    def __init__(self, details=False):
        """
        @param details: Also add some (not so relevant) Details to the log
        """
        self.eid = 0
        self.details = details
        self.modules = {}
        self.procedures = {}
        self.events = []
        self.gendat = [
            {
                "event": "move",
                "object": "file",
                "apis": [
                    "MoveFileWithProgressW",
                    "MoveFileWithProgressTransactedW",
                ],
                "args": [("from", "ExistingFileName"), ("to", "NewFileName")],
            },
            {
                "event": "copy",
                "object": "file",
                "apis": ["CopyFileA", "CopyFileW", "CopyFileExW", "CopyFileExA"],
                "args": [("from", "ExistingFileName"), ("to", "NewFileName")],
            },
            {
                "event": "delete",
                "object": "file",
                "apis": ["DeleteFileA", "DeleteFileW", "NtDeleteFile"],
                "args": [("file", "FileName")],
            },
            {
                "event": "delete",
                "object": "dir",
                "apis": ["RemoveDirectoryA", "RemoveDirectoryW"],
                "args": [("file", "DirectoryName")],
            },
            {
                "event": "create",
                "object": "dir",
                "apis": ["CreateDirectoryW", "CreateDirectoryExW"],
                "args": [("file", "DirectoryName")],
            },
            {
                "event": "write",
                "object": "file",
                "apis": ["URLDownloadToFileW", "URLDownloadToFileA"],
                "args": [("file", "FileName")],
            },
            {
                "event": "read",
                "object": "file",
                "apis": [
                    "NtReadFile",
                ],
                "args": [("file", "HandleName")],
            },
            {
                "event": "write",
                "object": "file",
                "apis": [
                    "NtWriteFile",
                ],
                "args": [("file", "HandleName")],
            },
            {
                "event": "execute",
                "object": "file",
                "apis": [
                    "CreateProcessAsUserA",
                    "CreateProcessAsUserW",
                    "CreateProcessA",
                    "CreateProcessW",
                    "NtCreateProcess",
                    "NtCreateProcessEx",
                ],
                "args": [("file", "FileName")],
            },
            {
                "event": "execute",
                "object": "file",
                "apis": [
                    "CreateProcessInternalW",
                    "CreateProcessWithLogonW",
                    "CreateProcessWithTokenW",
                ],
                "args": [("file", "CommandLine")],
            },
            {
                "event": "execute",
                "object": "file",
                "apis": [
                    "ShellExecuteExA",
                    "ShellExecuteExW",
                ],
                "args": [("file", "FilePath")],
            },
            {
                "event": "load",
                "object": "library",
                "apis": ["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll", "LdrGetDllHandle"],
                "args": [("file", "FileName"), ("pathtofile", "PathToFile"), ("moduleaddress", "BaseAddress")],
            },
            {
                "event": "findwindow",
                "object": "windowname",
                "apis": ["FindWindowA", "FindWindowW", "FindWindowExA", "FindWindowExW"],
                "args": [("classname", "ClassName"), ("windowname", "WindowName")],
            },
            {
                "event": "write",
                "object": "registry",
                "apis": [
                    "RegSetValueExA",
                    "RegSetValueExW",
                    "NtSetValueKey",
                    "RegSetValueA",
                    "RegSetValueW",
                ],
                "args": [("regkey", "FullName"), ("content", "Buffer")],
            },
            {
                "event": "write",
                "object": "registry",
                "apis": ["RegCreateKeyExA", "RegCreateKeyExW"],
                "args": [("regkey", "FullName")],
            },
            {
                "event": "read",
                "object": "registry",
                "apis": [
                    "RegQueryValueExA",
                    "RegQueryValueExW",
                ],
                "args": [("regkey", "FullName"), ("content", "Data")],
            },
            {
                "event": "read",
                "object": "registry",
                "apis": ["NtQueryValueKey"],
                "args": [("regkey", "FullName"), ("content", "Information")],
            },
            {
                "event": "delete",
                "object": "registry",
                "apis": ["RegDeleteKeyA", "RegDeleteKeyW", "RegDeleteValueA", "RegDeleteValueW", "NtDeleteValueKey"],
                "args": [("regkey", "FullName")],
            },
            {
                "event": "create",
                "object": "windowshook",
                "apis": ["SetWindowsHookExA"],
                "args": [("id", "HookIdentifier"), ("moduleaddress", "ModuleAddress"), ("procedureaddress", "ProcedureAddress")],
            },
            {
                "event": "start",
                "object": "service",
                "apis": ["StartServiceA", "StartServiceW"],
                "args": [("service", "ServiceName")],
            },
            {
                "event": "modify",
                "object": "service",
                "apis": ["ControlService"],
                "args": [("service", "ServiceName"), ("controlcode", "ControlCode")],
            },
            {"event": "delete", "object": "service", "apis": ["DeleteService"], "args": [("service", "ServiceName")]},
        ]
        self.api_map = {}
        for item in self.gendat:
            for api in item["apis"]:
                self.api_map[api] = item

    def _add_procedure(self, mbase, name, base):
        """
        Add a procedure address
        """
        self.procedures[base] = f"{self._get_loaded_module(mbase)}:{name}"

    def _add_loaded_module(self, name, base):
        """
        Add a loaded module to the internal database
        """
        self.modules[base] = name

    def _get_loaded_module(self, base):
        """
        Get the name of a loaded module from the internal db
        """
        return self.modules.get(base, "")

    def _process_call(self, call):
        """Gets files calls
        @return: information list
        """

        def _load_args(call):
            """
            Load arguments from call
            """
            return {argument["name"]: argument["value"] for argument in call["arguments"]}

        def _get_service_action(control_code):
            """@see: http://msdn.microsoft.com/en-us/library/windows/desktop/ms682108%28v=vs.85%29.aspx"""
            codes = {1: "stop", 2: "pause", 3: "continue", 4: "info"}

            default = "user" if int(control_code) >= 128 else "notify"
            return codes.get(control_code, default)

        event = None
        item = self.api_map.get(call["api"])
        if item:
            args = _load_args(call)
            if call["api"] in ("RegCreateKeyExA", "RegCreateKeyExW"):
                disposition = args.get("Disposition")
                if disposition is not None and int(disposition) != 1:
                    return None
            self.eid += 1

            event = {
                "event": item["event"],
                "object": item["object"],
                "timestamp": call["timestamp"],
                "eid": self.eid,
                "data": {},
            }

            for logname, dataname in item["args"]:
                event["data"][logname] = args.get(dataname)

        # Not sure I really want this, way too noisy anyway and doesn't bring much value.
        # if self.details:
        #    gendata += [{"event" : "get",
        #           "object" : "procedure",
        #           "apis" : ["LdrGetProcedureAddress"],
        #           "args": [("name", "FunctionName"), ("ordinal", "Ordinal")]
        #          },]

        args = _load_args(call)

        if event:
            if (
                call["api"] in ("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "LdrGetDllHandle")
                and call["status"]
            ):
                self._add_loaded_module(args.get("FileName", ""), args.get("ModuleHandle", ""))

            elif call["api"] == "LdrLoadDll" and call["status"]:
                self._add_loaded_module(args.get("FileName", ""), args.get("BaseAddress", ""))

            elif call["api"] == "LdrGetProcedureAddress" and call["status"]:
                self._add_procedure(args.get("ModuleHandle", ""), args.get("FunctionName", ""), args.get("FunctionAddress", ""))
                event["data"]["module"] = self._get_loaded_module(args.get("ModuleHandle", ""))

            elif call["api"] == "SetWindowsHookExA":
                event["data"]["module"] = self._get_loaded_module(args.get("ModuleAddress", ""))

            elif call["api"] == "ControlService":
                event["data"]["action"] = _get_service_action(args["ControlCode"])

            return event

        return event

    def event_apicall(self, call, process):
        """Generate processes list from streamed calls/processes.
        @return: None.
        """
        event = self._process_call(call)
        if event:
            self.events.append(event)

    def run(self):
        """Get registry keys, mutexes and files.
        @return: Summary of keys, mutexes and files.
        """
        return self.events


class Anomaly:
    """Anomaly detected during analysis.
    For example: a malware tried to remove Cuckoo's hooks.
    """

    key = "anomaly"

    def __init__(self):
        self.anomalies = []

    def event_apicall(self, call, process):
        """Process API calls.
        @param call: API call object
        @param process: process object
        """
        if call["category"] != "anomaly":
            return

        category, funcname, message = None, None, None
        for row in call["arguments"]:
            if row["name"] == "Subcategory":
                category = row["value"]
            elif row["name"] == "FunctionName":
                funcname = row["value"]
            elif row["name"] == "Message":
                message = row["value"]

        self.anomalies.append(
            {
                "name": process["process_name"],
                "pid": process["process_id"],
                "category": category,
                "funcname": funcname,
                "message": message,
            }
        )

    def run(self):
        """Fetch all anomalies."""
        return self.anomalies


class ProcessTree:
    """Generates process tree."""

    key = "processtree"

    def __init__(self):
        self.processes = []
        self.seen_pids = set()

    def event_apicall(self, call, process):
        pid = process["process_id"]
        if pid in self.seen_pids:
            return

        self.processes.append(
            {
                "name": process["process_name"],
                "pid": process["process_id"],
                "parent_id": process["parent_id"],
                "module_path": process["module_path"],
                "children": [],
                "threads": process["threads"],
                "environ": process["environ"],
            }
        )
        # Recorded only after the entry exists, so a process dict missing a field is
        # retried on the next call exactly as it was when this was a list scan.
        self.seen_pids.add(pid)

    def run(self):
        # Index processes by PID.
        # This implementation uses an iterative approach to build the tree and detects cycles
        # to prevent infinite recursion or excessive depth that causes JSON serialization issues.
        node_lookup = {p["pid"]: p for p in self.processes}
        roots = []

        # Initialize children list for all processes
        for p in self.processes:
            p["children"] = []

        # Each process level adds two container levels (dict + children list) in JSON/BSON.
        # Capping tree depth at 64 (~132 container levels) stays well below both MongoDB's
        # BSON nesting limit (code 15 Overflow at 200) and orjson's 254-level recursion limit.
        max_depth = 64
        detached_roots = set()

        for p in self.processes:
            parent_pid = p.get("parent_id")

            # Check if parent exists and is not self (self-parenting treated as root)
            if parent_pid in node_lookup and parent_pid != p["pid"]:
                parent = node_lookup[parent_pid]

                # Cycle Detection & Depth Bounding: Traverse ancestry to ensure 'p' is not
                # an ancestor of 'parent' and that attaching 'p' does not exceed max_depth.
                curr = parent
                is_cycle = False
                depth = 1

                while depth <= max_depth:
                    if curr is p:
                        is_cycle = True
                        break
                    if curr["pid"] in detached_roots:
                        break

                    # Move up to the next parent
                    curr_parent_pid = curr.get("parent_id")
                    if curr_parent_pid in node_lookup and curr_parent_pid != curr["pid"]:
                        curr = node_lookup[curr_parent_pid]
                        depth += 1
                    else:
                        # Reached a root or unknown parent
                        break

                sub_depth = 0
                if not is_cycle and depth <= max_depth and p["children"]:
                    stack = [(p, 0)]
                    while stack:
                        node, d = stack.pop()
                        if d > sub_depth:
                            sub_depth = d
                        for child in node["children"]:
                            stack.append((child, d + 1))

                if not is_cycle and depth + sub_depth <= max_depth:
                    parent["children"].append(p)
                else:
                    # Cycle detected or depth limit hit, treat as root to avoid breaking JSON
                    log.warning(
                        "Cycle or deep nesting detected for process %s (parent %s). treating as root.", p["pid"], parent_pid
                    )
                    detached_roots.add(p["pid"])
                    roots.append(p)
            else:
                roots.append(p)

        return roots


class NetworkMap:
    """
    Generates mappings between processes and network events (IPs, Hosts, DNS)
    to be used by network_process_map.py module.
    """

    key = "network_map"

    def __init__(self):
        self.endpoint_map = defaultdict(list)  # (ip, port) -> [pinfo]
        self.http_host_map = defaultdict(list)  # host -> [pinfo]
        self.http_requests = []  # url -> [pinfo]
        self.dns_intents = defaultdict(list)  # domain -> [intent]
        self._winhttp_state = {"processes": {}}
        self.com_activations = []  # out-of-process CoCreateInstance calls

    # CLSIDs for known out-of-process COM servers
    _OOP_CLSIDS = {
        "3050f4d8-98b5-11cf-bb82-00aa00bdce0b": "mshta.exe",
        "0002df01-0000-0000-c000-000000000046": "iexplore.exe",
        "9ba05972-f6a8-11cf-a442-00a0c90a8f39": "explorer.exe",
        "c08afd90-f2a1-11d1-8455-00a0c91f3880": "explorer.exe",
        "25336920-03f9-11cf-8fd0-00aa00686f13": "mshta.exe",  # HTMLDocument OOP → mshta
    }

    def event_apicall(self, call, process):
        cat = call.get("category") or ""
        if cat == "com":
            api = (call.get("api") or "").lower()
            if api == "cocreateinstance":
                args_map = _get_call_args_dict(call)
                clsid = (args_map.get("rclsid") or "").lower()
                progid = (args_map.get("progid") or "").strip()
                # Capture any out-of-process activation (CLSCTX includes LOCAL_SERVER=4)
                ctx = _safe_int(args_map.get("clscontext", "0"))
                if ctx & 0x4 or clsid in self._OOP_CLSIDS:
                    self.com_activations.append(
                        {
                            "clsid": clsid,
                            "progid": progid,
                            "activator_pid": process.get("process_id"),
                            "activator_name": process.get("process_name", ""),
                            "target_binary": self._OOP_CLSIDS.get(clsid, ""),
                        }
                    )
            return
        if cat != "network":
            return

        api = (call.get("api") or "").lower()
        args_map = _get_call_args_dict(call)

        pinfo = {
            "process_id": process.get("process_id"),
            "process_name": process.get("process_name", ""),
        }

        # 1. Endpoint Map (Socket/IP/Port)
        sock = _get_arg_any(args_map, "socket", "sock", "fd", "handle")
        ip = _norm_ip(_get_arg_any(args_map, "ip", "dst", "dstip", "ip_address", "address", "remote_ip", "server"))
        port = _get_arg_any(args_map, "port", "dport", "dstport", "remote_port", "server_port")
        buf = _get_arg_any(args_map, "buffer", "buf", "data")

        if api in {"connect", "wsaconnect", "connectex", "sendto", "wsasendto", "recvfrom", "wsarecvfrom"}:
            p_int = _safe_int(port)
            if ip and p_int is not None:
                entry = dict(pinfo)
                if sock is not None:
                    entry["socket"] = sock

                self.endpoint_map[(ip, p_int)].append(entry)

        # 2. HTTP Host Map
        if api in {"send", "wsasend", "sendto", "wsasendto"} and _looks_like_http(buf):
            host = _http_host_from_buf(buf)
            if host:
                _add_http_host(self.http_host_map, host, pinfo, sock=sock)

        if api in HTTP_HINT_APIS:
            url = _get_arg_any(args_map, "url", "lpszurl", "lpurl", "uri", "pszurl", "purl")
            if isinstance(url, str) and url.strip():
                u = _extract_first_url(url) or url.strip()
                host = _host_from_url(u)
                if not host and "://" not in u:
                    host = _host_from_url(f"http://{u}")
                if host:
                    _add_http_host(self.http_host_map, host, pinfo, sock=sock)

                if u:
                    self.http_requests.append(
                        {
                            "url": u,
                            "host": host,
                            "process_id": process.get("process_id"),
                            "process_name": process.get("process_name"),
                            "time": _parse_behavior_ts(call.get("timestamp")),
                        }
                    )

            if isinstance(buf, str):
                u2 = _extract_first_url(buf)
                if u2:
                    host2 = _host_from_url(u2)
                    if host2:
                        _add_http_host(self.http_host_map, host2, pinfo, sock=sock)

            if api in ("internetconnectw", "internetconnecta", "winhttpconnect"):
                server_name = _get_arg_any(
                    args_map, "ServerName", "lpszServerName", "szServerName", "pszServerName", "pswzServerName"
                )
                if server_name:
                    _add_http_host(self.http_host_map, server_name, pinfo, sock=sock)

        if api in TLS_HINT_APIS:
            sni = _extract_tls_server_name(call, args_map)
            if sni:
                _add_http_host(self.http_host_map, sni, pinfo, sock=sock)

            if isinstance(buf, str) and _looks_like_http(buf):
                host3 = _http_host_from_buf(buf)
                if host3:
                    _add_http_host(self.http_host_map, host3, pinfo, sock=sock)

        # 3. DNS Intents
        if api in DNS_APIS:
            domain = _norm_domain(_extract_domain_from_call(call, args_map))
            if domain:
                ts_epoch = _parse_behavior_ts(call.get("timestamp"))
                self.dns_intents[domain].append(
                    {
                        "process": dict(pinfo),
                        "ts_epoch": ts_epoch,
                        "api": api,
                    }
                )

        # 4. WinHTTP rebuild (incremental)
        if api.startswith("winhttp") and _call_ok(call):
            ret_h = None
            with suppress(Exception):
                ret_h = _get_call_ret_handle(call)

            pstate = _winhttp_get_proc_state(self._winhttp_state, process)
            winhttp_update_from_call(pstate, api, args_map, ret_h)

    def run(self):
        # Sort DNS intents by timestamp
        for d in list(self.dns_intents.keys()):
            self.dns_intents[d].sort(key=lambda x: (x["ts_epoch"] is None, x["ts_epoch"] or 0.0))

        # We need to return dicts with string keys for JSON serialization
        # endpoint_map keys are (ip, port) tuples. Convert to "ip:port" strings?
        # Or list of objects?
        # Actually, if we store this in behavior result, it will be saved to report.json/bson.
        # BSON/JSON keys must be strings.
        # Let's convert tuple keys to string representation "ip:port"

        endpoint_map_list = [{"ip_port": f"{ip}:{port}", "pinfo": entries} for (ip, port), entries in self.endpoint_map.items()]
        http_host_map_list = [{"host": k, "pinfo": v} for k, v in self.http_host_map.items()]
        dns_intents_list = [{"domain": k, "intents": v} for k, v in self.dns_intents.items()]

        return {
            "endpoint_map": endpoint_map_list,
            "http_host_map": http_host_map_list,
            "dns_intents": dns_intents_list,
            "http_requests": self.http_requests,
            "winhttp_sessions": winhttp_finalize_sessions(self._winhttp_state),
            "com_activations": self.com_activations,
        }


class EncryptedBuffers:
    """Generates summary information."""

    key = "encryptedbuffers"

    def __init__(self):
        self.bufs = []
        # (api_call, buffer) pairs already recorded. The guard below used to be
        # `buf not in self.bufs`, comparing a str against a list of dicts: always true,
        # so nothing was ever deduplicated and every check walked the whole list.
        self.seen = set()

    def get_argument(self, call, argname, strip=False):
        return next(
            (arg["value"].strip() if strip else arg["value"] for arg in call["arguments"] if arg["name"] == argname),
            None,
        )

    def get_raw_argument(self, call, argname):
        return next(
            (arg["raw_value"] for arg in call["arguments"] if arg["name"] == argname),
            None,
        )

    def _record(self, api_call, buf, entry):
        key = (api_call, buf)
        if key in self.seen:
            return
        self.seen.add(key)
        self.bufs.append(entry)

    def event_apicall(self, call, process):
        """Generate processes list from streamed calls/processes.
        @return: None.
        """

        api = call["api"]

        if api.startswith("SslEncryptPacket"):
            buf = self.get_argument(call, "Buffer", strip=True)
            bufsize = self.get_argument(call, "BufferSize")
            if buf:
                self._record(
                    "SslEncryptPacket",
                    buf,
                    {
                        "process_name": process["process_name"],
                        "pid": process["process_id"],
                        "api_call": "SslEncryptPacket",
                        "buffer": buf,
                        "buffer_size": bufsize,
                    },
                )

        # Checked before the CryptEncrypt prefix, which would otherwise also match
        # CryptEncryptMessage and record the same call under both names.
        if api.startswith("CryptEncryptMessage"):
            buf = self.get_argument(call, "Buffer", strip=True)
            if buf:
                self._record(
                    "CryptEncryptMessage",
                    buf,
                    {
                        "process_name": process["process_name"],
                        "pid": process["process_id"],
                        "api_call": "CryptEncryptMessage",
                        "buffer": buf,
                    },
                )
        elif api.startswith("CryptEncrypt"):
            key = self.get_argument(call, "CryptKey")
            buf = self.get_argument(call, "Buffer", strip=True)
            if buf:
                self._record(
                    "CryptEncrypt",
                    buf,
                    {
                        "process_name": process["process_name"],
                        "pid": process["process_id"],
                        "api_call": "CryptEncrypt",
                        "buffer": buf,
                        "crypt_key": key,
                    },
                )

    def run(self):
        """Get registry keys, mutexes and files.
        @return: Summary of keys, read keys, written keys, mutexes and files.
        """
        return self.bufs


_COM_HOST_PARENTS = {"svchost.exe", "dllhost.exe"}



def _enrich_tree_com_parents(tree_nodes, com_activations):
    """Walk the processtree and annotate nodes whose binary matches a COM activation record."""
    # Build lookup: target_binary_lower -> list of activations
    binary_map = {}
    for act in com_activations:
        binary = (act.get("target_binary") or "").lower()
        if not binary:
            # Fall back to ProgID heuristic
            progid = (act.get("progid") or "").lower()
            _progid_to_binary = {
                "htafile": "mshta.exe",
                "internetexplorer.application": "iexplore.exe",
                "shell.application": "explorer.exe",
            }
            binary = _progid_to_binary.get(progid, "")
        if binary:
            binary_map.setdefault(binary, []).append(act)

    def _walk(nodes, parent_name=None):
        for node in nodes:
            path = node.get("module_path") or node.get("name") or ""
            name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if name in binary_map and (parent_name is None or parent_name in _COM_HOST_PARENTS):
                act = next(
                    (
                        a
                        for a in binary_map[name]
                        if a.get("activator_pid") != node.get("pid")
                        and a.get("activator_pid") != node.get("parent_id")
                    ),
                    None,
                )
                if act:
                    node["com_logical_parent_pid"] = act["activator_pid"]
                    node["com_logical_parent_name"] = act["activator_name"]
                    node["com_progid"] = act.get("progid", "")
                    node["com_clsid"] = act.get("clsid", "")
            _walk(node.get("children") or [], parent_name=name)

    _walk(tree_nodes)


class BehaviorAnalysis(Processing):
    """Behavior Analyzer."""

    key = "behavior"

    def run(self):
        """Run analysis.
        @return: results dict.
        """

        behavior = {"processes": []}
        if path_exists(self.logs_path) and len(os.listdir(self.logs_path)) != 0:
            behavior = {"processes": Processes(self.logs_path, self.task, self.options).run()}

            instances = [
                Anomaly(),
                ProcessTree(),
                Summary(self.options, task=self.task),
                Enhanced(),
                EncryptedBuffers(),
                NetworkMap(),
            ]
            enabled_instances = [instance for instance in instances if getattr(self.options, instance.key, True)]

            if enabled_instances:
                # Iterate calls and tell interested signatures about them
                for process in behavior["processes"]:
                    for call in process["calls"]:
                        for instance in enabled_instances:
                            try:
                                instance.event_apicall(call, process)
                            except Exception:
                                log.exception('Failure in partial behavior "%s"', instance.key)
                    # Reset the iterator so reporting modules can read the calls again
                    with suppress(AttributeError):
                        process["calls"].reset()

            for instance in instances:
                try:
                    behavior[instance.key] = instance.run()
                except Exception as e:
                    log.exception('Failed to run partial behavior class "%s" due to "%s"', instance.key, e)

            # Enrich processtree nodes with COM logical parent relationships
            com_acts = (behavior.get("network_map") or {}).get("com_activations") or []
            if com_acts and behavior.get("processtree"):
                _enrich_tree_com_parents(behavior["processtree"], com_acts)
        else:
            log.warning('Analysis results folder does not exist at path "%s"', self.logs_path)
            # load behavior from json if exist or env CAPE_REPORT variable
            json_path = False
            if os.environ.get("CAPE_REPORT") and path_exists(os.environ["CAPE_REPORT"]):
                json_path = os.environ["CAPE_REPORT"]
            elif os.path.exists(os.path.join(self.reports_path, "report.json")):
                json_path = os.path.join(self.reports_path, "report.json")

            if not json_path:
                return behavior

            with open(json_path) as f:
                try:
                    behavior = json.load(f).get("behavior", [])
                except Exception as e:
                    log.error("Behavior. Can't load json: %s", str(e))

        # https://github.com/mandiant/capa/issues/2620
        if (
            HAVE_FLARE_CAPA
            and self.results.get("info", {}).get("category", "") == "file"
            and "PE" in self.results.get("target", {}).get("file", "").get("type", "")
        ):
            try:
                self.results["capa_summary"] = flare_capa_details(
                    file_path=self.results["target"]["file"]["path"],
                    category="behavior",
                    backend="cape",
                    results={"behavior": behavior, **self.results},
                )
            except Exception as e:
                log.error("Can't generate CAPA summary: %s", str(e))
        return behavior
