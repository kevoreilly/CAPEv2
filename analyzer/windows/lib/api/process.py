# Copyright (C) 2010-2015 Cuckoo Foundation, Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from __future__ import annotations

import base64
import contextlib
import logging
import ntpath
import os
import platform
import random
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from ctypes import (
    ArgumentError,
    Array,
    POINTER,
    Structure,
    addressof,
    byref,
    c_buffer,
    c_char,
    c_int,
    c_ulong,
    c_void_p,
    cast,
    create_string_buffer,
    create_unicode_buffer,
    sizeof,
    string_at,
    windll,
)
from ctypes.wintypes import BOOL, DWORD, FILETIME, HANDLE, LPCWSTR, LPVOID, LPWSTR
from pathlib import Path
from shutil import copy
from typing import Tuple

from lib.common.constants import (
    CAPEMON32_NAME,
    CAPEMON64_NAME,
    LOADER32_NAME,
    LOADER64_NAME,
    LOGSERVER_PREFIX,
    PATHS,
    PIPE,
    SHUTDOWN_MUTEX,
    SIDELOADER32_NAME,
    SIDELOADER64_NAME,
    TERMINATE_EVENT,
    TTD32_NAME,
    TTD64_NAME,
)
from lib.common.constants import OPT_CURDIR, OPT_EXECUTIONDIR, OPT_EXPLORER_PARENT
from lib.common.defines import (
    ADVAPI32,
    CREATE_NEW_CONSOLE,
    CREATE_SUSPENDED,
    ERROR_INSUFFICIENT_BUFFER,
    EVENT_MODIFY_STATE,
    EXTENDED_STARTUPINFO_PRESENT,
    GENERIC_READ,
    GENERIC_WRITE,
    KERNEL32,
    LUID,
    MAX_PATH,
    MAXIMUM_ALLOWED,
    NTDLL,
    OPEN_EXISTING,
    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
    PROCESS_ALL_ACCESS,
    PROCESS_BASIC_INFORMATION,
    PROCESS_CREATE_PROCESS,
    PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESSENTRY32,
    PSAPI,
    SHELL32,
    SIZE_T,
    SECURITY_IMPERSONATION,
    STARTUPINFOEXW,
    STARTUPINFOW,
    STILL_ACTIVE,
    SYSTEM_INFO,
    TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE,
    TOKEN_ELEVATION_CLASS,
    TOKEN_PRIVILEGES,
    TOKEN_QUERY,
    TOKEN_TYPE_PRIMARY,
    TH32CS_SNAPPROCESS,
    THREAD_ALL_ACCESS,
    UNICODE_STRING,
    USHORT,
)
from lib.common.errors import get_error_string
from lib.common.rand import random_string
from lib.common.results import upload_to_host
from lib.core.compound import create_custom_folders
from lib.core.config import Config
from lib.core.log import LogServer

# CSIDL constants
CSIDL_WINDOWS = 0x0024
CSIDL_SYSTEM = 0x0025
CSIDL_SYSTEMX86 = 0x0029
CSIDL_PROGRAM_FILES = 0x0026
CSIDL_PROGRAM_FILESX86 = 0x002A

# Service states in SERVICE_STATUS_PROCESS.dwCurrentState
_SERVICE_STOPPED = 1
_SERVICE_STOP_PENDING = 3


def pid_from_service_name(servicename):
    """Return the running PID for a Windows service, or 0 if unavailable."""
    sc_handle = ADVAPI32.OpenSCManagerA(None, None, 0x0001)
    if not sc_handle:
        return 0
    serv_handle = None
    try:
        serv_handle = ADVAPI32.OpenServiceW(sc_handle, servicename, 0x0005)
        if not serv_handle:
            return 0
        buf = create_string_buffer(36)
        needed = DWORD(0)
        if not ADVAPI32.QueryServiceStatusEx(serv_handle, 0, buf, sizeof(buf), byref(needed)):
            return 0
        status = struct.unpack("IIIIIIIII", buf.raw)
        if status[1] in (_SERVICE_STOPPED, _SERVICE_STOP_PENDING):
            return 0
        return status[7]
    finally:
        if serv_handle:
            ADVAPI32.CloseServiceHandle(serv_handle)
        ADVAPI32.CloseServiceHandle(sc_handle)


IOCTL_PID = 0x222008
IOCTL_CUCKOO_PATH = 0x22200C

PATH_KERNEL_DRIVER = "\\\\.\\DriverSSDT"
LOGSERVER_POOL = {}

PROCESS_COMMAND_LINE_INFORMATION = 60
STATUS_BUFFER_OVERFLOW = 0x80000005
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
STATUS_BUFFER_TOO_SMALL = 0xC0000023
_COMMAND_LINE_RETRY_STATUSES = frozenset(
    {
        STATUS_BUFFER_OVERFLOW,
        STATUS_INFO_LENGTH_MISMATCH,
        STATUS_BUFFER_TOO_SMALL,
    }
)
_MAX_COMMAND_LINE_BUFFER_SIZE = 0x100000


class _UNICODE_STRING_PTR(Structure):
    """UNICODE_STRING variant exposing Buffer as a raw pointer for length-bounded reads."""

    _fields_ = [
        ("Length", USHORT),
        ("MaximumLength", USHORT),
        ("Buffer", c_void_p),
    ]

log = logging.getLogger(__name__)

# Define function return types
KERNEL32.CloseHandle.argtypes = [HANDLE]
KERNEL32.CloseHandle.restype = BOOL
KERNEL32.CreateFileW.restype = HANDLE
KERNEL32.CreateProcessW.argtypes = [
    LPCWSTR,
    LPWSTR,
    LPVOID,
    LPVOID,
    BOOL,
    DWORD,
    LPVOID,
    LPCWSTR,
    LPVOID,
    POINTER(PROCESS_INFORMATION),
]
KERNEL32.CreateProcessW.restype = BOOL
KERNEL32.DeleteProcThreadAttributeList.argtypes = [LPVOID]
KERNEL32.DeleteProcThreadAttributeList.restype = None
KERNEL32.GetCurrentProcess.argtypes = []
KERNEL32.GetCurrentProcess.restype = HANDLE
KERNEL32.GetExitCodeProcess.argtypes = [HANDLE, POINTER(c_ulong)]
KERNEL32.GetExitCodeProcess.restype = BOOL
KERNEL32.GetProcessTimes.argtypes = [HANDLE, POINTER(FILETIME), POINTER(FILETIME), POINTER(FILETIME), POINTER(FILETIME)]
KERNEL32.GetProcessTimes.restype = BOOL
KERNEL32.GetLastError.restype = DWORD
KERNEL32.InitializeProcThreadAttributeList.argtypes = [LPVOID, DWORD, DWORD, POINTER(SIZE_T)]
KERNEL32.InitializeProcThreadAttributeList.restype = BOOL
KERNEL32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
KERNEL32.OpenProcess.restype = HANDLE
KERNEL32.OpenThread.restype = HANDLE
KERNEL32.OpenThread.argtypes = [DWORD, BOOL, DWORD]
KERNEL32.UpdateProcThreadAttribute.argtypes = [LPVOID, DWORD, SIZE_T, LPVOID, SIZE_T, LPVOID, LPVOID]
KERNEL32.UpdateProcThreadAttribute.restype = BOOL

PSAPI.GetProcessImageFileNameA.argtypes = [HANDLE, c_void_p, DWORD]
PSAPI.GetProcessImageFileNameA.restype = DWORD

ADVAPI32.AdjustTokenPrivileges.argtypes = [HANDLE, BOOL, POINTER(TOKEN_PRIVILEGES), DWORD, LPVOID, POINTER(DWORD)]
ADVAPI32.AdjustTokenPrivileges.restype = BOOL
ADVAPI32.OpenProcessToken.argtypes = [HANDLE, DWORD, POINTER(HANDLE)]
ADVAPI32.OpenProcessToken.restype = BOOL
ADVAPI32.LookupPrivilegeValueW.argtypes = [LPCWSTR, LPCWSTR, POINTER(LUID)]
ADVAPI32.LookupPrivilegeValueW.restype = BOOL
ADVAPI32.DuplicateTokenEx.argtypes = [HANDLE, DWORD, LPVOID, c_int, c_int, POINTER(HANDLE)]
ADVAPI32.DuplicateTokenEx.restype = BOOL
ADVAPI32.CreateProcessAsUserW.argtypes = [
    HANDLE,
    LPCWSTR,
    LPWSTR,
    LPVOID,
    LPVOID,
    BOOL,
    DWORD,
    LPVOID,
    LPCWSTR,
    LPVOID,
    POINTER(PROCESS_INFORMATION),
]
ADVAPI32.CreateProcessAsUserW.restype = BOOL
ADVAPI32.GetTokenInformation.argtypes = [HANDLE, c_int, LPVOID, DWORD, POINTER(DWORD)]
ADVAPI32.GetTokenInformation.restype = BOOL

NTDLL.NtQueryInformationProcess.restype = c_int
NTDLL.NtQueryInformationProcess.argtypes = [c_void_p, c_int, c_void_p, c_ulong, POINTER(c_ulong)]

def is_os_64bit():
    return platform.machine().endswith("64")


def get_referrer_url(interest):
    """Get a Google referrer URL
    @return: URL to be added to the analysis config
    """

    if "://" not in interest:
        return ""

    escapedurl = urllib.parse.quote(interest, "")
    itemidx = random.randint(1, 30)
    vedstr = b"0CCEQfj" + base64.urlsafe_b64encode(random_string(random.randint(5, 8) * 3).encode())
    eistr = base64.urlsafe_b64encode(random_string(12).encode())
    usgstr = b"AFQj" + base64.urlsafe_b64encode(random_string(12).encode())
    return f"http://www.google.com/url?sa=t&rct=j&q=&esrc=s&source=web&cd={itemidx}&ved={vedstr}&url={escapedurl}&ei={eistr}&usg={usgstr}"


def nt_path_to_dos_path_ansi(nt_path: str) -> str:
    drive_letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    nt_path_bytes = nt_path.encode("utf-8", errors="ignore")
    for letter in drive_letters:
        drive = f"{letter}:"
        target = create_string_buffer(1024)
        res = KERNEL32.QueryDosDeviceA(drive.encode("ascii"), target, 1024)
        if res != 0:
            device_path = target.value
            if nt_path_bytes.startswith(device_path):
                converted = nt_path_bytes.replace(device_path, drive.encode("ascii"), 1)
                return converted.decode("utf-8", errors="ignore")
    return nt_path


def NT_SUCCESS(val):
    return val >= 0


def _is_valid_handle(handle) -> bool:
    return bool(getattr(handle, "value", handle))


def _raw_handle_value(handle) -> int:
    if isinstance(handle, int) and not isinstance(handle, bool):
        return handle
    if isinstance(handle, c_void_p):
        return handle.value or 0
    return 0


class Process:
    """Windows process."""

    process_num = 0
    _monitor_handles: dict[int, tuple[object, str]] = {}
    _monitor_handles_lock = threading.Lock()
    _config_lock = threading.Lock()
    _logserver_lock = threading.Lock()
    _configured_pids: dict[int, int | None] = {}
    # This adds 1 up to 30 times of 20 minutes to the startup
    # time of the process, therefore bypassing anti-vm checks
    # which check whether the VM has only been up for <10 minutes.
    startup_time = random.randint(1, 30) * 20 * 60 * 1000

    def __init__(self, options=None, config=None, pid=0, h_process=0, thread_id=0, h_thread=0):
        """@param pid: PID.
        @param h_process: process handle.
        @param thread_id: thread id.
        @param h_thread: thread handle.
        """
        if options is None:
            options = {}
        self.config = config
        self.options = options
        self.pid = pid
        self.h_process = HANDLE(h_process)
        self.thread_id = thread_id
        self.h_thread = HANDLE(h_thread)
        self.system_info = SYSTEM_INFO()
        self.critical = False
        self.path = None
        self.last_error = None
        self._open_failed = False
        self._cached_image_name = ""

    def __del__(self):
        """Close open handles."""
        h_proc = _raw_handle_value(getattr(self, "h_process", 0))
        if h_proc and h_proc != _raw_handle_value(KERNEL32.GetCurrentProcess()):
            KERNEL32.CloseHandle(h_proc)
        h_thread = _raw_handle_value(getattr(self, "h_thread", 0))
        if h_thread:
            KERNEL32.CloseHandle(h_thread)

    def fill_system_info(self):
        """Get system information."""
        KERNEL32.GetSystemInfo(byref(self.system_info))

    def retain_monitor_handle(self) -> bool:
        """Retain a limited-query handle so the kernel keeps the exit code until reaped."""
        if not self.pid:
            return False

        pid = int(self.pid)
        image_name = self.get_image_name() or self._cached_image_name
        h_mon = KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        valid_h = _is_valid_handle(h_mon)

        with self._monitor_handles_lock:
            old = self._monitor_handles.get(pid)
            if old and _is_valid_handle(old[0]):
                KERNEL32.CloseHandle(old[0])
            if valid_h or image_name:
                self._monitor_handles[pid] = (h_mon if valid_h else None, image_name)
            else:
                self._monitor_handles.pop(pid, None)
        return valid_h

    @classmethod
    def retain_pid_monitor_handle(cls, pid: int, image_name: str = "") -> bool:
        """Retain a limited-query monitor handle for a tracked PID if not already held."""
        pid = int(pid)
        if not pid:
            return False

        with cls._monitor_handles_lock:
            existing = cls._monitor_handles.get(pid)
            if existing and _is_valid_handle(existing[0]):
                if image_name and not existing[1]:
                    cls._monitor_handles[pid] = (existing[0], image_name)
                return True
            existing_name = existing[1] if existing else ""

        if not image_name and existing_name:
            image_name = existing_name

        h_mon = KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not _is_valid_handle(h_mon):
            if image_name:
                with cls._monitor_handles_lock:
                    existing = cls._monitor_handles.get(pid)
                    if existing and _is_valid_handle(existing[0]):
                        if not existing[1]:
                            cls._monitor_handles[pid] = (existing[0], image_name)
                        return True
                    cls._monitor_handles[pid] = (None, image_name)
            return False

        if not image_name:
            image_name_buf = c_buffer(MAX_PATH)
            n = PSAPI.GetProcessImageFileNameA(h_mon, image_name_buf, MAX_PATH)
            if n:
                image_name = image_name_buf.value.decode(errors="replace").split("\\")[-1]

        with cls._monitor_handles_lock:
            existing = cls._monitor_handles.get(pid)
            if existing and _is_valid_handle(existing[0]):
                KERNEL32.CloseHandle(h_mon)
                if image_name and not existing[1]:
                    cls._monitor_handles[pid] = (existing[0], image_name)
                return True
            cls._monitor_handles[pid] = (h_mon, image_name or (existing[1] if existing else ""))
        return True

    @classmethod
    def release_monitor_handle(cls, pid: int) -> None:
        """Close and remove any retained monitor handle for the given PID."""
        pid = int(pid)
        with cls._monitor_handles_lock:
            entry = cls._monitor_handles.pop(pid, None)
            if entry and _is_valid_handle(entry[0]):
                KERNEL32.CloseHandle(entry[0])
        with cls._config_lock:
            cls._configured_pids.pop(pid, None)

    @classmethod
    def clear_monitor_handles(cls) -> None:
        """Close and clear all retained monitor handles."""
        with cls._monitor_handles_lock:
            entries = list(cls._monitor_handles.values())
            cls._monitor_handles.clear()
            for h_mon, _ in entries:
                if _is_valid_handle(h_mon):
                    KERNEL32.CloseHandle(h_mon)
        with cls._config_lock:
            cls._configured_pids.clear()

    def open(self):
        """Open a process and/or thread.
        @return: operation status.
        """
        # Logging calls in this method can get really noisy since it's called a
        # lot. As a result only failed ctypes calls are logged, nothing else.
        proc_ok = False
        thread_ok = False
        if self.pid:
            if _is_valid_handle(self.h_process):
                proc_ok = True
            elif self._open_failed:
                proc_ok = False
            else:
                if self.pid == os.getpid():
                    self.h_process = KERNEL32.GetCurrentProcess()
                else:
                    self.h_process = KERNEL32.OpenProcess(PROCESS_ALL_ACCESS, False, self.pid)
                    if not _is_valid_handle(self.h_process):
                        self.h_process = KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, self.pid)

                if not _is_valid_handle(self.h_process):
                    self._open_failed = True
                    log.warning("failed to open process %d", self.pid)
                    proc_ok = False
                else:
                    self._open_failed = False
                    proc_ok = True

        if self.thread_id:
            if _is_valid_handle(self.h_thread):
                thread_ok = True
            else:
                self.h_thread = KERNEL32.OpenThread(THREAD_ALL_ACCESS, False, self.thread_id)
                if not _is_valid_handle(self.h_thread):
                    log.warning("OpenThread(THREAD_ALL_ACCESS, ...) failed for thread %d", self.thread_id)
                    thread_ok = False
                else:
                    thread_ok = True

        return bool(proc_ok or thread_ok)

    def close(self):
        """Close any open handles.
        @return: operation status.
        """
        ret = bool(self.h_process or self.h_thread)

        if self.h_process:
            ret = NT_SUCCESS(KERNEL32.CloseHandle(self.h_process))
            self.h_process = None

        if self.h_thread:
            ret = NT_SUCCESS(KERNEL32.CloseHandle(self.h_thread))
            self.h_thread = None

        return ret

    def exit_code(self):
        """Get process exit code.

        Gets the exit code for the process handle via kernel32 and returns its
        value. Note a valid value can be returned for processes that have not
        exited, e.g. exit code 259 indicates the process is still active.

        @return: exit code value.
        """
        h_proc = self.h_process if _is_valid_handle(self.h_process) else None
        if h_proc is None and self.pid:
            mon_failed = False
            with self._monitor_handles_lock:
                mon = self._monitor_handles.get(int(self.pid))
                if mon and _is_valid_handle(mon[0]):
                    exit_code = c_ulong(0)
                    ok = KERNEL32.GetExitCodeProcess(mon[0], byref(exit_code))
                    if ok:
                        return exit_code.value
                    mon_failed = True
            if mon_failed:
                log.debug("Failed getting exit code for %s", self)
                return None

        if h_proc is None:
            self.open()
            if _is_valid_handle(self.h_process):
                h_proc = self.h_process

        if h_proc is None:
            log.debug("Failed getting exit code for %s", self)
            return None

        exit_code = c_ulong(0)
        ok = KERNEL32.GetExitCodeProcess(h_proc, byref(exit_code))
        if not ok:
            log.debug("Failed getting exit code for %s", self)
            return None
        # Uncommenting the lines below will spam the analyzer.log file.
        # if exit_code.value == STILL_ACTIVE:
        #     log.debug("%s is STILL_ACTIVE", self)
        # else:
        #     log.debug("%s exit code is %d", self, exit_code.value)
        return exit_code.value

    def get_filepath(self):
        """Get process image file path.
        @return: decoded file path.
        """
        if not self.h_process:
            self.open()

        pbi = create_string_buffer(4096)
        size = c_ulong()

        ret = NTDLL.NtQueryInformationProcess(self.h_process, 27, byref(pbi), sizeof(pbi), byref(size))
        if NT_SUCCESS(ret) and size.value >= sizeof(UNICODE_STRING):
            try:
                us = UNICODE_STRING.from_buffer_copy(pbi.raw[: sizeof(UNICODE_STRING)])
                if us.Buffer and us.Length:
                    return string_at(us.Buffer, us.Length).decode("utf-16le", errors="ignore")
            except Exception as e:
                log.info(e)

        return ""

    def get_command_line(self):
        """Get process command line via ProcessCommandLineInformation (Windows 8.1+).
        @return: decoded command line string, or empty string if unavailable.
        """
        if not _is_valid_handle(self.h_process):
            if self._open_failed or not self.open() or not _is_valid_handle(self.h_process):
                return ""

        buf = create_string_buffer(4096)
        size = c_ulong(0)
        try:
            ret = NTDLL.NtQueryInformationProcess(
                self.h_process, PROCESS_COMMAND_LINE_INFORMATION, byref(buf), sizeof(buf), byref(size)
            )
            if (
                not NT_SUCCESS(ret)
                and (ret & 0xFFFFFFFF) in _COMMAND_LINE_RETRY_STATUSES
                and sizeof(buf) < size.value <= _MAX_COMMAND_LINE_BUFFER_SIZE
            ):
                buf = create_string_buffer(size.value)
                ret = NTDLL.NtQueryInformationProcess(
                    self.h_process, PROCESS_COMMAND_LINE_INFORMATION, byref(buf), sizeof(buf), byref(size)
                )

            if NT_SUCCESS(ret) and size.value >= sizeof(_UNICODE_STRING_PTR):
                us = _UNICODE_STRING_PTR.from_buffer_copy(buf.raw[: sizeof(_UNICODE_STRING_PTR)])
                if us.Buffer and us.Length:
                    buf_addr = addressof(buf)
                    if buf_addr <= us.Buffer and us.Buffer + us.Length <= buf_addr + sizeof(buf):
                        offset = us.Buffer - buf_addr
                        return buf.raw[offset : offset + us.Length].decode("utf-16le", errors="ignore")
                    return string_at(us.Buffer, us.Length).decode("utf-16le", errors="ignore")
        except Exception as e:
            log.debug("Failed getting command line for pid %d: %s", self.pid, e)

        return ""

    def get_folder_path(self, csidl):
        """Use SHGetFolderPathW to get the system folder path for a given CSIDL."""
        buf = create_unicode_buffer(MAX_PATH)
        SHELL32.SHGetFolderPathW(None, csidl, None, 0, buf)
        return buf.value

    def get_image_name(self):
        """Get the image name; returns an empty string on error."""
        if self._cached_image_name:
            return self._cached_image_name

        h_proc = self.h_process if _is_valid_handle(self.h_process) else None
        if self.pid:
            with self._monitor_handles_lock:
                mon = self._monitor_handles.get(int(self.pid))
                if mon and mon[1]:
                    self._cached_image_name = mon[1]
                    return mon[1]
                if h_proc is None and mon and _is_valid_handle(mon[0]):
                    image_name_buf = c_buffer(MAX_PATH)
                    n = PSAPI.GetProcessImageFileNameA(mon[0], image_name_buf, MAX_PATH)
                    if not n:
                        log.debug("Failed getting image name for pid %d", self.pid)
                        return ""
                    image_name = image_name_buf.value.decode(errors="replace")
                    name = image_name.split("\\")[-1]
                    if name:
                        self._cached_image_name = name
                    return name

        if h_proc is None:
            if self._open_failed or not self.open() or not _is_valid_handle(self.h_process):
                return ""
            h_proc = self.h_process

        ret = ""
        image_name_buf = c_buffer(MAX_PATH)
        n = PSAPI.GetProcessImageFileNameA(h_proc, image_name_buf, MAX_PATH)
        if not n:
            log.debug("Failed getting image name for pid %d", self.pid)
            return ret
        image_name = image_name_buf.value.decode(errors="replace")
        name = image_name.split("\\")[-1]
        if name:
            self._cached_image_name = name
        return name

    def is_alive(self):
        """Process is alive?
        @return: process status.
        """
        return self.exit_code() == STILL_ACTIVE

    def is_critical(self):
        """Determines if process is 'critical' or not, so we can prevent terminating it"""
        if not self.h_process:
            self.open()

        val = c_ulong(0)
        retlen = c_ulong(0)
        ret = NTDLL.NtQueryInformationProcess(self.h_process, 29, byref(val), sizeof(val), byref(retlen))
        if NT_SUCCESS(ret) and val.value:
            return True
        return False

    def get_parent_pid(self):
        """Get the Parent Process ID."""
        if not self.h_process:
            self.open()

        pbi = PROCESS_BASIC_INFORMATION()
        size = c_ulong()

        ret = NTDLL.NtQueryInformationProcess(self.h_process, 0, byref(pbi), sizeof(pbi), byref(size))

        if NT_SUCCESS(ret) and size.value == sizeof(pbi):
            return pbi.InheritedFromUniqueProcessId

        return None

    def detect_dll_sideloading(self, directory_path: str) -> bool:
        """Detect potential DLL sideloading in the provided directory."""
        try:
            directory = Path(directory_path)
            if not directory.is_dir():
                return False

            if (directory/"capemon.dll").exists():
                return False

            # Early exit if directory is a known system location
            try:
                system_dirs = {
                    Path(self.get_folder_path(CSIDL_WINDOWS)).resolve(),
                    Path(self.get_folder_path(CSIDL_SYSTEM)).resolve(),
                    Path(self.get_folder_path(CSIDL_SYSTEMX86)).resolve(),
                    Path(self.get_folder_path(CSIDL_PROGRAM_FILES)).resolve(),
                    Path(self.get_folder_path(CSIDL_PROGRAM_FILESX86)).resolve()
                }
                if directory.resolve() in system_dirs:
                    return False
            except (OSError, ArgumentError, ValueError) as e:
                log.warning("detect_dll_sideloading: failed to retrieve system paths: %s", e)
                return False

            try:
                local_dlls = {f.name.lower() for f in directory.glob("*.dll") if f.is_file()}
                if not local_dlls:
                    return False
            except (OSError, PermissionError) as e:
                log.warning("detect_dll_sideloading: could not list DLLs in %s: %s", directory_path, e)
                return False

            # Build set of known system DLLs
            known_dlls = set()
            for sys_dir in system_dirs:
                try:
                    if sys_dir.exists():
                        known_dlls.update(f.name.lower() for f in sys_dir.glob("*.dll") if f.is_file())
                except (OSError, PermissionError) as e:
                    log.debug("detect_dll_sideloading: skipping system dir %s: %s", sys_dir, e)

            suspicious = local_dlls & known_dlls
            if suspicious:
                for dll in suspicious:
                    log.info("Potential dll side-loading detected in local directory: %s", dll)
            return bool(suspicious)

        except Exception as e:
            log.error("detect_dll_sideloading: unexpected error with path %s: %s", directory_path, e)
            return False

    def kernel_analyze(self):
        """zer0m0n kernel analysis"""
        log.info("Starting kernel analysis")
        log.info("Installing driver")
        if is_os_64bit():
            sys_file = os.path.join(Path.cwd(), "dll", "zer0m0n_x64.sys")
        else:
            sys_file = os.path.join(Path.cwd(), "dll", "zer0m0n.sys")
        exe_file = os.path.join(Path.cwd(), "dll", "logs_dispatcher.exe")
        if not os.path.isfile(sys_file) or not os.path.isfile(exe_file):
            log.warning("No valid zer0m0n files to be used for process with pid %d, injection aborted", self.pid)
            return False

        exe_name = service_name = driver_name = random_string(6)

        inf_data = (
            "[Version]\r\n"
            'Signature = "$Windows NT$"\r\n'
            'Class = "ActivityMonitor"\r\n'
            "ClassGuid = {{b86dff51-a31e-4bac-b3cf-e8cfe75c9fc2}}\r\n"
            "Provider = %Prov%\r\n"
            "DriverVer = 22/01/2014,1.0.0.0\r\n"
            "CatalogFile = %DriverName%.cat\r\n"
            "[DestinationDirs]\r\n"
            "DefaultDestDir = 12\r\n"
            "MiniFilter.DriverFiles = 12\r\n"
            "[DefaultInstall]\r\n"
            "OptionDesc = %ServiceDescription%\r\n"
            "CopyFiles = MiniFilter.DriverFiles\r\n"
            "[DefaultInstall.Services]\r\n"
            "AddService = %ServiceName%,,MiniFilter.Service\r\n"
            "[DefaultUninstall]\r\n"
            "DelFiles = MiniFilter.DriverFiles\r\n"
            "[DefaultUninstall.Services]\r\n"
            "DelService = %ServiceName%,0x200\r\n"
            "[MiniFilter.Service]\r\n"
            "DisplayName = %ServiceName%\r\n"
            "Description = %ServiceDescription%\r\n"
            "ServiceBinary = %12%\\%DriverName%.sys\r\n"
            'Dependencies = "FltMgr"\r\n'
            "ServiceType = 2\r\n"
            "StartType = 3\r\n"
            "ErrorControl = 1\r\n"
            'LoadOrderGroup = "FSFilter Activity Monitor"\r\n'
            "AddReg = MiniFilter.AddRegistry\r\n"
            "[MiniFilter.AddRegistry]\r\n"
            'HKR,,"DebugFlags",0x00010001 ,0x0\r\n'
            'HKR,"Instances","DefaultInstance",0x00000000,%DefaultInstance%\r\n'
            'HKR,"Instances\\"%Instance1.Name%,"Altitude",0x00000000,%Instance1.Altitude%\r\n'
            'HKR,"Instances\\"%Instance1.Name%,"Flags",0x00010001,%Instance1.Flags%\r\n'
            "[MiniFilter.DriverFiles]\r\n"
            "%DriverName%.sys\r\n"
            "[SourceDisksFiles]\r\n"
            f"{driver_name}.sys = 1,,\r\n"
            "[SourceDisksNames]\r\n"
            "1 = %DiskId1%,,,\r\n"
            "[Strings]\r\n"
            f'Prov = "{random_string(8)}"\r\n'
            f'ServiceDescription = "{random_string(12)}"\r\n'
            f'ServiceName = "{service_name}"\r\n'
            f'DriverName = "{driver_name}"\r\n'
            f'DiskId1 = "{service_name} Device Installation Disk"\r\n'
            f'DefaultInstance = "{service_name} Instance"\r\n'
            f'Instance1.Name = "{service_name} Instance"\r\n'
            'Instance1.Altitude = "370050"\r\n'
            "Instance1.Flags = 0x0"
        )

        new_inf = os.path.join(Path.cwd(), "dll", f"{service_name}.inf")
        new_sys = os.path.join(Path.cwd(), "dll", f"{driver_name}.sys")
        copy(sys_file, new_sys)
        new_exe = os.path.join(Path.cwd(), "dll", f"{exe_name}.exe")
        copy(exe_file, new_exe)
        log.info("[-] Driver name : %s", new_sys)
        log.info("[-] Inf name : %s", new_inf)
        log.info("[-] Application name : %s", new_exe)
        log.info("[-] Service : %s", service_name)

        _ = Path(new_inf).write_text(inf_data)
        wow64_disabled = False
        wow64 = HANDLE(0)
        if is_os_64bit() and sys.maxsize == 2**31 - 1:
            wow64_disabled = bool(KERNEL32.Wow64DisableWow64FsRedirection(byref(wow64)))

        os.system(f'cmd /c "rundll32 setupapi.dll, InstallHinfSection DefaultInstall 132 {new_inf}"')
        os.system(f"net start {service_name}")

        si = STARTUPINFOW()
        si.cb = sizeof(si)
        pi = PROCESS_INFORMATION()
        cr = CREATE_NEW_CONSOLE

        ldp = KERNEL32.CreateProcessW(new_exe, None, None, None, False, cr, None, os.getenv("TEMP"), byref(si), byref(pi))
        if not ldp:
            if wow64_disabled:
                KERNEL32.Wow64RevertWow64FsRedirection(wow64)
            log.error("Failed starting %s.exe", exe_name)
            return False

        config_path = os.path.join(os.getenv("TEMP"), f"{self.pid}.ini")
        cfg = Config("analysis.conf")
        with open(config_path, "w") as config:
            config.write(f"host-ip={cfg.ip}\n")
            config.write(f"host-port={cfg.port}\n")
            config.write(f"pipe={PIPE}\n")

        log.info("Sending startup information")
        hFile = KERNEL32.CreateFileW(PATH_KERNEL_DRIVER, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        if wow64_disabled:
            KERNEL32.Wow64RevertWow64FsRedirection(wow64)

        if hFile and hFile != HANDLE(-1).value:
            try:
                p = Process(pid=os.getpid())
                ppid = p.get_parent_pid()
                pid_vboxservice = 0
                pid_vboxtray = 0

                # get pid of VBoxService.exe and VBoxTray.exe
                proc_info = PROCESSENTRY32()
                proc_info.dwSize = sizeof(PROCESSENTRY32)

                snapshot = KERNEL32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                if snapshot and snapshot != HANDLE(-1).value:
                    try:
                        flag = KERNEL32.Process32First(snapshot, byref(proc_info))
                        while flag:
                            if proc_info.sz_exeFile == b"VBoxService.exe":
                                log.info("VBoxService.exe found!")
                                pid_vboxservice = proc_info.th32ProcessID
                            elif proc_info.sz_exeFile == b"VBoxTray.exe":
                                pid_vboxtray = proc_info.th32ProcessID
                                log.info("VBoxTray.exe found!")

                            flag = KERNEL32.Process32Next(snapshot, byref(proc_info))
                    finally:
                        KERNEL32.CloseHandle(snapshot)

                bytes_returned = c_ulong(0)
                msg = f"{self.pid}_{ppid}_{os.getpid()}_{pi.dwProcessId}_{pid_vboxservice}_{pid_vboxtray}\0".encode("utf-8")
                KERNEL32.DeviceIoControl(hFile, IOCTL_PID, msg, len(msg), None, 0, byref(bytes_returned), None)
                msg = f"{Path.cwd()}\0".encode("utf-8")
                KERNEL32.DeviceIoControl(hFile, IOCTL_CUCKOO_PATH, msg, len(msg), None, 0, byref(bytes_returned), None)
            finally:
                KERNEL32.CloseHandle(hFile)
        else:
            log.warning("Failed to access kernel driver")

        return True

    @staticmethod
    def duplicate_own_primary_token():
        """Return a primary token duplicated from this (analyzer) process, or None on failure.
        A sibling of the caller's token can be assigned by CreateProcessAsUserW without SeAssignPrimaryTokenPrivilege.
        """
        h_token = HANDLE()
        if not ADVAPI32.OpenProcessToken(
            KERNEL32.GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, byref(h_token)
        ):
            log.warning("OpenProcessToken failed: %s", get_error_string(KERNEL32.GetLastError()))
            return None
        h_dup = HANDLE()
        ok = ADVAPI32.DuplicateTokenEx(h_token, MAXIMUM_ALLOWED, None, SECURITY_IMPERSONATION, TOKEN_TYPE_PRIMARY, byref(h_dup))
        last_error = KERNEL32.GetLastError()
        KERNEL32.CloseHandle(h_token)
        if not ok:
            log.warning("DuplicateTokenEx failed: %s", get_error_string(last_error))
            return None
        return h_dup

    def is_elevated(self):
        """Return True/False for the process token's elevation, or None if it can't be queried."""
        h_token = HANDLE()
        if not self.h_process or not ADVAPI32.OpenProcessToken(self.h_process, TOKEN_QUERY, byref(h_token)):
            return None
        elevation = DWORD()
        returned = DWORD()
        ok = ADVAPI32.GetTokenInformation(h_token, TOKEN_ELEVATION_CLASS, byref(elevation), sizeof(elevation), byref(returned))
        KERNEL32.CloseHandle(h_token)
        return bool(elevation.value) if ok else None

    # Quoted: ctypes.Array is not subscriptable at runtime before Python 3.9 (Windows 7 guests run 3.8),
    # and an unquoted annotation is evaluated at import time, which kills the whole analyzer.
    def build_parent_attribute_list(self) -> "Tuple[LPVOID, Array[c_char], HANDLE]":
        cb_attribute_list_size = SIZE_T(0)
        ok = KERNEL32.InitializeProcThreadAttributeList(None, 1, 0, byref(cb_attribute_list_size))
        last_error = KERNEL32.GetLastError()
        if ok or last_error != ERROR_INSUFFICIENT_BUFFER or cb_attribute_list_size.value == 0:
            log.error(
                "InitializeProcThreadAttributeList(size probe) unexpected result: ok=%s last_error=%d size=%d",
                ok, last_error, cb_attribute_list_size.value
            )
            return None, None, None

        attr_buf = create_string_buffer(cb_attribute_list_size.value)
        attr_list = cast(attr_buf, LPVOID)

        if not KERNEL32.InitializeProcThreadAttributeList(attr_list, 1, 0, byref(cb_attribute_list_size)):
            log.error("InitializeProcThreadAttributeList(init)")
            return None, None, None

        hwnd = windll.user32.GetShellWindow()
        explorer_pid = DWORD()
        windll.user32.GetWindowThreadProcessId(hwnd, byref(explorer_pid))
        log.debug("Explorer parent pid: %d", explorer_pid.value)

        raw_parent = KERNEL32.OpenProcess(PROCESS_CREATE_PROCESS, False, explorer_pid)
        if not raw_parent:
            KERNEL32.DeleteProcThreadAttributeList(attr_list)
            log.error("OpenProcess")
            return None, None, None

        h_parent = HANDLE(raw_parent)
        if not KERNEL32.UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
            byref(h_parent),
            sizeof(HANDLE),
            None,
            None,
        ):
            KERNEL32.CloseHandle(h_parent)
            KERNEL32.DeleteProcThreadAttributeList(attr_list)
            log.error("UpdateProcThreadAttribute")
            return None, None, None

        return attr_list, attr_buf, h_parent

    def log_process_tree(self, process_name):
        if not process_name:
            return

        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"Get-CimInstance Win32_Process -Filter \"Name='{process_name}'\" | "
            "ForEach-Object { "
            "$parent = Get-CimInstance Win32_Process -Filter \"ProcessId=$($_.ParentProcessId)\"; "
            "[PSCustomObject]@{ "
            "ProcessId = $_.ProcessId; "
            "Name = $_.Name; "
            "ParentProcessId = $_.ParentProcessId; "
            "ParentName = $parent.Name "
            "} "
            "} | Format-Table -AutoSize",
        ]
        try:
            output = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True)
            if output.strip():
                log.info("%s process info:\n%s", process_name, output.strip())
        except subprocess.CalledProcessError as e:
            log.error("Failed to collect %s process info: %s", process_name, e.output)

    def execute(self, path, args=None, kernel_analysis=False):
        """Execute sample process.
        @param path: sample path.
        @param args: process args.
        @return: operation status.
        """
        if not os.access(path, os.X_OK):
            log.error('Unable to access file at path "%s", execution aborted', path)
            return False

        process_info = PROCESS_INFORMATION()

        arguments = f'"{path}" '
        if args:
            arguments += args

        self.path = path

        # Use the custom execution directory if provided, otherwise launch in the same location
        # where the sample resides (default %TEMP%)
        execution_directory = self.options.get(OPT_EXECUTIONDIR) or self.options.get(OPT_CURDIR) or os.getenv("TEMP")
        if execution_directory:
            execution_directory = os.path.expandvars(execution_directory)

        # Try to create the custom directories so that the execution path is deemed valid
        create_custom_folders(execution_directory)

        created = False
        # Use explorer.exe as parent (explorer_parent=0 disables). The child would inherit explorer's non-elevated
        # token, so pass a copy of ours. Never launch with the parent attribute but no explicit token.
        if str(self.options.get(OPT_EXPLORER_PARENT, "1")).strip().lower() not in ("0", "false", "no", "off"):
            h_token = self.duplicate_own_primary_token()
            if h_token:
                attr_list = None
                h_parent = None
                try:
                    attr_list, attr_buf, h_parent = self.build_parent_attribute_list()
                    if attr_list:
                        startup_info = STARTUPINFOEXW()
                        startup_info.StartupInfo.cb = sizeof(STARTUPINFOEXW)
                        startup_info.lpAttributeList = attr_list
                        # STARTF_USESHOWWINDOW
                        startup_info.StartupInfo.dwFlags = 1
                        # SW_SHOWNORMAL
                        startup_info.StartupInfo.wShowWindow = 1
                        creation_flags = CREATE_NEW_CONSOLE | EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED

                        created = ADVAPI32.CreateProcessAsUserW(
                            h_token,
                            path,
                            arguments,
                            None,
                            None,
                            False,
                            creation_flags,
                            None,
                            execution_directory,
                            byref(startup_info),
                            byref(process_info),
                        )
                        last_error = KERNEL32.GetLastError()

                        if not created:
                            log.warning(
                                'Failed to execute process from path "%s" with explorer parent (Error: %s), retrying without parent attribute',
                                path,
                                get_error_string(last_error),
                            )
                    else:
                        log.warning("Could not build explorer parent attribute list, launching without explorer parent")
                finally:
                    if h_parent:
                        KERNEL32.CloseHandle(h_parent)
                    if attr_list:
                        KERNEL32.DeleteProcThreadAttributeList(attr_list)
                    KERNEL32.CloseHandle(h_token)
            else:
                log.warning("Could not duplicate the analyzer token, launching without explorer parent")

        if not created:
            fallback_startup_info = STARTUPINFOW()
            fallback_startup_info.cb = sizeof(fallback_startup_info)
            fallback_startup_info.dwFlags = 1
            fallback_startup_info.wShowWindow = 1
            fallback_flags = CREATE_NEW_CONSOLE | CREATE_SUSPENDED
            created = KERNEL32.CreateProcessW(
                path,
                arguments,
                None,
                None,
                False,
                fallback_flags,
                None,
                execution_directory,
                byref(fallback_startup_info),
                byref(process_info),
            )

        if created:
            self.pid = process_info.dwProcessId
            self.h_process = process_info.hProcess
            self.thread_id = process_info.dwThreadId
            self.h_thread = process_info.hThread
            self.last_error = None
            self._open_failed = False
            if path and not self._cached_image_name:
                self._cached_image_name = ntpath.basename(path)
            log.info('Successfully executed process from path "%s" with arguments "%s" with pid %d', path, args or "", self.pid)
            if log.isEnabledFor(logging.DEBUG):
                log.debug("Process %d token elevated: %s", self.pid, self.is_elevated())
            # self.log_process_tree(os.path.basename(path))
            if kernel_analysis:
                return self.kernel_analyze()

            return True
        else:
            error_code = KERNEL32.GetLastError()
            self.last_error = get_error_string(error_code)
            log.error(
                'Failed to execute process from path "%s" with arguments "%s" (Error: %s)',
                path,
                args,
                self.last_error,
            )
            return False

    def resume(self):
        """Resume a suspended thread.
        @return: operation status.
        """
        if not self.h_thread:
            return False

        KERNEL32.Sleep(2000)

        if KERNEL32.ResumeThread(self.h_thread) not in (-1, 0xFFFFFFFF):
            log.info("Successfully resumed process with pid %d", self.pid)
            return True
        else:
            log.error("Failed to resume process with pid %d", self.pid)
            return False

    def ttd_stop(self):
        """Time Travel Debugging stop"""

        if not self.pid:
            return False

        if self.is_64bit():
            ttd_name = "bin\\TTD.exe"
            bit_str = "64-bit"
        else:
            ttd_name = "bin\\wow64\\TTD.exe"
            bit_str = "32-bit"

        try:
            result = subprocess.run(
                [os.path.join(Path.cwd(), ttd_name), "-accepteula", "-stop", str(self.pid)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=1,
            )
            if result.stdout:
                log.info(" ".join(result.stdout.split()))
            if result.stderr:
                log.error(" ".join(result.stderr.split()))
        except subprocess.TimeoutExpired as e:
            if e.stdout:
                log.info(" ".join(e.stdout.split()))
            if e.stderr:
                log.error(" ".join(e.stderr.split()))
        except Exception as e:
            log.error("Exception attempting TTD stop for %s process with pid %d: %s", bit_str, self.pid, e)

        log.info("Stopped TTD for %s process with pid %d", bit_str, self.pid)

        return True

    def set_terminate_event(self):
        """Sets the termination event for the process."""
        if not self.h_process:
            self.open()

        event_name = TERMINATE_EVENT + str(self.pid)
        self.terminate_event_handle = KERNEL32.OpenEventW(EVENT_MODIFY_STATE, False, event_name)
        if self.terminate_event_handle:
            # make sure process is aware of the termination
            KERNEL32.SetEvent(self.terminate_event_handle)
            log.info("Terminate event set for process %d", self.pid)
            KERNEL32.CloseHandle(self.terminate_event_handle)
        else:
            log.error("Failed to open terminate event for pid %d", self.pid)
            return

        # recreate event for monitor 'reply'
        self.terminate_event_handle = KERNEL32.CreateEventW(0, False, False, event_name)
        if not self.terminate_event_handle:
            log.error("Failed to create terminate-reply event for process %d", self.pid)
            return

        KERNEL32.WaitForSingleObject(self.terminate_event_handle, 5000)
        log.info("Termination confirmed for process %d", self.pid)
        KERNEL32.CloseHandle(self.terminate_event_handle)

        try:
            ttd = int(self.options.get("ttd", 0))
        except (ValueError, TypeError):
            ttd = 0
        if ttd:
            self.ttd_stop()

    def terminate(self):
        """Terminate process.
        @return: operation status.
        """
        if not self.h_process:
            self.open()

        if KERNEL32.TerminateProcess(self.h_process, 1):
            log.info("Successfully terminated process with pid %d", self.pid)
            return True
        else:
            log.error("Failed to terminate process with pid %d", self.pid)
            return False

    def is_64bit(self):
        """Determines if a process is 64bit.
        @return: True if 64bit, False if not
        """
        if not self.h_process:
            self.open()

        with contextlib.suppress(Exception):
            val = c_int(0)
            ret = KERNEL32.IsWow64Process(self.h_process, byref(val))
            if ret and not val.value and is_os_64bit():
                return True
        return False

    def _get_process_creation_time(self) -> int | None:
        """Return the Win32 FILETIME creation timestamp for this process, or None if unavailable."""
        creation = FILETIME()
        exit_time = FILETIME()
        kernel_time = FILETIME()
        user_time = FILETIME()

        if _is_valid_handle(self.h_process):
            try:
                if KERNEL32.GetProcessTimes(
                    self.h_process, byref(creation), byref(exit_time), byref(kernel_time), byref(user_time)
                ):
                    ts = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                    return ts or None
            except Exception:
                return None
            return None

        if self.pid:
            with self._monitor_handles_lock:
                mon = self._monitor_handles.get(int(self.pid))
                if mon and _is_valid_handle(mon[0]):
                    try:
                        if KERNEL32.GetProcessTimes(
                            mon[0], byref(creation), byref(exit_time), byref(kernel_time), byref(user_time)
                        ):
                            ts = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                            return ts or None
                    except Exception:
                        return None
        return None

    @staticmethod
    def _replace_config_file(tmp_path: str, config_path: str, max_attempts: int = 5) -> None:
        """Atomically replace config_path with bounded retry on Windows sharing violations."""
        for attempt in range(max_attempts):
            try:
                os.replace(tmp_path, config_path)
                return
            except PermissionError as err:
                winerror = getattr(err, "winerror", None)
                if (winerror is not None and winerror not in (5, 32)) or attempt + 1 >= max_attempts:
                    raise
                time.sleep(0.02 * (attempt + 1))
            except OSError as err:
                if getattr(err, "winerror", None) not in (5, 32) or attempt + 1 >= max_attempts:
                    raise
                time.sleep(0.02 * (attempt + 1))

    def write_monitor_config(self, interest=None, nosleepskip=False, count_process=True):
        pid = int(self.pid)
        config_path = os.path.join(Path.cwd(), "dll", f"{pid}.ini")
        logserver_path = f"{LOGSERVER_PREFIX}{pid}"
        interest_str = interest or ""

        # Start the logserver outside _config_lock so a stalled TCP connect()
        # cannot block release_monitor_handle() or Analyzer.process_lock.
        with self._logserver_lock:
            existing_server = LOGSERVER_POOL.get(logserver_path)
            if existing_server is None or existing_server.thread is None or not existing_server.thread.is_alive():
                LOGSERVER_POOL[logserver_path] = LogServer(self.config.ip, self.config.port, logserver_path)

        creation_time = self._get_process_creation_time()

        with self._config_lock:
            if (
                pid in self._configured_pids
                and os.path.isfile(config_path)
                and self._configured_pids[pid] == creation_time
            ):
                log.debug("Reusing existing monitor config for process %s: %s", pid, config_path)
                return False

            log.info("Monitor config for process %s: %s", pid, config_path)

            next_process_num = Process.process_num + (0 if ("tlsdump" in self.options or not count_process) else 1)
            firstproc = count_process and next_process_num == 1

            lines = [
                f"host-ip={self.config.ip}\n",
                f"host-port={self.config.port}\n",
                f"pipe={PIPE}\n",
                f"logserver={logserver_path}\n",
                f"results={PATHS['root']}\n",
                f"analyzer={Path.cwd()}\n",
                f"pythonpath={os.path.dirname(sys.executable)}\n",
                f"first-process={1 if firstproc else 0}\n",
                f"startup-time={Process.startup_time}\n",
                f"file-of-interest={interest_str}\n",
                f"shutdown-mutex={SHUTDOWN_MUTEX}\n",
                f"terminate-event={TERMINATE_EVENT}{pid}\n",
            ]

            if nosleepskip or (
                "force-sleepskip" not in self.options
                and len(interest_str) > 2
                and interest_str[:2] != "\\:"
                and next_process_num <= 2
            ):
                lines.append("force-sleepskip=0\n")

            if "norefer" not in self.options and "referrer" not in self.options:
                lines.append(f"referrer={get_referrer_url(interest_str)}\n")

            server_options = [
                "dll",
                "dll_64",
                "loader",
                "loader_64",
                "route",
                "nohuman",
                "nouia",
                "main_task_id",
                "function",
                "file",
                "free",
                "auto",
                "pre_script_args",
                "pre_script_timeout",
                "during_script_args",
                "ttd",
                OPT_EXPLORER_PARENT,
            ]

            for optname, option in self.options.items():
                if optname not in server_options:
                    lines.append(f"{optname}={option}\n")
                    log.info("Option '%s' with value '%s' sent to monitor", optname, option)

            tmp_path = f"{config_path}.{threading.get_ident()}.tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as config:
                    config.writelines(lines)
                self._replace_config_file(tmp_path, config_path)
            except Exception:
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)
                raise
            Process.process_num = next_process_num
            self._configured_pids[pid] = creation_time
            return True

    def inject(self, interest=None, nosleepskip=False, count_process=True):
        """Cuckoo DLL injection.
        @param interest: path to file of interest, handed to cuckoomon config
        @param nosleepskip: skip sleep or not
        @param count_process: increment Process.process_num and allow first-process=1
        """
        global LOGSERVER_POOL

        if not self.pid:
            return False

        thread_id = self.thread_id or 0
        if not self.is_alive():
            log.warning("The process with pid %d is not alive, injection aborted", self.pid)
            return False

        if self.is_64bit():
            ttd_name = TTD64_NAME
            bin_name = LOADER64_NAME
            dll = CAPEMON64_NAME
            bit_str = "64-bit"
            # side_dll = SIDELOADER64_NAME
        else:
            ttd_name = TTD32_NAME
            bin_name = LOADER32_NAME
            dll = CAPEMON32_NAME
            bit_str = "32-bit"
            # side_dll = SIDELOADER32_NAME

        bin_name = os.path.join(Path.cwd(), bin_name)
        dll = os.path.join(Path.cwd(), dll)

        if not os.path.exists(bin_name):
            log.warning("Invalid loader path %s for injecting DLL in process with pid %d, injection aborted", bin_name, self.pid)
            log.error("Please ensure the %s loader is in analyzer/windows/bin in order to analyze %s binaries", bit_str, bit_str)
            return False

        if not os.path.exists(dll):
            log.warning("Invalid path %s for monitor DLL to be injected in process with pid %d, injection aborted", dll, self.pid)
            return False

        try:
            ttd = int(self.options.get("ttd", 0))
        except (ValueError, TypeError):
            ttd = 0
        if ttd:
            self.options["no-iat"] = 1

        created_config = self.write_monitor_config(interest, nosleepskip, count_process=count_process)
        inject_ok = False
        try:
            path = os.path.dirname(nt_path_to_dos_path_ansi(self.get_filepath()))

            if self.detect_dll_sideloading(path) and self.has_msimg32(path):
                self.deploy_version_proxy(path)
                inject_ok = True
                return True

            log.info("%s DLL to inject is %s, loader %s", bit_str, dll, bin_name)

            try:
                ret = subprocess.run([bin_name, "inject", str(self.pid), str(thread_id), dll])

                if ret.returncode == 1:
                    log.info("Injected into %s %s", bit_str, self)
                    inject_ok = True
                elif ret.returncode == 0:
                    inject_ok = True
                else:
                    log.error("Unable to inject into %s process with pid %d, error: %d", bit_str, self.pid, ret.returncode)
            except Exception as e:
                log.error("Error running process: %s", e)
                return False
        finally:
            if not inject_ok:
                pid = int(self.pid)
                with self._monitor_handles_lock:
                    actively_monitored = pid in self._monitor_handles
                if created_config or not actively_monitored:
                    with self._config_lock:
                        self._configured_pids.pop(pid, None)

        if not inject_ok:
            return False

        if not ttd:
            return True

        try:
            result = subprocess.run(
                [
                    os.path.join(Path.cwd(), ttd_name),
                    "-accepteula",
                    "-out",
                    os.path.join(PATHS["TTD"], f"{self.pid}.run"),
                    "-attach",
                    str(self.pid),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=1,
            )
            if result.stdout:
                log.info(" ".join(result.stdout.split()))
            if result.stderr:
                log.error(" ".join(result.stderr.split()))
        except subprocess.TimeoutExpired as e:
            if e.stdout:
                log.info(" ".join(e.stdout.split()))
            if e.stderr:
                log.error(" ".join(e.stderr.split()))
        except Exception as e:
            log.error("Exception attempting TTD injection into %s process with pid %d: %s", bit_str, self.pid, e)

        return True

    def upload_memdump(self):
        """Upload process memory dump.
        @return: operation status.
        """
        if not self.pid:
            log.warning("No valid pid specified, memory dump cannot be uploaded")
            return False

        file_path = os.path.join(PATHS["memory"], f"{self.pid}.dmp")
        try:
            upload_to_host(file_path, os.path.join("memory", f"{self.pid}.dmp"), category="memory")
        except Exception as e:
            log.exception(e)
            log.error(os.path.join("memory", f"{self.pid}.dmp"))
            log.error(file_path)
        log.info("Memory dump of process %d uploaded", self.pid)

        return True

    def __str__(self):
        """Get a string representation of this process."""
        image_name = self.get_image_name() or "???"
        return f"<{self.__class__.__name__} {self.pid} {image_name}>"

    def has_msimg32(self, directory_path: str) -> bool:
        """Check if msimg32.dll exists in directory"""
        try:
            return any(f.name.lower() == "msimg32.dll" for f in Path(directory_path).glob("*") if f.is_file())
        except (OSError, PermissionError):
            return False

    def deploy_version_proxy(self, directory_path: str):
        """Deploy version.dll proxy loader"""
        if self.is_64bit():
            dll = CAPEMON64_NAME
            side_dll = SIDELOADER64_NAME
            bit_str = "64-bit"
        else:
            dll = CAPEMON32_NAME
            side_dll = SIDELOADER32_NAME
            bit_str = "32-bit"

        dll = os.path.join(Path.cwd(), dll)

        if not os.path.exists(dll):
            log.warning("invalid path %s for monitor DLL to be sideloaded in %s, sideloading aborted", dll, self)
            return

        try:
            copy(dll, os.path.join(directory_path, "capemon.dll"))
            copy(side_dll, os.path.join(directory_path, "version.dll"))
            copy(os.path.join(Path.cwd(), "dll", f"{self.pid}.ini"), os.path.join(directory_path, "config.ini"))
        except OSError as e:
            log.error("Failed to copy DLL: %s", e)
            return
        log.info("%s DLL to sideload is %s, sideloader %s", bit_str, os.path.join(directory_path, "capemon.dll"), os.path.join(directory_path, "version.dll"))
        return
