# Copyright (C) 2010-2015 Cuckoo Foundation, Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
# TODO
#  https://github.com/cuckoosandbox/cuckoo/blob/ad5bf8939fb4b86d03c4d96014b174b8b56885e3/cuckoo/core/plugins.py#L29

import hashlib
import importlib
import inspect
import logging
import ntpath
import os
import pkgutil
import re
import socket
import struct
import subprocess
import sys
import timeit
import traceback
from contextlib import contextmanager, suppress
from ctypes import byref, c_buffer, c_int, c_void_p, sizeof, wintypes
from pathlib import Path
from shutil import copy
from threading import Lock, Thread
from typing import Union
from urllib.parse import urlencode
from urllib.request import urlopen

from lib.api.process import Process, pid_from_service_name
from lib.common.abstracts import Auxiliary, Package, is_option_enabled
from lib.common.constants import (
    CAPEMON32_NAME,
    CAPEMON64_NAME,
    LOADER32_NAME,
    LOADER64_NAME,
    LOGSERVER_PREFIX,
    OPT_CURDIR,
    OPT_EXECUTIONDIR,
    OPT_FREE,
    OPT_KERNEL_ANALYSIS,
    PATHS,
    PIPE,
    SHUTDOWN_MUTEX,
    TERMINATE_EVENT,
)
from lib.common.defines import (
    EVENT_MODIFY_STATE,
    KERNEL32,
    MAX_PATH,
    PROCESS_QUERY_LIMITED_INFORMATION,
    PSAPI,
    SHELL32,
    STILL_ACTIVE,
    USER32,
)
from lib.common.errors import format_ntstatus

KERNEL32.OpenProcess.restype = c_void_p
KERNEL32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
KERNEL32.CreateMutexW.restype = c_void_p
USER32.GetShellWindow.restype = c_void_p
USER32.GetWindowThreadProcessId.argtypes = [c_void_p, c_void_p]
USER32.GetWindowThreadProcessId.restype = wintypes.DWORD
KERNEL32.OpenThread.restype = c_void_p
KERNEL32.CreateToolhelp32Snapshot.restype = c_void_p
KERNEL32.CreateFileW.restype = c_void_p
KERNEL32.CreateEventW.restype = c_void_p
KERNEL32.OpenEventW.restype = c_void_p
KERNEL32.GetCurrentProcess.restype = c_void_p
KERNEL32.CloseHandle.argtypes = [c_void_p]
KERNEL32.CloseHandle.restype = wintypes.BOOL
PSAPI.EnumProcesses.argtypes = [c_void_p, wintypes.DWORD, c_void_p]
PSAPI.EnumProcesses.restype = wintypes.BOOL
PSAPI.GetProcessImageFileNameA.argtypes = [c_void_p, c_void_p, wintypes.DWORD]
PSAPI.GetProcessImageFileNameA.restype = wintypes.DWORD

from lib.common.exceptions import CuckooError, CuckooPackageError
from lib.common.hashing import hash_file
from lib.common.results import upload_to_host
from lib.core.config import Config
from lib.core.packages import choose_package
from lib.core.pipe import PipeDispatcher, PipeForwarder, PipeServer, disconnect_pipes
from lib.core.privileges import grant_debug_privilege
from lib.core.startup import create_folders, disconnect_logger, init_logging, set_clock
from modules import auxiliary

log = logging.getLogger()

BUFSIZE = 512
FILES_LIST_LOCK = Lock()
FILES_LIST = []
DUMPED_LIST = []
CAPE_DUMPED_LIST = []
PROC_DUMPED_LIST = []
UPLOADPATH_LIST = []
PROCESS_LIST = []
INJECT_LIST = []
PROTECTED_PATH_LIST = []
AUX_ENABLED = []
MONITOR_DLL = None
MONITOR_DLL_64 = None
LOADER32 = None
LOADER64 = None
ANALYSIS_TIMED_OUT = False
INTERACTIVE_MODE = False

PID = os.getpid()
PPID = Process(pid=PID).get_parent_pid()
HIDE_PIDS = None

# Windows UI Automation / MSAA cross-bitness COM surrogates
# (UIAutomationCore.dll and oleacc.dll). Activated by DcomLaunch whenever the
# analyzer's human auxiliary queries a window of the opposite bitness
# (32-bit analyzer -> 64-bit window or vice versa).
UIA_SURROGATE_APPIDS = frozenset(
    {
        "{49f171dd-b51a-40d3-9a6c-52d674cc729d}",  # UIAutomationCrossBitnessHook64 (UIAutomationCore.dll)
        "{60a90a2f-858d-42af-8929-82be9d99e8a1}",  # UIAutomationCrossBitnessHook32 (UIAutomationCore.dll)
        "{53362c64-a296-4f2d-a2f8-fd984d08340b}",  # RemoteProxyFactory64 (oleacc.dll)
        "{53362c32-a296-4f2d-a2f8-fd984d08340b}",  # RemoteProxyFactory32 (oleacc.dll)
    }
)
_DLLHOST_PROCESSID_RE = re.compile(r"(?:^|\s)[/-]processid:(\{[0-9a-f-]{36}\})(?:\s|$)", re.IGNORECASE)


def is_windows_dllhost_path(filepath):
    """Return True if filepath points to System32 or SysWOW64 dllhost.exe."""
    if isinstance(filepath, bytes):
        filepath = filepath.decode("utf-8", errors="ignore")
    if not isinstance(filepath, str) or not filepath:
        return False

    norm = filepath.replace("/", "\\").lower()
    if norm.startswith(("\\\\?\\", "\\??\\")):
        norm = norm[4:]
    if ntpath.basename(norm) != "dllhost.exe":
        return False

    system_root = os.environ.get("SystemRoot", "C:\\Windows").replace("/", "\\")
    _, win_rel = ntpath.splitdrive(system_root)
    win_rel = win_rel.strip("\\").lower() or "windows"
    rel_pattern = rf"{re.escape(win_rel)}\\(?:system32|syswow64)\\dllhost\.exe"
    return bool(re.fullmatch(rf"(?:[a-z]:|\\device\\[^\\]+)\\{rel_pattern}", norm))


def is_uia_surrogate_command_line(cmdline):
    """Return True if cmdline invokes one of Windows' UIA/MSAA cross-bitness surrogates."""
    if not isinstance(cmdline, str) or not cmdline:
        return False
    match = _DLLHOST_PROCESSID_RE.search(cmdline)
    if not match:
        return False
    if match.group(1).lower() not in UIA_SURROGATE_APPIDS:
        return False
    return not cmdline[match.end() :].strip()


def is_uia_surrogate_process(proc, filepath, analyzer=None):
    """Return True if proc is a DcomLaunch-spawned UIA/MSAA cross-bitness dllhost surrogate."""
    if not is_windows_dllhost_path(filepath):
        return False
    cmdline = proc.get_command_line()
    if not is_uia_surrogate_command_line(cmdline):
        return False
    dcom_pid = analyzer.get_dcomlaunch_pid() if analyzer is not None else None
    if not isinstance(dcom_pid, int) or dcom_pid <= 0:
        return False
    return proc.get_parent_pid() == dcom_pid


def get_explorer_pid():
    explorer_pid = c_int(0)
    USER32.GetWindowThreadProcessId(USER32.GetShellWindow(), byref(explorer_pid))
    return explorer_pid.value


def pids_from_image_names(suffixlist):
    """Get PIDs for processes whose image name ends with one of the given suffixes.

    Matches are not sensitive to casing; both the suffixes and process
    image names are normalized prior to comparison.
    """
    retpids = []
    arr = wintypes.DWORD * 10000  # arbitrary - is this enough?
    lpid_process_ptr = arr()
    num_bytes = wintypes.DWORD()
    image_name = c_buffer(MAX_PATH)
    ok = PSAPI.EnumProcesses(byref(lpid_process_ptr), sizeof(lpid_process_ptr), byref(num_bytes))
    if not ok:
        log.debug("psapi.EnumProcesses failed")
        return retpids

    suffixlist = tuple(x.lower() for x in suffixlist)
    num_processes = int(num_bytes.value / sizeof(wintypes.DWORD))
    pids = lpid_process_ptr[:num_processes]

    for pid in pids:
        h_process = KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h_process:
            # log.debug("kernel32.OpenProcess failed for pid: %d", pid)
            continue
        n = PSAPI.GetProcessImageFileNameA(h_process, image_name, MAX_PATH)
        KERNEL32.CloseHandle(h_process)
        if not n:
            # log.debug("psapi.GetProcessImageFileNameA failed for pid: %d", pid)
            continue
        image_name_pystr = image_name.value.decode(errors="replace").lower()
        # e.g., image name: "\device\harddiskvolume4\windows\system32\services.exe"
        if image_name_pystr.endswith(suffixlist):
            retpids.append(pid)
    return retpids


def _normalized_protected_path(path: Union[str, bytes]) -> bytes:
    if isinstance(path, str):
        path = path.encode()
    # Indexing bytes yields an int, so `path[-1] != b"\\"` was always true and
    # a directory that already ended in a separator got a second one appended -
    # after which in_protected_path() could never match anything below it.
    if os.path.isdir(path) and path[-1:] != b"\\":
        path += b"\\"
    return path.lower()


def in_protected_path(path: Union[str, bytes]) -> bool:
    """Checks if a path is protected."""
    if not path or not isinstance(path, (str, bytes)):
        return False
    path = _normalized_protected_path(path)
    for protected_path in PROTECTED_PATH_LIST:
        # protected_path is a list of bytes. The last one in the list is protected_path[-1:]
        if protected_path[-1:] == b"\\" and path.startswith(protected_path):
            return True
        if protected_path == path:
            return True
    return False


def add_protected_path(name: Union[str, bytes]):
    """Adds a pathname to the protected list"""
    PROTECTED_PATH_LIST.append(_normalized_protected_path(name))


def add_pid_to_aux_modules(pid):
    for aux in AUX_ENABLED:
        try:
            aux.add_pid(pid)
        except Exception:
            continue


def del_pid_from_aux_modules(pid):
    for aux in AUX_ENABLED:
        try:
            aux.del_pid(pid)
        except Exception:
            continue


def upload_files(folder):
    """Create a copy of the given file path."""
    log_folder = f"{PATHS['root']}\\{folder}"
    try:
        if os.path.exists(log_folder):
            log.info('Uploading files at path "%s"', log_folder)
        else:
            log.warning('Folder at path "%s" does not exist, skipping', log_folder)
            return
    except IOError as e:
        log.warning('Unable to access folder at path "%s": %s', log_folder, e)
        return

    for root, _, files in os.walk(log_folder):
        for file in files:
            file_path = os.path.join(root, file)
            upload_path = os.path.join(folder, file)
            try:
                upload_to_host(file_path, upload_path, category=folder)
            except (IOError, socket.error) as e:
                log.error('Unable to upload file at path "%s": %s', file_path, e)


class Analyzer:
    """CAPE Windows Analyzer.

    This class handles the initialization and execution of the analysis
    procedure, including handling of the pipe server, the auxiliary modules and
    the analysis packages.
    """

    PIPE_SERVER_COUNT = 4

    def __init__(self):
        self.config = None
        self.target = None
        self.do_run = True
        self.time_counter = 0

        self.command_pipe = None
        self.default_dll = None
        self.process_lock = Lock()
        self.service_lock = Lock()
        self.files_list_lock = Lock()
        self._pid_inject_locks_guard = Lock()
        self._pid_inject_locks = {}
        self.pid = os.getpid()
        self.pid_check = False
        self.ppid = Process(pid=self.pid).get_parent_pid()
        self.files = Files()
        self.options = {}
        self.process_list = ProcessList()

        # analysis package class
        self.package = None
        # analysis package name
        self.package_name = None

        self.CRITICAL_PROCESS_LIST = []
        self.SERVICES_PID = None
        self.DCOMLAUNCH_PID = None
        self.MONITORED_SERVICES = False
        self.MONITORED_WMI = False
        self.MONITORED_DCOM = False
        self.MONITORED_TASKSCHED = False
        self.MONITORED_BITS = False
        self.LASTINJECT_TIME = None
        self.NUM_INJECTED = 0

    def prepare(self):
        """Prepare env for analysis."""
        global MONITOR_DLL, MONITOR_DLL_64, HIDE_PIDS

        # Get SeDebugPrivilege for the Python process. It will be needed in
        # order to perform the injections.
        grant_debug_privilege()
        # grant_privilege("SeLoadDriverPrivilege")

        # Create the folders used for storing the results.
        create_folders()

        add_protected_path(Path.cwd().__bytes__())
        add_protected_path(PATHS["root"].encode())

        # Initialize logging.
        init_logging()

        # Parse the analysis configuration file generated by the agent.
        self.config = Config(cfg="analysis.conf")
        self.options = self.config.get_options()

        # Resolve the paths first in case some other part of the code needs those (fullpath) parameters.
        for option_name in (OPT_CURDIR, OPT_EXECUTIONDIR):
            if option_name in self.options:
                self.options[option_name] = os.path.expandvars(self.options[option_name])

        # Set the default DLL to be used for this analysis.
        self.default_dll = self.options.get("dll")

        self.config.pipe = PIPE
        self.config.logpipe = LOGSERVER_PREFIX
        # Set virtual machine clock.
        set_clock(self.config.clock, self.config.timeout)

        # Set the DLL to be used by the PipeHandler.
        MONITOR_DLL = self.options.get("dll")
        MONITOR_DLL_64 = self.options.get("dll_64")

        # get PID for services.exe for monitoring services
        svcpid = pids_from_image_names(["services.exe"])
        if svcpid:
            if len(svcpid) > 1:
                log.debug("found %d services.exe processes", len(svcpid))
            self.SERVICES_PID = svcpid[0]
            self.config.services_pid = svcpid[0]
            self.CRITICAL_PROCESS_LIST.append(int(svcpid[0]))

        HIDE_PIDS = set(pids_from_image_names(self.files.PROTECTED_NAMES))

        # Initialize and start the Pipe Servers. This is going to be used for
        # communicating with the injected and monitored processes.

        self.command_pipe = PipeServer(PipeDispatcher, self.config.pipe, message=True, dispatcher=CommandPipeHandler(self))
        self.command_pipe.daemon = True
        self.command_pipe.start()

        # Initialize and start the Log Pipe Server - the log pipe server will
        # open up a pipe that monitored processes will use to send logs to
        # before they head off to the host machine.
        destination = self.config.ip, self.config.port
        self.log_pipe_server = PipeServer(PipeForwarder, self.config.logpipe, destination=destination)

        # We update the target according to its category. If it's a file, then
        # we store the path.
        if self.config.category == "file":
            self.target = os.path.join(os.environ["TEMP"] + os.sep, str(self.config.file_name))
        # If it's a URL, well.. we store the URL.
        else:
            self.target = self.config.target

    def stop(self):
        """Allow an auxiliary module to stop the analysis."""
        self.do_run = False

    def complete(self):
        """End analysis."""
        # Dump all the notified files.
        self.files.dump_files()

        # Copy the debugger log.
        upload_files("debugger")

        # TLS secrets (if any)
        upload_files("tlsdump")

        # Stop the Pipe Servers.
        if hasattr(self, "command_pipe"):
            self.command_pipe.stop()
        else:
            log.error("Analyzer object has no attribute 'command_pipe'")
        self.log_pipe_server.stop()

        # Cleanly close remaining connections
        disconnect_pipes()
        disconnect_logger()

        # Report missed injections
        with self.process_lock:
            pending_injects = list(INJECT_LIST)
        for pid in pending_injects:
            log.warning("Monitor injection attempted but failed for process %d", pid)

        log.info("Analysis completed")

    def handle_reboot(self):
        """Handle system reboot request."""
        # We need to persist the analyzer so it runs again after reboot.
        # We will use the RunOnce registry key.

        # 1. Determine paths
        python_path = sys.executable
        analyzer_path = os.path.abspath(sys.argv[0])
        working_dir = os.getcwd()

        # 2. Formulate command
        # We use cmd.exe to ensure the working directory is correct.
        # cmd /c "cd /d <cwd> && <python> <analyzer>"
        command = 'cmd /c "cd /d "{}" && "{}" "{}"'.format(working_dir, python_path, analyzer_path)

        # 3. Write to Registry
        from lib.common.registry import set_regkey_full
        from lib.common.rand import random_string

        # Randomize the key name to avoid detection
        key_name = random_string(8)

        # Determine root key based on privileges
        if SHELL32.IsUserAnAdmin():
            key_path = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\{}".format(key_name)
        else:
            key_path = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\{}".format(key_name)

        log.info("Setting reboot persistence: %s -> %s", key_path, command)
        try:
            set_regkey_full(key_path, "REG_SZ", command)
        except Exception as e:
            log.error("Failed to set persistence key: %s", e)
            return

        # 4. Initiate Reboot
        log.info("Initiating system reboot")
        # Using shutdown command is robust
        subprocess.run(["shutdown", "/r", "/t", "0", "/f"], check=False)

        # Stop the analysis loop so we don't interfere while shutting down
        self.do_run = False

    def get_completion_key(self):
        return getattr(self.config, "completion_key", "")

    @contextmanager
    def pid_inject_lock(self, pid: int):
        """Serialize injection attempts for a single PID without leaking lock entries."""
        pid = int(pid)
        with self._pid_inject_locks_guard:
            entry = self._pid_inject_locks.get(pid)
            if entry is None:
                entry = [Lock(), 0]
                self._pid_inject_locks[pid] = entry
            entry[1] += 1
            lock = entry[0]
        lock.acquire()
        try:
            yield
        finally:
            lock.release()
            with self._pid_inject_locks_guard:
                entry[1] -= 1
                if entry[1] == 0 and self._pid_inject_locks.get(pid) is entry:
                    del self._pid_inject_locks[pid]

    def get_dcomlaunch_pid(self):
        """Return and cache the PID of the DcomLaunch service host."""
        if self.DCOMLAUNCH_PID is None:
            try:
                dcom_pid = pid_from_service_name("DcomLaunch")
            except Exception as e:
                log.debug("Failed to query DcomLaunch PID: %s", e)
                return None
            if isinstance(dcom_pid, int) and dcom_pid > 0:
                self.DCOMLAUNCH_PID = dcom_pid
        return self.DCOMLAUNCH_PID

    def choose_package(self):
        # If no analysis package was specified at submission, we try to select one automatically.
        if not self.config.package:
            log.debug("no analysis package configured, picking one for you")

            # If the analysis target is a file, we choose the package according to the file format.
            if self.config.category == "file":
                package = choose_package(self.config.file_type, self.config.file_name, self.config.exports, self.target)
            # If it's a URL, we'll just use the default Internet Explorer package.
            else:
                package = "ie"

            # If we weren't able to automatically determine the proper package, we need to abort the analysis.
            if not package:
                raise CuckooError(f"no analysis package was found for file type: {self.config.file_type}")

            # Otherwise just select the specified package.
            log.info('analysis package selected: "%s"', package)

        else:
            package = self.config.package
            log.info('analysis package specified: "%s"', package)

        # Generate the package path.
        package_name = f"modules.packages.{package}"
        # Try to import the analysis package.
        try:
            log.debug('importing analysis package module: "%s"...', package_name)
            pkg_module = importlib.import_module(package_name)
            log.debug('imported analysis package "%s"', package)
        except ImportError as e:
            raise CuckooError(f'unable to import package "{self.package_name}", does not exist') from e
        except Exception as e:
            raise CuckooError(f'Unable to import package "{self.package_name}", does not exist') from e

        # get the members inside the module
        members = inspect.getmembers(pkg_module)
        # now just the classes
        member_classes = [m[1] for m in members if inspect.isclass(m[1])]
        # now find the Package subclass
        pkg_classes = [c for c in member_classes if issubclass(c, Package) and c != Package]

        num_pkg_classes = len(pkg_classes)
        if num_pkg_classes != 1:
            raise CuckooError(f"expected a single Package subclass in {self.package_name}, got {num_pkg_classes}")

        # Initialize the single analysis package class
        log.debug('initializing analysis package "%s"...', package)
        package_class = pkg_classes[0](self.options, self.config)
        return package_name, package_class

    def _register_package_critical_pids(self, critical_pids):
        """Register long-lived critical service PIDs pre-injected by a package."""
        if not critical_pids:
            return
        with self.process_lock:
            for cpid in critical_pids:
                cpid_int = int(cpid)
                if cpid_int not in self.CRITICAL_PROCESS_LIST:
                    self.CRITICAL_PROCESS_LIST.append(cpid_int)
                self.process_list.demote_to_notrack(cpid_int)
                # Ensure a monitor handle is held so Windows cannot recycle the PID
                # if the service stops while it remains in pids_notrack / CRITICAL_PROCESS_LIST.
                Process.retain_pid_monitor_handle(cpid_int)

    def run(self):
        """Run analysis.
        @return: operation status.
        """
        global MONITOR_DLL, MONITOR_DLL_64, LOADER32, LOADER64, ANALYSIS_TIMED_OUT, INTERACTIVE_MODE

        log.debug("Starting analyzer from: %s", Path.cwd())
        log.debug("Storing results at: %s", PATHS["root"])
        log.debug("Pipe server name: %s", PIPE)
        log.debug("Python path: %s", os.path.dirname(sys.executable))

        if SHELL32.IsUserAnAdmin():
            log.info("analysis running as an admin")
        else:
            log.info("analysis running as a normal user")

        self.package_name, self.package = self.choose_package()

        # Move the sample to the current working directory as provided by the
        # task - one is able to override the starting path of the sample.
        # E.g., for some samples it might be useful to run from %APPDATA%
        # instead of %TEMP%.
        if self.config.category == "file":
            self.target = self.package.move_curdir(self.target)
        log.debug("New location of moved file: %s", self.target)

        # Set the DLL/loader to that specified by package
        for key in ("dll", "dll_64", "loader", "loader_64"):
            if (value := self.package.options.get(key)) is not None:
                log.info("Analyzer: %s set to %s from package %s", key, value, self.package_name)
                if key == "dll":
                    MONITOR_DLL = value
                elif key == "dll_64":
                    MONITOR_DLL_64 = value
                elif key == "loader":
                    LOADER32 = value
                elif key == "loader_64":
                    LOADER64 = value
            else:
                log.info("Analyzer: Package %s does not specify a %s option", self.package_name, key)

        # randomize monitor DLL and loader executable names
        for source_name, dest_name, default_name, source_dir in [
            (MONITOR_DLL, CAPEMON32_NAME, "capemon.dll", "dll"),
            (MONITOR_DLL_64, CAPEMON64_NAME, "capemon_x64.dll", "dll"),
            (LOADER32, LOADER32_NAME, "loader.exe", "bin"),
            (LOADER64, LOADER64_NAME, "loader_x64.exe", "bin"),
        ]:
            if source_name is not None:
                if os.path.basename(source_name) != source_name:
                    log.warning("Path traversal attempt detected in source_name: '%s'", source_name)
                    return
                source_path = os.path.join(source_dir, source_name)
            else:
                source_path = os.path.join(source_dir, default_name)
            log.info("Analyzer: %s sha256 %s (staged as %s)", os.path.basename(source_path), hash_file(hashlib.sha256, source_path), dest_name)
            copy(source_path, dest_name)

        si = subprocess.STARTUPINFO()
        # STARTF_USESHOWWINDOW
        si.dwFlags = 1
        # SW_HIDE
        si.wShowWindow = 0

        # Force update of Windows certificates offline if update file exist
        # To generate offline certs dump file run: CertUtil -generateSSTFromWU dump.sst
        if os.path.exists("data\\dump.sst"):
            try:
                _ = subprocess.check_output(
                    ["certutil", "-addstore", "-enterprise", "Root", "data\\dump.sst"], text=True, startupinfo=si
                )
            except Exception as e:
                log.error("Can't update certificates: %s", str(e))

        # Initialize Auxiliary modules
        Auxiliary()
        prefix = f"{auxiliary.__name__}."
        windows_modules = ("human", "screenshots", "sysmon")

        for _, name, _ in pkgutil.iter_modules(auxiliary.__path__, prefix):
            try:
                mod_name = name.split(".")[-1]
                if mod_name in windows_modules:
                    mod_name += "_windows"
                if hasattr(self.config, mod_name) and getattr(self.config, mod_name, False):
                    __import__(name, globals(), locals(), ["dummy"])
                    log.debug('Imported auxiliary module "%s"', name)
            except ImportError as e:
                log.warning('Unable to import the auxiliary module "%s": %s', name, e)

        def configure_aux_from_data(instance):
            # Do auxiliary module configuration stored in 'data/auxiliary/<package_name>'
            _class = type(instance)
            try:
                log.debug("attempting to configure '%s' from data", _class.__name__)
                instance.configure_from_data()
            except ModuleNotFoundError:
                # let it go, not every module is configurable from data
                log.debug("module %s does not support data configuration, ignoring", _class.__name__)
            except ImportError as iexc:
                # let it go but emit a warning; assume a dependency is missing
                log.warning("configuration error for module %s: %s", _class.__name__, iexc)
            except Exception as exc:
                log.error("error configuring module %s: %s", _class.__name__, exc)

        # Walk through the available auxiliary modules.
        aux_modules = []

        def get_all_subclasses(cls):
            all_subclasses = []
            for subclass in cls.__subclasses__():
                all_subclasses.append(subclass)
                all_subclasses.extend(get_all_subclasses(subclass))
            return all_subclasses

        for module in sorted(get_all_subclasses(Auxiliary), key=lambda x: x.start_priority, reverse=True):
            try:
                # this is not a real module, ignore it
                if module.__name__ == "ETWAuxiliaryWrapper":
                    continue

                aux = module(self.options, self.config)
                log.debug('Initialized auxiliary module "%s"', module.__name__)
                aux_modules.append(aux)
                configure_aux_from_data(aux)
                log.debug('Trying to start auxiliary module "%s"...', module.__module__)
                if isinstance(aux, Thread):
                    Thread.start(aux)
                else:
                    aux.start()
            except (NotImplementedError, AttributeError) as e:
                log.warning("Auxiliary module %s was not implemented: %s", module.__name__, e)
            except Exception as e:
                log.warning("Cannot execute auxiliary module %s: %s", module.__module__, e)
            else:
                log.debug("Started auxiliary module %s", module.__module__)
                AUX_ENABLED.append(aux)

        """
        # Inform zer0m0n of the ResultServer address.
        zer0m0n.resultserver(self.config.ip, self.config.port)

        # Forward the command pipe and logpipe names on to zer0m0n.
        zer0m0n.cmdpipe(self.config.pipe)
        zer0m0n.channel(self.config.logpipe)

        # Hide the Cuckoo Analyzer & Cuckoo Agent.
        zer0m0n.hidepid(self.pid)
        zer0m0n.hidepid(self.ppid)

        # Initialize zer0m0n with our compiled Yara rules.
        zer0m0n.yarald("bin/rules.yarac")

        # Propagate the requested dump interval, if set.
        zer0m0n.dumpint(int(self.options.get("dumpint", 0)))
        """

        if self.options.get("interactive", False):
            INTERACTIVE_MODE = True
            log.info("Interactive mode enabled - injecting into explorer shell")
            if self.config.category == "file" and self.options.get("manual", False):
                with suppress(Exception):
                    dest_path = os.path.join(os.environ["HOMEPATH"], "Desktop", os.path.basename(self.config.file_name))
                    copy(self.target, dest_path)
            # If it's an URL, we'll just use the default Internet Explorer package.
            explorer_pid = get_explorer_pid()
            if explorer_pid:
                explorer = Process(options=self.options, config=self.config, pid=explorer_pid)
                filepath = explorer.get_filepath()
                explorer.inject(interest=filepath, nosleepskip=True)
                self.LASTINJECT_TIME = timeit.default_timer()
                explorer.close()
                KERNEL32.Sleep(2000)
        else:
            INTERACTIVE_MODE = False

        # log.info("Stopping WMI Service")
        subprocess.call(["net", "stop", "winmgmt", "/y"], startupinfo=si)
        # log.info("Stopped WMI Service")
        subprocess.call("sc config winmgmt type= own", startupinfo=si)

        log.info("Restarting WMI Service")
        subprocess.call("net start winmgmt", startupinfo=si)
        # log.info("Started WMI Service")

        # Do any analysis package configuration
        try:
            self.package.configure(self.target)
        except NotImplementedError:
            # let it go, not every package is configurable
            log.debug("package %s does not support configure, ignoring", self.package_name)
        except Exception as e:
            raise CuckooPackageError("error configuring package %s: %s", self.package_name, e) from e

        # Do any package configuration stored in "data/packages/<self.package_name>"
        try:
            self.package.configure_from_data(self.target)
        except ModuleNotFoundError:
            # let it go, not every package is configurable from data
            log.debug("package %s does not support data configuration, ignoring", self.package_name)
        except ImportError as ie:
            # let it go but emit a warning; assume a dependency is missing
            log.warning("configuration error for package %s: %s", self.package_name, ie)
        except Exception as e:
            raise CuckooPackageError("error configuring package %s: %s", self.package_name, e) from e

        if self.options.get("manual", False):
            self.pid_check = True
        else:
            # Start analysis package. If for any reason, the execution of the
            # analysis package fails, we have to abort the analysis.
            pids = None
            try:
                pids = self.package.start(self.target)
            except NotImplementedError as e:
                raise CuckooError(f'The package "{self.package_name}" doesn\'t contain a start function') from e
            except CuckooPackageError as e:
                if not self.config.enforce_timeout:
                    raise CuckooError(f'The package "{self.package_name}" start function raised an error: {e}') from e
                log.warning(
                    'The package "%s" start function raised an error (continuing due to enforce_timeout): %s',
                    self.package_name,
                    e,
                )
            except Exception as e:
                if not self.config.enforce_timeout:
                    raise CuckooError(
                        f'The package "{self.package_name}" start function encountered an unhandled exception: {e}'
                    ) from e
                log.warning(
                    'The package "%s" start function encountered an unhandled exception (continuing due to enforce_timeout): %s',
                    self.package_name,
                    e,
                )

            # Register any long-lived critical service PIDs pre-injected by the package
            # (e.g. msiserver) so they do not hold analysis_loop open or get terminated.
            self._register_package_critical_pids(getattr(self.package, "critical_pids", None))

            # If the analysis package returned a list of process IDs, we add them
            # to the list of monitored processes and enable the process monitor.
            if pids:
                self.process_list.add_pids(pids)
                self.pid_check = True

            # If the package didn't return any process ID (for example in the case
            # where the package isn't enabling any behavioral analysis), we don't
            # enable the process monitor.
            else:
                log.info("No process IDs returned by the package, running for the full timeout")

        # Check in the options if the user toggled the timeout enforce. If so,
        # we need to override pid_check and disable process monitor.
        if self.config.enforce_timeout:
            log.info("Enabled timeout enforce, running for the full timeout")
            self.pid_check = False

        # next phase; go to the analysis loop
        try:
            self.analysis_loop(aux_modules)
        finally:
            Process.clear_monitor_handles()

        return True

    def analysis_loop(self, aux_modules):
        global ANALYSIS_TIMED_OUT
        time_start = timeit.default_timer()
        kernel_analysis = is_option_enabled(self.options, "kernel_analysis")

        emptytime = None
        complete_folder = hashlib.md5(f"cape-{self.config.id}".encode()).hexdigest()
        complete_analysis_patterns = [os.path.join(os.environ["TMP"], complete_folder)]
        if "SystemRoot" in os.environ:
            complete_analysis_patterns.append(os.path.join(os.environ["SystemRoot"], "Temp", complete_folder))

        while self.do_run:
            self.time_counter = timeit.default_timer() - time_start
            if self.time_counter >= int(self.config.timeout):
                log.info("Analysis timeout hit, terminating analysis")
                ANALYSIS_TIMED_OUT = True
                break

            if any(os.path.isdir(p) for p in complete_analysis_patterns):
                log.info("Analysis termination requested by user")
                ANALYSIS_TIMED_OUT = True
                break

            if ANALYSIS_TIMED_OUT:
                break

            # If the process lock is locked, it means that something is
            # operating on the list of monitored processes. Therefore we
            # cannot proceed with the checks until the lock is released.
            if self.process_lock.locked():
                log.info("Process lock is locked")
                KERNEL32.Sleep(1000)
                continue

            try:
                # If the process monitor is enabled we start checking whether
                # the monitored processes are still alive.
                if self.pid_check:
                    # We also track the PIDs provided by zer0m0n.
                    # self.process_list.add_pids(zer0m0n.getpids())
                    if not kernel_analysis:
                        # Iterate a copy: remove_pid() below mutates this list,
                        # and so do the pipe handler threads. Walking the live
                        # list makes the iterator skip the entry after every
                        # removal, which delays both the memory dump and the
                        # "process list is empty" check by a loop iteration
                        # each - one second apiece.
                        for pid in self.process_list.pids[:]:
                            proc = Process(pid=pid)
                            proc_exit_code = proc.exit_code()
                            if proc_exit_code != STILL_ACTIVE:
                                if self.options.get("procmemdump", False):
                                    try:
                                        self.files.dump_file(
                                            os.path.join(PATHS["memory"], f"{pid}.dmp"),
                                            pids=[str(pid)],
                                            category="memory",
                                        )
                                    except Exception as e:
                                        log.exception(e)
                                if proc_exit_code is not None and proc_exit_code >= 0xC0000000:
                                    ntstatus_name = format_ntstatus(proc_exit_code)
                                    if ntstatus_name:
                                        log.warning(
                                            "Process with pid %s (%s) appears to have terminated with exit code 0x%08x (%s)",
                                            pid,
                                            proc.get_image_name() or "???",
                                            proc_exit_code,
                                            ntstatus_name,
                                        )
                                    else:
                                        log.warning(
                                            "Process with pid %s (%s) appears to have terminated with exit code 0x%08x",
                                            pid,
                                            proc.get_image_name() or "???",
                                            proc_exit_code,
                                        )
                                elif proc_exit_code is not None:
                                    log.info("Process with pid %s appears to have terminated (exit code 0x%x)", pid, proc_exit_code)
                                else:
                                    log.info("Process with pid %s appears to have terminated", pid)
                                with self.process_lock:
                                    if pid in self.process_list.pids:
                                        self.process_list.remove_pid(pid)

                        # If none of the monitored processes are still alive, we
                        # can terminate the analysis.
                        if not self.process_list.pids and (
                            not self.LASTINJECT_TIME or (timeit.default_timer() >= (self.LASTINJECT_TIME + 15))  # Add 15 seconds
                        ):
                            if emptytime and (timeit.default_timer() >= (emptytime + 5)):  # Add 5 seconds
                                if INTERACTIVE_MODE:
                                    continue
                                else:
                                    log.info("Process list is empty, terminating analysis")
                                    break
                            elif not emptytime:
                                emptytime = timeit.default_timer()
                        else:
                            emptytime = None

                    # Update the list of monitored processes available to the
                    # analysis package. It could be used for internal
                    # operations within the module.
                    self.package.set_pids(self.process_list.pids)

                try:
                    # The analysis packages are provided with a function that
                    # is executed at every loop's iteration. If such function
                    # returns False, it means that it requested the analysis
                    # to be terminate.
                    if not self.package.check():
                        log.info("The analysis package requested the termination of the analysis")
                        break

                # If the check() function of the package raised some exception
                # we don't care, we can still proceed with the analysis but we
                # throw a warning.
                except Exception as e:
                    log.warning('The package "%s" check function raised an exception: %s', self.package_name, e)
            finally:
                # Zzz.
                KERNEL32.Sleep(1000)

        # Tell all processes to complete their monitoring
        if not kernel_analysis:
            with self.process_lock:
                teardown_pids = list(self.process_list.pids) + list(self.process_list.pids_notrack)
            for pid in teardown_pids:
                proc = Process(options=self.options, config=self.config, pid=pid)
                if proc.is_alive():
                    try:
                        proc.set_terminate_event()
                    except Exception:
                        log.error("Unable to set terminate event for process %d", proc.pid)
                        continue
                    log.info("Terminate event set for process %d", proc.pid)
                if (
                    self.config.terminate_processes
                    and proc.is_alive()
                    and pid not in self.CRITICAL_PROCESS_LIST
                    and not proc.is_critical()
                ):
                    # Try to terminate remaining active processes.
                    # (This setting may render full system memory dumps less useful!)
                    log.info("Terminating process %d before shutdown", proc.pid)
                    proc_counter = 0
                    while proc.is_alive():
                        if proc_counter > 5:
                            try:
                                proc.terminate()
                            except Exception:
                                continue
                        log.info("Waiting for process %d to exit", proc.pid)
                        KERNEL32.Sleep(1000)
                        proc_counter += 1

        Process.clear_monitor_handles()

        # Create the shutdown mutex.
        KERNEL32.CreateMutexW(None, False, SHUTDOWN_MUTEX)
        log.info("Created shutdown mutex")
        # since the various processes poll for the existence of the mutex, sleep
        # for a second to ensure they see it before they're terminated
        KERNEL32.Sleep(1000)

        log.info("Shutting down package")
        try:
            # Before shutting down the analysis, the package can perform some
            # final operations through the finish() function.
            self.package.finish()
        except Exception as e:
            log.warning('The package "%s" finish function raised an exception: %s', self.package_name, e)

        try:
            # Upload files the package created to package_files in the
            # results folder.
            for path, name in self.package.package_files():
                upload_to_host(path, os.path.join("package_files", name))
        except Exception as e:
            log.warning('The package "%s" package_files function raised an exception: %s', self.package_name, e)

        log.info("Stopping auxiliary modules")
        # Terminate the Auxiliary modules.
        for aux in sorted(AUX_ENABLED, key=lambda x: x.stop_priority, reverse=True):
            if not hasattr(aux, "stop"):
                continue
            try:
                log.info("Stopping auxiliary module: %s", aux.__class__.__name__)
                aux.stop()
                if isinstance(aux, Thread):
                    aux.join(timeout=10)
                    if aux.is_alive():
                        log.warning("Failed to join %s thread.", aux.__class__.__name__)
            except (NotImplementedError, AttributeError):
                continue
            except Exception as e:
                log.warning("Cannot terminate auxiliary module %s: %s", aux.__class__.__name__, e)

        log.info("Finishing auxiliary modules")
        # Run the finish callback of every available Auxiliary module.
        for aux in aux_modules:
            try:
                aux.finish()
            except (NotImplementedError, AttributeError):
                continue
            except Exception as e:
                log.warning("Exception running finish callback of auxiliary module %s: %s", aux.__class__.__name__, e)

        log.info("Shutting down pipe server and dumping dropped files")


class Files:
    PROTECTED_NAMES = [
        "vmwareuser.exe",
        "vmwareservice.exe",
        "vboxservice.exe",
        "vboxtray.exe",
        "sandboxiedcomlaunch.exe",
        "sandboxierpcss.exe",
        "procmon.exe",
        "regmon.exe",
        "filemon.exe",
        "wireshark.exe",
        "netmon.exe",
        "prl_tools_service.exe",
        "prl_tools.exe",
        "prl_cc.exe",
        "sharedintapp.exe",
        "vmtoolsd.exe",
        "vmsrvc.exe",
        "python.exe",
        "pythonw.exe",
        "python3.exe",
        "py.exe",
        "pyw.exe",
        "perl.exe",
    ]

    def __init__(self):
        self.files = {}
        self.files_orig = {}
        # Hashes of files already sent to the host. Only ever tested for
        # membership, and a dropper can produce tens of thousands of entries,
        # so this is a set rather than a list.
        self.dumped = set()
        self.lock = Lock()

    @classmethod
    def is_protected_filename(cls, file_name):
        """Return whether or not to inject into a process with this name."""
        return isinstance(file_name, str) and file_name.lower() in cls.PROTECTED_NAMES

    def add_pid(self, filepath, pid, verbose=True):
        """Track a process identifier for this file."""
        if not pid or filepath.lower() not in self.files:
            return

        if pid not in self.files[filepath.lower()]:
            self.files[filepath.lower()].append(pid)
            if verbose:
                log.info("Added pid %s for %s", pid, filepath)

            # PROCESS_LIST.append(int(pid))
            add_pid_to_aux_modules(int(pid))

    def add_file(self, filepath, pid=None, category="files", metadata=""):
        """Add filepath to the list of files and track the pid."""
        if filepath.lower() not in self.files:
            log.info("Added new file to list with pid %s and path %s", pid, filepath)
            self.files[filepath.lower()] = []
            self.files_orig[filepath.lower()] = {"category": category, "metadata": metadata, "path": filepath}

        self.add_pid(filepath, pid, verbose=False)

    def dump_file(self, filepath, metadata="", pids="", ppids="", category="files"):
        """Dump a file to the host."""
        if not os.path.isfile(filepath):
            log.warning("File at path %s does not exist, skipping", filepath)
            return False

        with self.lock:
            duplicated = False
            # Check whether we've already dumped this file - in that case skip it.
            try:
                sha256 = hash_file(hashlib.sha256, filepath)
                if sha256 in self.dumped:
                    duplicated = True
            except IOError as e:
                log.info('Error dumping file from path "%s": %s', filepath, e)
                return

            # load metadata
            if self.files_orig.get(filepath.lower()):
                file_details = self.files_orig.get(filepath.lower())
                category = file_details["category"]
                metadata = file_details["metadata"]
                pids = self.files.get(filepath.lower(), [])
                filepath = file_details.get("path", filepath)

            if category == "memory":
                if duplicated:
                    return
                if pids:
                    upload_path = os.path.join(category, f"{pids[0]}.dmp")
                else:
                    pids = [os.path.basename(filepath).split(".", 1)[0]]
                    upload_path = os.path.join(category, os.path.basename(filepath))

            else:
                upload_path = os.path.join(category, sha256)

            try:
                # If available use the original filepath, the one that is not lowercased.
                upload_to_host(filepath, upload_path, pids, ppids, metadata=metadata, category=category, duplicated=duplicated)
                self.dumped.add(sha256)
            except (IOError, socket.error) as e:
                log.error('Unable to upload dropped file at path "%s": %s', filepath, e)
            except Exception as e:
                log.exception(e)

    def delete_file(self, filepath, pid=None):
        """A file is about to be removed and thus should be dumped right away."""
        self.add_pid(filepath, pid)
        self.dump_file(filepath)

        # Remove the filepath from the files list.
        self.files.pop(filepath.lower(), None)
        self.files_orig.pop(filepath.lower(), None)

    def move_file(self, oldfilepath, newfilepath, pid=None):
        """A file will be moved - track this change."""
        self.add_pid(oldfilepath, pid)
        if oldfilepath.lower() in self.files:
            # Replace the entry with the new filepath.
            self.files[newfilepath.lower()] = self.files.pop(oldfilepath.lower(), [])

    def dump_files(self):
        """Dump all pending files."""
        # self.files is re-checked on every iteration on purpose: the pipe
        # handler threads can still add files while this runs. Taking the next
        # key directly avoids rebuilding the whole key list each time, which
        # was O(n^2) - 3.8 seconds of pure list building at 30k files.
        while self.files:
            try:
                filepath = next(iter(self.files))
            except (StopIteration, RuntimeError):
                continue
            self.delete_file(filepath)


class ProcessList:
    def __init__(self):
        self.pids = []
        self.pids_notrack = []

    def add_pid(self, pid, track=True):
        """Add a process identifier to the process list.
        Track determines whether the analyzer should be monitoring this
        process, i.e., whether Cuckoo should wait for this process to finish.
        """
        pid = int(pid)
        if pid not in self.pids and pid not in self.pids_notrack:
            if track:
                self.pids.append(pid)
                Process.retain_pid_monitor_handle(pid)
            else:
                self.pids_notrack.append(pid)

    def add_pids(self, pids):
        """Add one or more process identifiers to the process list."""
        if isinstance(pids, (tuple, list)):
            for pid in pids:
                if pid is not None:
                    self.add_pid(pid)
        else:
            self.add_pid(pids)

    def has_pid(self, pid, notrack=True):
        """Return whether this process identifier being tracked."""
        pid = int(pid)
        if pid in self.pids:
            return True

        if notrack and pid in self.pids_notrack:
            return True

        return False

    def demote_to_notrack(self, pid):
        """Move a PID to pids_notrack without releasing its retained monitor handle."""
        pid = int(pid)
        if pid in self.pids:
            self.pids.remove(pid)
        if pid not in self.pids_notrack:
            self.pids_notrack.append(pid)

    def remove_pid(self, pid):
        """Remove a process identifier from being tracked."""
        if pid in self.pids:
            self.pids.remove(pid)

        if pid in self.pids_notrack:
            self.pids_notrack.remove(pid)

        Process.release_monitor_handle(pid)


class CommandPipeHandler:
    """Pipe Handler.

    This class handles the notifications received through the Pipe Server and
    decides what to do with them.
    """

    ignore_list = dict(pid=[])

    def __init__(self, analyzer):
        self.analyzer = analyzer
        self.tracked = {}

    def _handle_debug(self, data):
        """Debug message from the monitor."""
        try:
            log.debug(data.decode())
        except Exception:
            log.debug(data)

    def _handle_info(self, data):
        """Regular message from the monitor."""
        try:
            log.info(data.decode())
        except Exception:
            log.debug(data)

    def _handle_warning(self, data):
        """Warning message from the monitor."""
        log.warning(data)

    def _handle_critical(self, data):
        """Critical message from the monitor."""
        log.critical(data)

    def _handle_loaded(self, data):
        """The monitor has loaded into a particular process."""
        if not data:
            log.warning("Received loaded command with incorrect parameters, skipping it")
            return

        # pid, track = data.split(b",")
        # if not pid.isdigit() or not track.isdigit():
        #    log.warning("Received loaded command with incorrect parameters, skipping it")
        #    return

        with self.analyzer.process_lock:
            pid = int(data)
            if not self.analyzer.process_list.has_pid(pid):
                self.analyzer.process_list.add_pid(pid)  # , track=int(track))
            if pid in INJECT_LIST:
                INJECT_LIST.remove(pid)

        log.info("Loaded monitor into process with pid %s", pid)

    def _handle_getpids(self, data):
        """Return the process identifiers of the agent and its parent
        process."""
        # return struct.pack("II", self.analyzer.pid, self.analyzer.ppid)
        hidepids = set()
        if HIDE_PIDS:
            hidepids.update(HIDE_PIDS)
        hidepids.update(pid for pid in (self.analyzer.pid, self.analyzer.ppid) if pid)
        return struct.pack("%dI" % len(hidepids), *hidepids)

    def _handle_kterminate(self, data):
        """Handle terminate notification.

        Remove pid from process list because we received a notification
        from kernel land
        """
        process_id = int(data)
        with self.analyzer.process_lock:
            if process_id and process_id in self.analyzer.process_list.pids:
                self.analyzer.process_list.remove_pid(process_id)

    def _handle_kprocess(self, data):
        """Handle process notification.

        Same than below but we don't want to inject any DLLs because
        it's a kernel analysis
        """
        with self.analyzer.process_lock:
            process_id = int(data)
            thread_id = None
            if (
                process_id
                and process_id not in (self.analyzer.pid, self.analyzer.ppid)
                and process_id not in self.analyzer.process_list.pids
            ):
                proc = Process(options=self.analyzer.options, config=self.analyzer.config, pid=process_id, thread_id=thread_id)
                try:
                    filepath = proc.get_filepath()
                    filename = ntpath.basename(filepath) if isinstance(filepath, (str, bytes)) else ""
                    if (
                        not in_protected_path(filepath)
                        and not self.analyzer.files.is_protected_filename(filename)
                        and not is_uia_surrogate_process(proc, filepath, self.analyzer)
                    ):
                        self.analyzer.process_list.add_pid(process_id)
                        log.info("Announce process name : %s", filename)
                finally:
                    proc.close()

    def _handle_kerror(self, error_msg):
        log.error("Error : %s", error_msg)

    def _handle_ksubvert(self, data):
        """Remove pids from the list.

        If a new driver has been loaded, we stop the analysis.
        """
        # Use a list slice ([:]) to make a copy of the list we are changing.
        with self.analyzer.process_lock:
            for pid in self.analyzer.process_list.pids[:]:
                log.info("No longer tracking process with pid %s", pid)
                self.analyzer.process_list.remove_pid(pid)

    def _inject_service_pid(self, target_pid):
        """Inject the monitor into a critical/service process if not already tracked."""
        pid_int = int(target_pid)
        injected = False
        with self.analyzer.pid_inject_lock(pid_int):
            with self.analyzer.process_lock:
                if pid_int not in self.analyzer.CRITICAL_PROCESS_LIST:
                    self.analyzer.CRITICAL_PROCESS_LIST.append(pid_int)
                if self.analyzer.process_list.has_pid(pid_int):
                    return False
            servproc = Process(options=self.analyzer.options, config=self.analyzer.config, pid=target_pid)
            try:
                filepath = servproc.get_filepath()
                servproc.inject(interest=filepath, nosleepskip=True)
                self.analyzer.LASTINJECT_TIME = timeit.default_timer()
                injected = True
            finally:
                servproc.close()
        if injected:
            KERNEL32.Sleep(2000)
        return injected

    def _ensure_dcom_monitored(self):
        """Ensure DcomLaunch is injected once without holding service_lock across I/O."""
        with self.analyzer.service_lock:
            if self.analyzer.MONITORED_DCOM or ANALYSIS_TIMED_OUT:
                return
            self.analyzer.MONITORED_DCOM = True
        dcom_pid = pid_from_service_name("DcomLaunch")
        if dcom_pid:
            self.analyzer.DCOMLAUNCH_PID = int(dcom_pid)
            self._inject_service_pid(dcom_pid)

    def _ensure_msiserver_monitored(self, exclude_pid=None):
        """Ensure Windows Installer (msiserver) is running and injected without tracking it.

        Unlike one-shot service hooks, msiserver is demand-started and can idle-stop
        and restart under a new PID, so this checks the live service PID each time.
        """
        if (
            ANALYSIS_TIMED_OUT
            or is_option_enabled(self.analyzer.options, OPT_FREE)
            or is_option_enabled(self.analyzer.options, OPT_KERNEL_ANALYSIS)
        ):
            return False

        with self.analyzer.service_lock:
            try:
                msiserver_pid = pid_from_service_name("msiserver")
            except Exception as e:
                log.warning("Failed to query PID for msiserver service: %s", e)
                return False

            if not msiserver_pid:
                call_kwargs = {}
                startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
                if startupinfo_cls is not None:
                    si = startupinfo_cls()
                    # STARTF_USESHOWWINDOW / SW_HIDE
                    si.dwFlags = 1
                    si.wShowWindow = 0
                    call_kwargs["startupinfo"] = si
                try:
                    subprocess.run(
                        ["net", "start", "msiserver"],
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=30,
                        **call_kwargs,
                    )
                except (OSError, subprocess.SubprocessError) as e:
                    log.warning("Failed to start msiserver service: %s", e)
                try:
                    msiserver_pid = pid_from_service_name("msiserver")
                except Exception as e:
                    log.warning("Failed to query PID for msiserver service: %s", e)
                    return False

            if not msiserver_pid:
                return False

            pid_int = int(msiserver_pid)
            if exclude_pid is not None and pid_int == int(exclude_pid):
                return False
            with self.analyzer.process_lock:
                if self.analyzer.process_list.has_pid(pid_int):
                    return False

        injected = False
        with self.analyzer.pid_inject_lock(pid_int):
            with self.analyzer.process_lock:
                if self.analyzer.process_list.has_pid(pid_int):
                    return False
            servproc = Process(options=self.analyzer.options, config=self.analyzer.config, pid=pid_int)
            try:
                filepath = servproc.get_filepath()
                if servproc.inject(interest=filepath, nosleepskip=True, count_process=False):
                    self.analyzer._register_package_critical_pids([pid_int])
                    self.analyzer.LASTINJECT_TIME = timeit.default_timer()
                    log.info("Injected into msiserver process with pid %d", pid_int)
                    injected = True
                else:
                    log.warning("Failed to inject into msiserver process with pid %d", pid_int)
            except Exception as e:
                log.warning("Failed to monitor msiserver process with pid %d: %s", pid_int, e)
            finally:
                servproc.close()

        if injected:
            KERNEL32.Sleep(500)
        return injected

    def _handle_shell(self, data):
        explorer_pid = get_explorer_pid()
        if explorer_pid:
            self._inject_service_pid(explorer_pid)

    def _handle_interop(self, data):
        self._ensure_dcom_monitored()

    def _handle_wmi(self, data):
        with self.analyzer.service_lock:
            if self.analyzer.MONITORED_WMI or ANALYSIS_TIMED_OUT:
                return
            self.analyzer.MONITORED_WMI = True
        self._ensure_dcom_monitored()
        wmi_pid = pid_from_service_name("winmgmt")
        if wmi_pid:
            self._inject_service_pid(wmi_pid)

    def _handle_tasksched(self, data):
        with self.analyzer.service_lock:
            if self.analyzer.MONITORED_TASKSCHED or ANALYSIS_TIMED_OUT:
                return
            self.analyzer.MONITORED_TASKSCHED = True
        si = subprocess.STARTUPINFO()
        # STARTF_USESHOWWINDOW
        si.dwFlags = 1
        # SW_HIDE
        si.wShowWindow = 0
        log.info("Stopping Task Scheduler Service")
        subprocess.call(["net", "stop", "schedule", "/y"], startupinfo=si)
        log.info("Stopped Task Scheduler Service")
        subprocess.call("sc config schedule type= own", startupinfo=si)
        log.info("Starting Task Scheduler Service")

        subprocess.call("net start schedule", startupinfo=si)
        log.info("Started Task Scheduler Service")

        sched_pid = pid_from_service_name("schedule")
        if sched_pid:
            self._inject_service_pid(sched_pid)

    def _handle_bits(self, data):
        with self.analyzer.service_lock:
            if self.analyzer.MONITORED_BITS or ANALYSIS_TIMED_OUT:
                return
            self.analyzer.MONITORED_BITS = True
        si = subprocess.STARTUPINFO()
        # STARTF_USESHOWWINDOW
        si.dwFlags = 1
        # SW_HIDE
        si.wShowWindow = 0

        log.info("Stopping BITS Service")
        subprocess.call(["net", "stop", "BITS", "/y"], startupinfo=si)
        log.info("Stopped BITS Service")
        subprocess.call("sc config BITS type= own", startupinfo=si)

        self._ensure_dcom_monitored()

        log.info("Starting BITS Service")
        subprocess.call("net start BITS", startupinfo=si)
        log.info("Started BITS Service")
        bits_pid = pid_from_service_name("BITS")
        if bits_pid:
            self._inject_service_pid(bits_pid)

    def _handle_service(self, servname):
        """Start a service and monitor it.

        Handle case of a service being started by a monitored process.
        Switch the service type to own process behind its back so we
        can monitor the service more easily with less noise.
        """
        if not ANALYSIS_TIMED_OUT:
            call_kwargs = {}
            startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
            if startupinfo_cls is not None:
                si = startupinfo_cls()
                # STARTF_USESHOWWINDOW / SW_HIDE
                si.dwFlags = 1
                si.wShowWindow = 0
                call_kwargs["startupinfo"] = si
            servname_str = servname.decode(errors="replace") if isinstance(servname, bytes) else str(servname)
            if servname_str and servname_str.strip() and not re.search(r'[\x00-\x1f/\\"=]', servname_str):
                try:
                    subprocess.call(["sc", "config", servname_str, "type=", "own"], timeout=30, **call_kwargs)
                except (OSError, subprocess.SubprocessError) as e:
                    log.warning("Failed to configure service %r: %s", servname_str, e)
            else:
                log.warning("Skipping sc config for invalid service name: %r", servname)
            log.info('Announced starting service "%s"', servname)
            if servname_str.strip().lower() == "msiserver":
                self._ensure_msiserver_monitored()
            services_pid = None
            with self.analyzer.service_lock:
                if not self.analyzer.MONITORED_SERVICES:
                    # Inject into services.exe so we can monitor service creation
                    # if tasklist previously failed to get the services.exe PID we'll be
                    # unable to inject
                    if self.analyzer.SERVICES_PID:
                        self.analyzer.MONITORED_SERVICES = True
                        services_pid = self.analyzer.SERVICES_PID
                    else:
                        log.error("Unable to monitor service %s", servname)
            if services_pid:
                self._inject_service_pid(services_pid)

    def _handle_resume(self, data):
        # RESUME:2560,3728'
        self._handle_process(data)

    def _handle_reboot(self, data):
        """Handle reboot request from the monitor."""
        log.info("Received reboot request from monitored process")
        self.analyzer.handle_reboot()

    def _handle_shutdown(self, data):
        """Handle attempted shutdowns/restarts.

        Flush logs for all monitored processes. Additional handling can be added later.
        """
        log.info("Received shutdown request")
        with self.analyzer.process_lock:
            pids = list(self.analyzer.process_list.pids) + list(self.analyzer.process_list.pids_notrack)
        should_dump = False
        for process_id in pids:
            event_name = TERMINATE_EVENT + str(process_id)
            event_handle = KERNEL32.OpenEventW(EVENT_MODIFY_STATE, False, event_name)
            if event_handle:
                KERNEL32.SetEvent(event_handle)
                KERNEL32.CloseHandle(event_handle)
                should_dump = True
        if should_dump:
            self.analyzer.files.dump_files()

    def _handle_kill(self, data):
        """Handle case of malware terminating a process.

        Notify the target ahead of time so that it can flush its log buffer.
        """
        process_id = int(data)
        log.info("Process with pid %s has terminated", process_id)
        with self.analyzer.process_lock:
            if process_id not in (self.analyzer.pid, self.analyzer.ppid) and process_id in self.analyzer.process_list.pids:
                self.analyzer.process_list.remove_pid(process_id)

    def _inject_process(self, process_id, thread_id, mode):
        """Helper function for injecting the monitor into a process."""
        # Serialize per-PID injection attempts without holding process_lock
        # across proc.inject() (which would deadlock LOADED:<pid>).
        with self.analyzer.pid_inject_lock(process_id):
            # We acquire the process lock in order to prevent the analyzer to
            # terminate the analysis while we are operating on the new process.
            with self.analyzer.process_lock:
                # Set the current DLL to the default one provided at submission.
                # dll = self.analyzer.default_dll

                if process_id in (self.analyzer.pid, self.analyzer.ppid):
                    if process_id not in self.ignore_list["pid"]:
                        log.warning("Received request to inject Cuckoo processes, skipping it")
                        self.ignore_list["pid"].append(process_id)
                    return

                # We inject the process only if it's not being monitored already,
                # otherwise we would generated polluted logs (if it wouldn't crash
                # horribly to start with).
                if self.analyzer.process_list.has_pid(process_id):
                    # This pid is already on the notrack list, move it to the
                    # list of tracked pids.
                    if (
                        not self.analyzer.process_list.has_pid(process_id, notrack=False)
                        and process_id not in self.analyzer.CRITICAL_PROCESS_LIST
                    ):
                        log.debug(
                            "Received request to inject pid=%d. It was already on our notrack list, moving it to the track list",
                            process_id,
                        )

                        self.analyzer.process_list.remove_pid(process_id)
                        self.analyzer.process_list.add_pid(process_id)
                        self.ignore_list["pid"].append(process_id)
                    # Spit out an error once and just ignore it further on.
                    elif process_id not in self.ignore_list["pid"]:
                        self.ignore_list["pid"].append(process_id)
                    return

            # Open the process and inject the monitor
            proc = Process(
                options=self.analyzer.options,
                config=self.analyzer.config,
                pid=process_id,
                thread_id=thread_id,
            )
            try:
                filepath = proc.get_filepath()
                filename = ntpath.basename(filepath) if isinstance(filepath, (str, bytes)) else ""

                if (
                    not in_protected_path(filepath)
                    and not self.analyzer.files.is_protected_filename(filename)
                    and not is_uia_surrogate_process(proc, filepath, self.analyzer)
                ):
                    with self.analyzer.process_lock:
                        if self.analyzer.process_list.has_pid(process_id):
                            return
                        # Add the new process ID to the list of monitored processes.
                        self.analyzer.process_list.add_pid(process_id)

                    if isinstance(filename, str) and filename.lower() == "msiexec.exe":
                        self._ensure_msiserver_monitored(exclude_pid=process_id)
                    proc.inject(interest=filepath, nosleepskip=True)
                    self.analyzer.LASTINJECT_TIME = timeit.default_timer()
                    log.info("Injected into process with pid %s and name %s", proc.pid, filename)
            finally:
                proc.close()

    def _handle_process(self, data):
        """Request for injection into a process."""
        # Parse the process identifier.
        # PROCESS:1:1824,2856
        # We parse the process ID.
        pid_s, tid_s = data.split(b",", 1)
        process_id = int(pid_s)
        thread_id = int(tid_s)
        if process_id and not ANALYSIS_TIMED_OUT:
            if process_id not in (self.analyzer.pid, self.analyzer.ppid):
                # Serialize concurrent injections targeting the same PID without
                # holding process_lock across proc.inject() (avoiding deadlocks
                # with LOADED:<pid>) while preserving sequential RunPE re-injection.
                with self.analyzer.pid_inject_lock(process_id):
                    # We inject the process only if it's not being
                    # monitored already, otherwise we would generate
                    # polluted logs.
                    with self.analyzer.process_lock:
                        if self.analyzer.process_list.has_pid(process_id):
                            return
                        already_pending = process_id in INJECT_LIST
                        num_injected = self.analyzer.NUM_INJECTED

                    # Open the process and inject the DLL.
                    proc = Process(
                        options=self.analyzer.options,
                        config=self.analyzer.config,
                        pid=process_id,
                        thread_id=thread_id,
                    )
                    try:
                        filepath = proc.get_filepath()  # .encode('utf8', 'replace')
                        # if it's a URL analysis, provide the URL to all processes as
                        # the "interest" -- this will allow capemon to see in the
                        # child browser process that a URL analysis is occurring
                        if self.analyzer.config.category == "file" or num_injected > 1:
                            interest = filepath
                        else:
                            interest = self.analyzer.config.target
                        if filepath.lower() in self.analyzer.files.files:
                            self.analyzer.files.delete_file(filepath, process_id)
                        is_64bit = proc.is_64bit()
                        filename = ntpath.basename(filepath) if isinstance(filepath, (str, bytes)) else ""
                        with self.analyzer.process_lock:
                            if (
                                self.analyzer.SERVICES_PID
                                and process_id == self.analyzer.SERVICES_PID
                                and int(self.analyzer.SERVICES_PID) not in self.analyzer.CRITICAL_PROCESS_LIST
                            ):
                                self.analyzer.CRITICAL_PROCESS_LIST.append(int(self.analyzer.SERVICES_PID))
                        log.info("Announced %s process name: %s pid: %d", "64-bit" if is_64bit else "32-bit", filename, process_id)
                        # We want to prevent multiple injection attempts if one is already underway
                        if is_uia_surrogate_process(proc, filepath, self.analyzer):
                            log.info("Skipping injection into UIA/MSAA cross-bitness surrogate process %s (pid: %d)", filename, process_id)
                        elif not in_protected_path(filepath) and not self.analyzer.files.is_protected_filename(filename):
                            with self.analyzer.process_lock:
                                if self.analyzer.process_list.has_pid(process_id):
                                    return
                                if process_id not in INJECT_LIST:
                                    INJECT_LIST.append(process_id)
                            if isinstance(filename, str) and filename.lower() == "msiexec.exe":
                                self._ensure_msiserver_monitored(exclude_pid=process_id)
                            _ = proc.inject(interest)
                            self.analyzer.LASTINJECT_TIME = timeit.default_timer()
                            if not already_pending:
                                with self.analyzer.process_lock:
                                    self.analyzer.NUM_INJECTED += 1
                    finally:
                        proc.close()
            else:
                log.warning("Received request to inject process with pid %d, skipped", process_id)
        # return self._inject_process(int(data), None, 0)

    def _handle_process2(self, data):
        """Request for injection into a process using APC."""
        # Parse the process and thread identifier.
        if not data or data.count(b",") != 2:
            log.warning("Received PROCESS2 command from monitor with an incorrect argument")
            return

        pid, tid, mode = data.split(b",")
        if not pid.isdigit() or not tid.isdigit() or not mode.isdigit():
            log.warning("Received PROCESS2 command from monitor with an incorrect argument")
            return

        return self._inject_process(int(pid), int(tid), int(mode))

    def _handle_file_new(self, data):
        """Notification of a new dropped file."""
        pid, file_path = data.split(b",", 1)
        if os.path.exists(file_path.decode()):
            self.analyzer.files.add_file(file_path.decode(), pid.decode())

    def _handle_file_cape(self, data):
        """Notification of a new dropped file."""
        # Syntax -> PATH|PID|PPID|Metadata
        file_path, pid, ppid, metadata = data.split(b"|")
        if os.path.exists(file_path):
            self.analyzer.files.dump_file(
                file_path.decode(),
                pids=[pid.decode()],
                ppids=[ppid.decode()],
                metadata=metadata,
                category="CAPE",
            )

    # In case of FILE_DEL, the client is trying to notify an ongoing
    # deletion of an existing file, therefore we need to dump it
    # straight away.
    def _handle_file_del(self, data):
        """Notification of a file being removed (if it exists) - we have to
        dump it before it's being removed."""
        pid, file_path = data.split(b",", 1)
        if os.path.exists(file_path.decode()):
            self.analyzer.files.delete_file(file_path.decode(), pid.decode())

    def _handle_file_dump(self, file_path):
        # We extract the file path.
        # We dump immediately.
        if b"\\CAPE\\" in file_path:
            # Syntax -> PATH|PID|PPID|Metadata
            file_path, pid, ppid, metadata = file_path.split(b"|")
            if os.path.exists(file_path):
                self.analyzer.files.dump_file(
                    file_path.decode(),
                    pids=[pid.decode()],
                    ppids=[ppid.decode()],
                    metadata=metadata,
                    category="procdump",
                )

        else:
            if os.path.exists(file_path):
                if b"\\memory\\" in file_path:
                    self.analyzer.files.dump_file(file_path.decode(), category="memory")
                else:
                    self.analyzer.files.add_file(file_path.decode(), self.pid)
            else:
                log.info("File doesn't exist, %s", file_path)

    def _handle_dumpreqs(self, data):
        if not data.isdigit():
            log.warning("Received DUMPREQS command with an incorrect argument %s", data)
            return
        pid = int(data)
        if pid not in self.tracked:
            log.warning("Received DUMPREQS command but there are no reqs for pid %d", pid)
            return

        dumpreqs = self.tracked[pid].get("dumpreq", [])
        for addr, length in dumpreqs:
            log.debug("Tracked dump req (%d, %s, %s)", pid, addr, length)

            if not addr or not length:
                continue

        pid, scope, params = data.split(b":", 2)
        pid = int(pid)

        paramtuple = params.split(b",")
        if pid not in self.tracked:
            self.tracked[pid] = {}
        if scope not in self.tracked[pid]:
            self.tracked[pid][scope] = []
        self.tracked[pid][scope].append(paramtuple)

    def _handle_file_move(self, data):
        """A file is being moved - track these changes."""
        # Syntax = "FILE_MOVE:old_file_path::new_file_path".
        if b"::" not in data:
            log.warning("Received FILE_MOVE command from monitor with an incorrect argument")
            return

        pid, paths = data.split(b",", 1)
        old_filepath, new_filepath = paths.split(b"::", 1)
        self.analyzer.files.move_file(old_filepath.decode(), new_filepath.decode(), pid.decode())

    def dispatch(self, data):
        response = "NOPE"
        if not data or b":" not in data:
            log.critical("Unknown command received from the monitor: %s", data.strip())
        else:
            command, arguments = data.strip().split(b":", 1)
            # Uncomment to debug monitor commands
            # if command not in (b"DEBUG", b"INFO"):
            #    log.info((command, arguments, "dispatch"))
            self.pid = None
            fn = getattr(self, f"_handle_{command.lower().decode()}", None)
            if not fn:
                log.critical("Unknown command received from the monitor: %s", data.strip())
            else:
                try:
                    response = fn(arguments)
                except Exception as e:
                    log.exception("Pipe command handler exception occurred (command %s args %s). %s", command, arguments, str(e))

        return response


if __name__ == "__main__":
    success = False
    error = ""
    completion_key = ""
    data = {}
    analyzer = None
    try:
        # Initialize the main analyzer class.
        analyzer = Analyzer()
        analyzer.prepare()
        completion_key = analyzer.get_completion_key()

        # Run it and wait for the response.
        success = analyzer.run()

        data = {
            "status": "complete",
            "description": success,
        }

    except CuckooError as e:
        log.exception("Analysis failed: %s", e)
        data["status"] = "exception"
        data["description"] = str(e)
        try:
            with urlopen("http://127.0.0.1:8000/status", urlencode(data).encode()) as response:
                response.read()
        except Exception as err:
            print(err)
        sys.exit()
    # This is not likely to happen.
    except KeyboardInterrupt:
        error = "Keyboard Interrupt"

    # If the analysis process encountered a critical error, it will raise a
    # CuckooError exception, which will force the termination of the analysis.
    # Notify the agent of the failure. Also catch unexpected exceptions.
    except Exception as e:
        # Store the error.
        error_exc = traceback.format_exc()
        error = str(e)

        # Just to be paranoid.
        if len(log.handlers):
            log.exception(error_exc)
        else:
            sys.stderr.write(f"{error_exc}\n")

    # Once the analysis is completed or terminated for any reason, we report
    # back to the agent, notifying that it can report back to the host.
    finally:
        try:
            # Let's invoke the completion procedure.
            if analyzer is not None:
                analyzer.complete()
        except Exception:
            complete_excp = traceback.format_exc()
            data["status"] = "exception"
            if "description" in data:
                if isinstance(data["description"], str):
                    data["description"] = f"{data['description']}\n{complete_excp}"
                else:
                    data["description"] = f"{str(data['description'])}\n{complete_excp}"
            else:
                data["description"] = complete_excp
        try:
            with urlopen("http://127.0.0.1:8000/status", urlencode(data).encode()) as response:
                response.read()
        except Exception as e:
            print(e)
