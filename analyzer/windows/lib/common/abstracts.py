# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import glob
import importlib
import inspect
import logging
import os
import shutil
import stat
import subprocess

from lib.api.process import Process, pid_from_service_name
from lib.common.common import check_file_extension, disable_wow64_redirection
from lib.common.constants import OPT_ARGUMENTS, OPT_CURDIR, OPT_DLLLOADER, OPT_FREE, OPT_FUNCTION, OPT_KERNEL_ANALYSIS
from lib.common.defines import KERNEL32
from lib.common.exceptions import CuckooPackageError
from lib.common.parse_pe import choose_dll_export, is_pe_image
from lib.core.compound import create_custom_folders

# from typing import Dict, Any


log = logging.getLogger(__name__)

PE_INDICATORS = [b"MZ", b"This program cannot be run in DOS mode"]


def is_option_enabled(options, name: str) -> bool:
    """Parse a package option that may be a bool, int, or config string."""
    val = (options or {}).get(name, False)
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return bool(val)
    return str(val).strip().lower() in ("1", "true", "yes", "on")


class Package:
    """Base abstract analysis package."""

    PATHS = []
    default_curdir = None
    summary: str = None
    description: str = None
    option_names = []

    def __init__(self, options=None, config=None):
        """@param options: options dict."""
        if options is None:
            options = {}
        self.config = config
        self.options = options
        self.pids = []
        self.critical_pids = []
        # Fetch the current working directory, defaults to $TEMP.

    def set_pids(self, pids):
        """Update list of monitored PIDs in the package context.
        @param pids: list of pids.
        """
        self.pids = pids

    def start(self, target: str):
        """Run analysis package.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def check(self):
        """Check."""
        return True

    def configure(self, target: str):
        """Do package-specific configuration.

        Analysis packages can implement this method to perform pre-analysis
        configuration in the execution environment. This method will be called
        after the auxiliary modules are started but before the package start
        method is called.

        See the "configure_from_data" method for an alternative approach to
        package-specific configuration that lets configuration be treated as
        runtime data separate from the analysis package.
        """
        raise NotImplementedError

    def configure_from_data(self, target: str):
        """Do private package-specific configuration.

        Analysis packages can implement this method to perform pre-analysis
        configuration based on runtime data contained in "data/packages/<package_name>".

        This method raises:
         - ImportError when any exception occurs during import
         - AttributeError if the module configure function is invalid.
         - ModuleNotFoundError if the module does not support configuration from data
        """
        package_module_name = self.__class__.__module__.split(".")[-1]
        module_name = f"data.packages.{package_module_name}"
        try:
            m = importlib.import_module(module_name)
        except Exception as e:
            raise ImportError(f"error importing {module_name}: {e}") from e

        spec = inspect.getfullargspec(m.configure)
        if len(spec.args) != 2:
            err_msg = f"{module_name}.configure: expected 2 arguments, got {len(spec.args)}"
            raise AttributeError(err_msg)
        m.configure(self, target)

    def get_paths(self):
        """Get the default list of paths."""
        return self.PATHS

    def enum_paths(self):
        """Enumerate available paths."""
        for path in self.get_paths():
            basedir = path[0]
            sys32 = len(path) > 1 and path[1].lower() == "system32"
            sysnative = len(path) > 1 and path[1].lower() == "sysnative"
            if basedir == "SystemRoot":
                system_root = os.getenv("SystemRoot")
                if system_root:
                    file_type = getattr(self.config, "file_type", "") or ""
                    if not sys32 or "PE32+" not in file_type:
                        yield os.path.join(system_root, *path[1:])
                    if sys32:
                        yield os.path.join(system_root, "sysnative", *path[2:])
                        # Fallback for 64-bit Python where sysnative is not available
                        if "PE32+" in file_type:
                            yield os.path.join(system_root, *path[1:])
                    elif sysnative:
                        # Fallback for 64-bit Python where sysnative is not available
                        yield os.path.join(system_root, "system32", *path[2:])
            elif basedir == "ProgramFiles":
                if os.getenv("ProgramFiles(x86)"):
                    yield os.path.join(os.getenv("ProgramFiles(x86)"), *path[1:])
                if os.getenv("ProgramFiles"):
                    yield os.path.join(os.getenv("ProgramFiles").replace(" (x86)", ""), *path[1:])
            elif basedir in ("HomeDrive", "SystemDrive"):
                drive = os.getenv(basedir)
                if drive:
                    drive = drive.rstrip("\\/")
                    yield os.path.join(f"{drive}\\", *path[1:])
            elif os.getenv(basedir):
                yield os.path.join(os.getenv(basedir), *path[1:])
            else:
                yield os.path.join(*path)

    def get_path(self, application):
        """Search for the application in all available paths.
        @param application: application executable name
        @return: executable path
        """
        for path in self.enum_paths():
            if application in path and os.path.isfile(path):
                return path

        raise CuckooPackageError(f"Unable to find any {application} executable")

    def get_path_glob(self, application):
        """Search for the application in all available paths with glob support.
        @param application: application executable name
        @return: executable path
        """
        for path in self.enum_paths():
            for path in glob.iglob(path):
                if os.path.isfile(path) and (not application or application.lower() in path.lower()):
                    return path

        raise CuckooPackageError(f"Unable to find any {application} executable")

    def get_path_app_in_path(self, application):
        """Search for the application in all available paths.
        @param application: application executable name
        @return: executable path
        """
        for path in self.enum_paths():
            if os.path.isfile(path) and (not application or application.lower() in path.lower()):
                return path

        raise CuckooPackageError(f"Unable to find any {application} executable")

    def prepare_msiserver(self):
        """Pre-start and inject the Windows Installer service (msiserver).

        MSI installations delegate file extraction and custom actions to the
        SYSTEM ``msiexec.exe /V`` service spawned by ``services.exe``
        (PPL-protected on Windows 8.1+). Starting and injecting ``msiserver``
        directly avoids relying on asynchronous PPL injection into
        ``services.exe``. Fails open so MSI analysis proceeds even if service
        preparation fails.
        """
        if is_option_enabled(self.options, OPT_FREE) or is_option_enabled(self.options, OPT_KERNEL_ANALYSIS):
            return None

        call_kwargs = {}
        startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
        if startupinfo_cls is not None:
            si = startupinfo_cls()
            # STARTF_USESHOWWINDOW / SW_HIDE
            si.dwFlags = 1
            si.wShowWindow = 0
            call_kwargs["startupinfo"] = si

        start_res = None
        try:
            start_res = subprocess.run(
                ["net", "start", "msiserver"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
                **call_kwargs,
            )
        except (OSError, subprocess.SubprocessError) as e:
            log.warning("Failed to pre-start msiserver service: %s", e)

        try:
            msiserver_pid = pid_from_service_name("msiserver")
        except Exception as e:
            log.warning("Failed to query PID for msiserver service: %s", e)
            return None

        if not msiserver_pid:
            if start_res is not None and start_res.returncode:
                stderr = (start_res.stderr or "").strip()
                log.warning(
                    "Unable to resolve PID for msiserver service (net start rc=%d%s); continuing without pre-injection",
                    start_res.returncode,
                    f", stderr={stderr!r}" if stderr else "",
                )
            else:
                log.warning("Unable to resolve PID for msiserver service; continuing without pre-injection")
            return None

        msiserver_pid = int(msiserver_pid)
        if msiserver_pid in self.critical_pids:
            return msiserver_pid

        servproc = Process(options=self.options, config=self.config, pid=msiserver_pid)
        try:
            filepath = servproc.get_filepath()
            if servproc.inject(interest=filepath, nosleepskip=True, count_process=False):
                # Record the PID immediately so Analyzer still demotes and protects it
                # even if a post-injection step raises.
                self.critical_pids.append(msiserver_pid)
                servproc.retain_monitor_handle()
                log.info("Injected into msiserver process with pid %d", msiserver_pid)
                KERNEL32.Sleep(500)
                return msiserver_pid
            log.warning("Failed to inject into msiserver process with pid %d", msiserver_pid)
            return None
        except Exception as e:
            log.warning("Failed to prepare msiserver process with pid %d: %s", msiserver_pid, e)
            return None
        finally:
            servproc.close()

    def execute(self, path, args, interest):
        """Starts an executable for analysis.
        @param path: executable path
        @param args: executable arguments
        @param interest: file of interest, passed to the cuckoomon config
        @return: process pid
        """
        free = is_option_enabled(self.options, OPT_FREE)

        kernel_analysis = is_option_enabled(self.options, OPT_KERNEL_ANALYSIS)

        p = Process(options=self.options, config=self.config)
        if not p.execute(path=path, args=args, kernel_analysis=kernel_analysis):
            err_msg = f"Unable to execute initial process '{path}'"
            if p.last_error:
                err_msg += f": {p.last_error}"
            raise CuckooPackageError(err_msg)

        if not free and not kernel_analysis:
            p.inject(interest)

        if not free:
            p.retain_monitor_handle()

        p.resume()
        p.close()

        if free:
            return None

        return p.pid

    def package_files(self):
        """A list of files to upload to host.
        The list should be a list of tuples (<path on guest>, <name of file in package_files folder>).
        (package_files is a folder that will be created in analysis folder).
        """
        return []

    def finish(self):
        """Finish run.
        If configured, upload memory dumps of
        all running processes.
        """

        return True

    @disable_wow64_redirection
    def move_curdir(self, filepath):
        """Move a file to the current working directory so it can be executed
        from there.
        @param filepath: the file to be moved
        @return: the new filepath
        """
        if OPT_CURDIR in self.options:
            self.curdir = os.path.expandvars(self.options[OPT_CURDIR])
        elif self.default_curdir:
            self.curdir = os.path.expandvars(self.default_curdir)
        else:
            self.curdir = os.getenv("TEMP")
        # Try to create the folders for the cases of the custom paths other than %TEMP%
        create_custom_folders(self.curdir)

        # in some cases it has problems to create folder IDK why
        if not os.path.exists(self.curdir):
            return filepath

        newpath = os.path.join(self.curdir, os.path.basename(filepath))
        shutil.move(filepath, newpath)
        return newpath

    def execute_interesting_file(self, root: str, file_name: str, file_path: str):
        """
        Based on file extension or file contents, run relevant analysis package
        """
        resolved_path = os.path.realpath(file_path)
        allowed_roots = [os.path.realpath(root)]
        if self.options.get(OPT_CURDIR):
            allowed_roots.append(os.path.realpath(os.path.expandvars(self.options[OPT_CURDIR])))
        if not any(os.path.commonpath((r, resolved_path)) == r for r in allowed_roots):
            raise CuckooPackageError("Executable is outside the extraction directory")
        try:
            st_mode = os.stat(resolved_path).st_mode
        except OSError:
            return None
        if not stat.S_ISREG(st_mode):
            return None

        # Start the file from the folder that contains it, as Explorer does on a double-click.
        # A sample in a sub folder of an archive often starts its other files with relative
        # paths, e.g. a .lnk with an empty "Start in" that runs "cmd /c start ~\run.bat".
        # For a file at the top of the extraction folder, this folder is root itself.
        run_folder = os.path.dirname(file_path)
        if run_folder:
            run_folder = os.path.normpath(run_folder)
        else:
            run_folder = root

        set_curdir = OPT_CURDIR not in self.options
        if set_curdir:
            self.options[OPT_CURDIR] = run_folder
        try:
            # File extensions that require cmd.exe to run
            if file_name.lower().endswith((".lnk", ".bat", ".cmd")):
                cmd_path = self.get_path("cmd.exe")
                cmd_args = f'/c "cd /d ^"{run_folder}^" && start /wait ^"^" ^"{file_path}^"'
                return self.execute(cmd_path, cmd_args, file_path)
            # File extensions that require msiexec.exe to run
            elif file_name.lower().endswith(".msi"):
                msi_path = self.get_path("msiexec.exe")
                self.prepare_msiserver()
                msi_args = f'/I "{file_path}"'
                return self.execute(msi_path, msi_args, file_path)
            # File extensions that require wscript.exe to run
            elif file_name.lower().endswith((".js", ".jse", ".vbs", ".vbe", ".wsf")):
                cmd_path = self.get_path("cmd.exe")
                wscript = self.get_path_app_in_path("wscript.exe")
                cmd_args = f'/c "cd /d ^"{run_folder}^" && {wscript} ^"{file_path}^"'
                return self.execute(cmd_path, cmd_args, file_path)
            # File extensions that require rundll32.exe/regsvr32.exe to run
            elif file_name.lower().endswith((".dll", ".db", ".dat", ".tmp", ".temp")):
                # We are seeing techniques where dll files are named with the .db/.dat/.tmp/.temp extensions
                if not file_name.lower().endswith(".dll"):
                    # Let's confirm that at least this is a PE
                    with open(file_path, "rb") as f:
                        if not any(PE_indicator in f.read() for PE_indicator in PE_INDICATORS):
                            return
                dll_export = choose_dll_export(file_path)
                arguments = self.options.get(OPT_ARGUMENTS)
                dllloader = self.options.get(OPT_DLLLOADER)
                if dll_export == "DllRegisterServer":
                    rundll32 = self.get_path("regsvr32.exe")
                    dll_args = f'{arguments} "{file_path}"' if arguments else f'"{file_path}"'
                else:
                    rundll32 = self.get_path_app_in_path("rundll32.exe")
                    function = self.options.get(OPT_FUNCTION, "#1")
                    dll_args = f'"{file_path}",{function}'
                    if arguments:
                        dll_args += f" {arguments}"
                if dllloader:
                    newname = os.path.join(os.path.dirname(rundll32), dllloader)
                    shutil.copy(rundll32, newname)
                    rundll32 = newname
                return self.execute(rundll32, dll_args, file_path)
            # File extensions that require powershell.exe to run
            elif file_name.lower().endswith(".ps1"):
                powershell = self.get_path_app_in_path("powershell.exe")
                args = f'-NoProfile -ExecutionPolicy bypass -File "{file_path}"'
                return self.execute(powershell, args, file_path)
            # File extensions that require winword.exe/wordview.exe to run
            elif file_name.lower().endswith(".doc"):
                # Try getting winword or wordview as a backup
                try:
                    word = self.get_path_glob("WINWORD.EXE")
                except CuckooPackageError:
                    word = self.get_path_glob("WORDVIEW.EXE")
                return self.execute(word, f'"{file_path}" /q', file_path)
            # File extensions that require excel.exe to run
            elif file_name.lower().endswith(".xls"):
                # Try getting excel
                excel = self.get_path_glob("EXCEL.EXE")
                return self.execute(excel, f'"{file_path}" /q', file_path)
            # File extensions that require iexplore.exe to run
            elif file_name.lower().endswith(".html"):
                edge = self.get_path("msedge.exe")
                return self.execute(edge, f'"{file_path}"', file_path)
            # File extensions that are portable executables
            elif is_pe_image(file_path):
                file_path = check_file_extension(file_path, ".exe")
                return self.execute(file_path, self.options.get(OPT_ARGUMENTS), file_path)
            # Last ditch effort to attempt to execute this file
            else:
                # From zip_compound package
                if "." not in os.path.basename(file_path):
                    new_path = f"{file_path}.exe"
                    os.rename(file_path, new_path)
                    file_path = new_path
                cmd_path = self.get_path("cmd.exe")
                cmd_args = f'/c "cd /d ^"{run_folder}^" && start /wait ^"^" ^"{file_path}^"'
                return self.execute(cmd_path, cmd_args, file_path)
        finally:
            if set_curdir:
                self.options.pop(OPT_CURDIR, None)


class Auxiliary:
    # Setting all Auxiliary to have a default priority of 0
    start_priority = 0
    stop_priority = 0

    def __init__(self, options=None, config=None):
        """@param options: options dict."""
        if options is None:
            options = {}
        self.options = options
        self.config = config

    def add_pid(self, pid):
        pass

    def del_pid(self, pid):
        pass

    def configure_from_data(self):
        """Do private auxiliary module-specific configuration.

        Auxiliary modules can implement this method to perform pre-analysis
        configuration based on runtime data contained in "data/auxiliary/<package_name>".

        This method raises:
         - ImportError when any exception occurs during import
         - AttributeError if the module configure function is invalid
         - ModuleNotFoundError if the module does not support configuration from data
        """
        package_module_name = self.__class__.__module__.split(".")[-1]
        module_name = f"data.auxiliary.{package_module_name}"
        try:
            mod = importlib.import_module(module_name)
        except ModuleNotFoundError as exc:
            raise exc
        except Exception as exc:
            raise ImportError(f"error importing {module_name}: {exc}") from exc

        spec = inspect.getfullargspec(mod.configure)
        if len(spec.args) != 1:
            err_msg = f"{module_name}.configure: expected 1 arguments, got {len(spec.args)}"
            raise AttributeError(err_msg)
        mod.configure(self)
