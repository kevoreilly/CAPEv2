# encoding: utf-8
# Copyright (C) 2010-2015 Cuckoo Foundation, Optiv, Inc. (brad.spengler@optiv.com).
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import datetime
import io
import logging
import os
import secrets
import socket
import string
import threading
import time
import timeit
import xml.etree.ElementTree as ET
from builtins import NotImplementedError
from contextlib import suppress
from copy import deepcopy
from inspect import getattr_static
from pathlib import Path
from typing import Dict, List, Optional

try:
    import dns.resolver
except ImportError:
    logging.error("Missed dependency -> uv sync --locked --no-install-project --inexact")

import PIL
import requests

from data.dnsbl import dnsbl_servers
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.dictionary import Dictionary
from lib.cuckoo.common.exceptions import (
    CuckooCriticalError,
    CuckooDependencyError,
    CuckooMachineError,
    CuckooOperationalError,
    CuckooReportError,
)
from lib.cuckoo.common.integrations.mitre import mitre_load
from lib.cuckoo.common.path_utils import path_exists, path_mkdir
from lib.cuckoo.common.url_validate import url as url_validator
from lib.cuckoo.common.utils import create_folder, get_memdump_path, load_categories
from lib.cuckoo.core.database import Database, _Database, run_db_unit
from lib.cuckoo.core.data.task import Task
from lib.cuckoo.core.data.machines import Machine

try:
    import re2 as re
except ImportError:
    import re

try:
    import libvirt

    HAVE_LIBVIRT = True
except ImportError:
    HAVE_LIBVIRT = False

try:
    from tldextract import TLDExtract

    HAVE_TLDEXTRACT = True
    logging.getLogger("filelock").setLevel("WARNING")
except ImportError:
    HAVE_TLDEXTRACT = False

repconf = Config("reporting")
integrations_conf = Config("integrations")
_, categories_need_VM = load_categories()

mitre, HAVE_MITRE, _ = mitre_load(repconf.mitre.enabled)

log = logging.getLogger(__name__)
cfg = Config()
machinery_conf = Config(cfg.cuckoo.machinery)

myresolver = dns.resolver.Resolver()
myresolver.timeout = 5.0
myresolver.lifetime = 5.0
myresolver.domain = dns.name.Name("google-public-dns-a.google.com")
myresolver.nameserver = ["8.8.8.8"]


class Auxiliary:
    """Base abstract class for auxiliary modules."""

    def __init__(self):
        self.task = None
        self.machine = None
        self.options = None
        self.route = None
        self.db = Database()

    def set_task(self, task):
        self.task = task

    def set_machine(self, machine):
        self.machine = machine

    def set_options(self, options):
        self.options = options

    def set_route(self, route):
        self.route = route

    def start(self):
        raise NotImplementedError

    def stop(self):
        raise NotImplementedError


class Machinery:
    """Base abstract class for machinery modules."""

    # Default label used in machinery configuration file to supply virtual
    # machine name/label/vmx path. Override it if you dubbed it in another
    # way.
    LABEL: str = "label"

    # This must be defined in sub-classes.
    module_name: str

    def __init__(self):
        self.options = None
        # Database pointer.
        self.db: _Database = Database()
        self.set_options(self.read_config())

    def read_config(self) -> None:
        return Config(self.module_name)

    def set_options(self, options: dict) -> None:
        """Set machine manager options.
        @param options: machine manager options dict.
        """
        self.options = options
        mmanager_opts = self.options.get(self.module_name)
        if not isinstance(mmanager_opts["machines"], list):
            mmanager_opts["machines"] = str(mmanager_opts["machines"]).strip().split(",")

    def initialize(self) -> None:
        """Read, load, and verify machines configuration."""
        # Machine table is cleaned to be filled from configuration file
        # at each start.
        with self.db.session.begin():
            self.db.clean_machines()

            # Load.
            self._initialize()

        # Run initialization checks.
        self._initialize_check()

    def _initialize(self) -> None:
        """Read configuration."""
        multiworker_enabled = cfg.resultserver.get("multiworker", False)
        base_port = cfg.resultserver.get("base_port", 2042)

        mmanager_opts = self.options.get(self.module_name)
        for machine_index, machine_id in enumerate(mmanager_opts["machines"]):
            try:
                machine_opts = self.options.get(machine_id.strip())
                machine = Dictionary()
                machine.id = machine_id.strip()
                machine.label = machine_opts[self.LABEL]
                machine.platform = machine_opts["platform"]
                machine.tags = machine_opts.get("tags")
                machine.ip = machine_opts["ip"]
                machine.arch = machine_opts["arch"]
                machine.reserved = machine_opts.get("reserved", False)

                # If configured, use specific network interface for this
                # machine, else use the default value.
                if machine_opts.get("interface"):
                    machine.interface = machine_opts["interface"]
                else:
                    machine.interface = mmanager_opts.get("interface")

                # If configured, use specific snapshot name, else leave it
                # empty and use default behaviour.
                machine.snapshot = machine_opts.get("snapshot")

                machine.resultserver_ip = machine_opts.get("resultserver_ip", cfg.resultserver.ip)
                machine.resultserver_port = machine_opts.get("resultserver_port")
                if machine.resultserver_port is None:
                    if multiworker_enabled:
                        # In multiworker mode, auto-assign sequential ports
                        machine.resultserver_port = base_port + machine_index
                    else:
                        # The ResultServer port might have been dynamically changed,
                        # get it from the ResultServer singleton. Also avoid import
                        # recursion issues by importing ResultServer here.
                        from lib.cuckoo.core.resultserver import ResultServer

                        machine.resultserver_port = ResultServer().port

                # Strip parameters.
                for key, value in machine.items():
                    if value and isinstance(value, str):
                        machine[key] = value.strip()

                self.db.add_machine(
                    name=machine.id,
                    label=machine.label,
                    arch=machine.arch,
                    ip=machine.ip,
                    platform=machine.platform,
                    tags=machine.tags,
                    interface=machine.interface,
                    snapshot=machine.snapshot,
                    resultserver_ip=machine.resultserver_ip,
                    resultserver_port=machine.resultserver_port,
                    reserved=machine.reserved,
                )
            except (AttributeError, CuckooOperationalError) as e:
                log.warning("Configuration details about machine %s are missing: %s", machine_id.strip(), e)
                continue

    def _initialize_check(self) -> None:
        """Runs checks against virtualization software when a machine manager is initialized.
        @note: in machine manager modules you may override or superclass his method.
        @raise CuckooMachineError: if a misconfiguration or a unkown vm state is found.
        """
        try:
            configured_vms = self._list()
        except NotImplementedError:
            return

        self.shutdown_running_machines(configured_vms)
        self.check_screenshot_support()

        if not cfg.timeouts.vm_state:
            raise CuckooCriticalError("Virtual machine state change timeout setting not found, please add it to the config file")

    def check_screenshot_support(self) -> None:
        # If machinery_screenshots are enabled, check the machinery supports it.
        if not cfg.cuckoo.machinery_screenshots:
            return

        # inspect function members available on the machinery class
        func = getattr(self.__class__, "screenshot")
        if func == Machinery.screenshot:
            msg = f"machinery {self.module_name} does not support machinery screenshots"
            raise CuckooCriticalError(msg)

    def shutdown_running_machines(self, configured_vms: List[str]) -> None:
        for machine in self.machines():
            # If this machine is already in the "correct" state, then we
            # go on to the next machine.
            if machine.label in configured_vms and self._status(machine.label) in (self.POWEROFF, self.ABORTED):
                continue

            # This machine is currently not in its correct state, we're going
            # to try to shut it down. If that works, then the machine is fine.
            try:
                self.stop(machine.label)
            except CuckooMachineError as e:
                msg = f"Please update your configuration. Unable to shut '{machine.label}' down or find the machine in its proper state: {e}"
                raise CuckooCriticalError(msg) from e

    def machines(self):
        """List virtual machines.
        @return: virtual machines list
        """
        # Machinery DB helpers run in their own short transaction when called standalone
        # (start/stop paths deliberately hold none) and join the caller's otherwise.
        with self.db.transaction():
            return self.db.list_machines(include_reserved=True)

    def availables(self, label=None, platform=None, tags=None, arch=None, include_reserved=False, os_version=None):
        """How many (relevant) machines are free.
        @param label: machine ID.
        @param platform: machine platform.
        @param tags: machine tags
        @param arch: machine arch
        @return: free machines count.
        """
        with self.db.transaction():
            return self.db.count_machines_available(
                label=label, platform=platform, tags=tags, arch=arch, include_reserved=include_reserved, os_version=os_version
            )

    def find_machine_to_service_task(self, task):
        """Find a machine that is able to service the given task.
        This can be overridden by machinery modules for custom logic.
        By default, it delegates to the database implementation.
        Must run inside the caller's transaction: the row lock (FOR UPDATE) is held until it commits.
        """
        return self.db.find_machine_to_service_task(task)

    def _machine_can_service_task(self, machine: Machine, task: Task) -> bool:
        """Check if a machine can service a task based on platform, arch, and tags."""
        # 1. Platform check
        if task.platform and machine.platform != task.platform:
            return False

        task_tags = {tag.name for tag in task.tags}
        machine_tags = {tag.name for tag in machine.tags}

        # Define architecture tags.
        arch_tags = {"x86", "x64"}  # Add other relevant archs if needed
        task_arch = next((tag for tag in task_tags if tag in arch_tags), None)

        # 2. Architecture compatibility check
        if task_arch:
            if machine.platform == "windows":
                # 32-bit Windows can't run 64-bit tasks.
                if machine.arch == "x86" and task_arch == "x64":
                    return False
            else:  # Strict matching for Linux/other platforms
                # The machine's arch must equal the task's arch.
                if machine.arch != task_arch:
                    return False

        # 3. Check remaining tags
        # All tags that are NOT architecture tags must be present on the machine.
        other_tags = task_tags - arch_tags
        if not other_tags.issubset(machine_tags):
            return False

        # For strict platforms (not Windows), the machine must explicitly have the arch tag.
        if task_arch and machine.platform != "windows":
            if task_arch not in machine_tags:
                return False

        # For a Windows machine to run an x64 task, it must have the x64 tag.
        if task_arch == "x64" and machine.platform == "windows":
            if "x64" not in machine_tags:
                return False

        return True

    def scale_pool(self, machine: Machine) -> None:
        """This can be overridden in sub-classes to scale the pool of machines once one has been acquired."""
        return

    def release(self, machine: Machine) -> Machine:
        """Release a machine.
        @param label: machine name.
        """
        with self.db.transaction():
            return self.db.unlock_machine(machine)

    def running(self):
        """Returns running virtual machines.
        @return: running virtual machines list.
        """
        with self.db.transaction():
            return self.db.list_machines(locked=True)

    def running_count(self):
        with self.db.transaction():
            return self.db.count_machines_running()

    def screenshot(self, label, path):
        """Screenshot a running virtual machine.
        @param label: machine name
        @param path: where to store the screenshot
        @raise NotImplementedError
        """
        raise NotImplementedError

    def shutdown(self):
        """Shutdown the machine manager. Kills all alive machines.
        @raise CuckooMachineError: if unable to stop machine.
        """
        running = self.running()
        if len(running) > 0:
            log.info("Still %d guests still alive, shutting down...", len(running))
            for machine in running:
                try:
                    self.stop(machine.label)
                except CuckooMachineError as e:
                    log.warning("Unable to shutdown machine %s, please check manually. Error: %s", machine.label, e)

    def set_status(self, label, status):
        """Set status for a virtual machine.
        @param label: virtual machine label
        @param status: new virtual machine status
        """
        with self.db.transaction():
            self.db.set_machine_status(label, status)

    def start(self, label=None):
        """Start a machine.
        @param label: machine name.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def stop(self, label=None):
        """Stop a machine.
        @param label: machine name.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def _list(self):
        """Lists virtual machines configured.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def dump_memory(self, label, path):
        """Takes a memory dump of a machine.
        @param path: path to where to store the memory dump.
        """
        raise NotImplementedError

    def _wait_status(self, label, state):
        """Waits for a vm status.
        @param label: virtual machine name.
        @param state: virtual machine status, accepts multiple states as list.
        @raise CuckooMachineError: if default waiting timeout expire.
        """
        # This block was originally suggested by Loic Jaquemet.
        waitme = 0
        try:
            current = self._status(label)
        except NameError:
            return

        if isinstance(state, str):
            state = [state]
        while current not in state:
            log.debug("Waiting %d seconds for machine %s to switch to status %s", waitme, label, state)
            if waitme > int(cfg.timeouts.vm_state):
                raise CuckooMachineError(f"Timeout hit while for machine {label} to change status")
            time.sleep(1)
            waitme += 1
            current = self._status(label)

    def delete_machine(self, name):
        """Delete a virtual machine.
        @param name: virtual machine name
        """
        with self.db.transaction():
            self.db.delete_machine(name)


class LibVirtMachinery(Machinery):
    """Libvirt based machine manager.

    If you want to write a custom module for a virtualization software
    supported by libvirt you have just to inherit this machine manager and
    change the connection string.
    """

    # VM states.
    RUNNING = "running"
    PAUSED = "paused"
    POWEROFF = "poweroff"
    ERROR = "machete"
    ABORTED = "abort"

    # Standard RFB DES VNC authentication uses at most 8 ASCII bytes.
    VNC_PASSWORD_LENGTH = 8
    VNC_PASSWORD_ALPHABET = string.ascii_letters + string.digits

    def __init__(self):
        if not HAVE_LIBVIRT:
            raise CuckooDependencyError(
                "Unable to import libvirt. Ensure cape is being run from the same python environment configured by the installer script."
            )

        super().__init__()
        self.conn = None
        self.conn_lock = threading.Lock()
        self._vnc_passwords: Dict[str, str] = {}
        self._vnc_task_ids: Dict[str, int] = {}
        self._vnc_passwords_lock = threading.Lock()

    def _vnc_per_task_password_enabled(self) -> bool:
        """Return True when per-detonation VNC password rotation is enabled in config."""
        section = getattr(self.options, getattr(self, "module_name", ""), None)
        if section is None:
            return False
        raw = section.get("vnc_per_task_password", False) if hasattr(section, "get") else getattr(section, "vnc_per_task_password", False)
        if isinstance(raw, str):
            return raw.strip().lower() in {"1", "true", "yes", "on"}
        return bool(raw)

    @classmethod
    def _generate_vnc_password(cls) -> str:
        """Generate a cryptographically random 8-character ASCII VNC password."""
        return "".join(secrets.choice(cls.VNC_PASSWORD_ALPHABET) for _ in range(cls.VNC_PASSWORD_LENGTH))

    @staticmethod
    def _redact_vnc_password(err: BaseException, password: str) -> str:
        """Scrub a generated VNC password from exception text before logging or raising."""
        msg = str(err)
        return msg.replace(password, "<redacted>") if password else msg

    def _ensure_vnc_state(self) -> tuple[threading.Lock, Dict[str, str], Dict[str, int]]:
        lock = getattr(self, "_vnc_passwords_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._vnc_passwords_lock = lock
        passwords = getattr(self, "_vnc_passwords", None)
        if passwords is None:
            passwords = {}
            self._vnc_passwords = passwords
        task_ids = getattr(self, "_vnc_task_ids", None)
        if task_ids is None:
            task_ids = {}
            self._vnc_task_ids = task_ids
        return lock, passwords, task_ids

    def get_vnc_password(self, label: str) -> Optional[str]:
        """Return the active per-task VNC password for a running VM label, if any."""
        lock = getattr(self, "_vnc_passwords_lock", None)
        passwords = getattr(self, "_vnc_passwords", None)
        if lock is None or passwords is None:
            return None
        with lock:
            return passwords.get(label)

    def _set_vnc_password(self, label: str, password: str) -> None:
        lock, passwords, _ = self._ensure_vnc_state()
        with lock:
            passwords[label] = password

    def _clear_vnc_password(self, label: str) -> None:
        lock = getattr(self, "_vnc_passwords_lock", None)
        passwords = getattr(self, "_vnc_passwords", None)
        if lock is None or passwords is None:
            return
        with lock:
            passwords.pop(label, None)

    def clear_vnc_password(self, label: str) -> None:
        """Drop any cached in-memory per-task VNC password for a VM label."""
        self._clear_vnc_password(label)

    def bind_vnc_task(self, label: str, task_id: int) -> bool:
        """Associate a task ID with a VM label so start() persists vnc_password before vm.resume()."""
        lock, _, task_ids = self._ensure_vnc_state()
        with lock:
            task_ids[label] = task_id
        return True

    def _persist_vnc_password(self, task_id: int, password: str) -> bool:
        if hasattr(self.db, "session") and hasattr(self.db, "transaction"):
            result = run_db_unit(
                self.db,
                lambda: self.db.set_vnc_password(task_id, password),
                f"persist vnc_password for task {task_id}",
                logger=log,
                redact_error=lambda err: self._redact_vnc_password(err, password),
            )
        else:
            result = self.db.set_vnc_password(task_id, password)
        return True if result is None else bool(result)

    def _clear_persisted_vnc_password(self, task_id: int) -> None:
        if hasattr(self.db, "session") and hasattr(self.db, "transaction"):
            run_db_unit(
                self.db,
                lambda: self.db.clear_vnc_password(task_id),
                f"clear vnc_password for task {task_id}",
                logger=log,
            )
        else:
            self.db.clear_vnc_password(task_id)

    def unbind_vnc_task(self, label: str) -> None:
        """Remove any pending task ID binding for a VM label."""
        lock = getattr(self, "_vnc_passwords_lock", None)
        task_ids = getattr(self, "_vnc_task_ids", None)
        if lock is None or task_ids is None:
            return
        with lock:
            task_ids.pop(label, None)

    def _get_bound_vnc_task(self, label: str) -> Optional[int]:
        lock = getattr(self, "_vnc_passwords_lock", None)
        task_ids = getattr(self, "_vnc_task_ids", None)
        if lock is None or task_ids is None:
            return None
        with lock:
            return task_ids.get(label)

    def _apply_vnc_password(self, label: str, vm, password: str) -> None:
        """Apply a live VNC password to all VNC graphics devices on a QEMU/libvirt domain."""
        xml_flags = getattr(libvirt, "VIR_DOMAIN_XML_SECURE", 1)
        try:
            root = ET.fromstring(vm.XMLDesc(xml_flags))
        except (libvirt.libvirtError, ET.ParseError) as e:
            safe_err = self._redact_vnc_password(e, password)
            raise CuckooMachineError(f"Unable to read domain XML for VNC password update on {label}: {safe_err}") from None

        vnc_devices = root.findall("./devices/graphics[@type='vnc']")
        if not vnc_devices:
            raise CuckooMachineError(f"No VNC graphics device found in domain XML for {label}")

        live_flag = getattr(libvirt, "VIR_DOMAIN_AFFECT_LIVE", 1)
        for graphics in vnc_devices:
            graphics.set("passwd", password)
            # Remove any pre-expired snapshot validity timestamp so the new password takes effect immediately.
            graphics.attrib.pop("passwdValidTo", None)
            try:
                vm.updateDeviceFlags(ET.tostring(graphics, encoding="unicode"), live_flag)
            except libvirt.libvirtError as e:
                safe_err = self._redact_vnc_password(e, password)
                log.error(
                    "Failed to enforce per-task VNC password on %s: %s. "
                    "Ensure <graphics type='vnc' ... passwd='...'> is configured in domain/snapshot XML "
                    "or vnc_password is set in /etc/libvirt/qemu.conf",
                    label,
                    safe_err,
                )
                raise CuckooMachineError(f"Unable to set per-task VNC password on virtual machine {label}: {safe_err}") from None

    def _store_vnc_details(self, label: str, task_id: int) -> None:
        """Persist the active VNC port (and per-task VNC password, if set) for a task."""
        vm = self._lookup(label)
        try:
            xml = ET.fromstring(vm.XMLDesc())
        except (libvirt.libvirtError, ET.ParseError) as e:
            raise CuckooMachineError(f"Unable to read VNC details for virtual machine {label}: {e}") from e

        password = self.get_vnc_password(label)
        graphics = xml.find("./devices/graphics[@type='vnc']")
        if graphics is None:
            graphics = xml.find("./devices/graphics")
        port = -1
        if graphics is not None:
            raw_port = graphics.get("port")
            try:
                port = int(raw_port) if raw_port is not None else -1
            except (TypeError, ValueError):
                port = -1

        def _persist():
            if password:
                self.db.set_vnc_password(task_id, password)
            if port > 0:
                self.db.set_vnc_port(task_id, port)

        if password or port > 0:
            try:
                if hasattr(self.db, "session") and hasattr(self.db, "transaction"):
                    run_db_unit(
                        self.db,
                        _persist,
                        f"store VNC details for task {task_id}",
                        logger=log,
                        redact_error=(lambda err: self._redact_vnc_password(err, password)) if password else None,
                    )
                else:
                    _persist()
            except Exception as e:
                if password and password in str(e):
                    safe_err = self._redact_vnc_password(e, password)
                    raise CuckooMachineError(f"Unable to store VNC details for virtual machine {label}: {safe_err}") from None
                raise

        if port <= 0:
            log.warning("Can't get VNC port for %s", label)

    def _initialize_check(self):
        """Runs all checks when a machine manager is initialized.
        @raise CuckooMachineError: if libvirt version is not supported.
        """
        # Version checks.
        if not self._version_check():
            raise CuckooMachineError("Libvirt version is not supported, please get an updated version")

        # Base checks. Also attempts to shutdown any machines which are
        # currently still active.
        super()._initialize_check()

    def start(self, label=None):
        """Starts a virtual machine.
        @param label: virtual machine name.
        @raise CuckooMachineError: if unable to start virtual machine.
        """
        if not label:
            raise CuckooMachineError("Machine label required")

        log.debug("Starting machine %s", label)
        self._clear_vnc_password(label)

        with self.db.transaction():
            vm_info = self.db.view_machine_by_label(label)
        if vm_info is None:
            msg = f"Unable to find machine with label {label} in database."
            raise CuckooMachineError(msg)

        if self._status(label) != self.POWEROFF:
            msg = f"Trying to start a virtual machine that has not been turned off {label}"
            raise CuckooMachineError(msg)

        conn = self._connect(label)

        try:
            vm = conn.lookupByName(label)
        except libvirt.libvirtError as e:
            raise CuckooMachineError(f"Cannot find machine {label}") from e

        snapshot = None
        try:
            snapshot_list = vm.snapshotListNames(flags=0)

            # If a snapshot is configured try to use it.
            if vm_info.snapshot and vm_info.snapshot in snapshot_list:
                log.debug("Using snapshot %s for virtual machine %s", vm_info.snapshot, label)
                snapshot = vm.snapshotLookupByName(vm_info.snapshot, flags=0)
            else:
                snapshot = self._get_snapshot(label, vm)
        except libvirt.libvirtError:
            log.warning("Unable to fetch snapshot for virtual machine %s", label)

        if not snapshot:
            raise CuckooMachineError(f"No snapshot found for virtual machine {label}")

        rotate_vnc_password = self._vnc_per_task_password_enabled()
        if rotate_vnc_password:
            revert_flags = getattr(libvirt, "VIR_DOMAIN_SNAPSHOT_REVERT_PAUSED", None)
            if not revert_flags:
                raise CuckooMachineError(
                    f"Libvirt binding does not expose VIR_DOMAIN_SNAPSHOT_REVERT_PAUSED; "
                    f"cannot enforce per-task VNC password on virtual machine {label}"
                )
        else:
            revert_flags = 0

        log.debug("Using snapshot %s for virtual machine %s", snapshot.getName(), label)
        try:
            vm.revertToSnapshot(snapshot, flags=revert_flags)
        except libvirt.libvirtError as e:
            raise CuckooMachineError(f"Unable to restore snapshot on virtual machine {label}. Your snapshot MUST BE in running state!") from e

        if rotate_vnc_password:
            password = self._generate_vnc_password()
            bound_task_id = self._get_bound_vnc_task(label)
            persisted_in_db = False
            try:
                self._apply_vnc_password(label, vm, password)
                if bound_task_id is not None:
                    # Commit before vm.resume() so interactive consumers waiting on
                    # VIR_DOMAIN_RUNNING never observe a live VM without its password.
                    if not self._persist_vnc_password(bound_task_id, password):
                        raise CuckooMachineError(
                            f"Unable to persist per-task VNC password for task {bound_task_id} on virtual machine {label}"
                        )
                    persisted_in_db = True
                vm.resume()
                self._wait_status(label, self.RUNNING)
            except Exception as e:
                try:
                    vm.destroy()
                except Exception as destroy_err:
                    log.error(
                        "Failed to destroy VM %s after VNC password enforcement error: %s",
                        label,
                        self._redact_vnc_password(destroy_err, password),
                    )
                self._clear_vnc_password(label)
                if persisted_in_db and bound_task_id is not None:
                    try:
                        self._clear_persisted_vnc_password(bound_task_id)
                    except Exception as clear_err:
                        log.error(
                            "Failed to clear VNC password in database for task %s: %s",
                            bound_task_id,
                            self._redact_vnc_password(clear_err, password),
                        )
                if isinstance(e, CuckooMachineError):
                    raise
                safe_err = self._redact_vnc_password(e, password)
                raise CuckooMachineError(f"Unable to enforce per-task VNC password on virtual machine {label}: {safe_err}") from None
            self._set_vnc_password(label, password)
            return

        # Check state.
        self._wait_status(label, self.RUNNING)

    def stop(self, label=None):
        """Stops a virtual machine. Kill them all.
        @param label: virtual machine name.
        @raise CuckooMachineError: if unable to stop virtual machine.
        """
        if not label:
            raise CuckooMachineError("Machine label required")

        log.debug("Stopping machine %s", label)

        try:
            if self._status(label) == self.POWEROFF:
                raise CuckooMachineError(f"Trying to stop an already stopped machine {label}")

            # Force virtual machine shutdown.
            conn = self._connect(label)
            try:
                vm = conn.lookupByName(label)
                if not vm.isActive():
                    log.debug("Trying to stop an already stopped machine %s, skipping", label)
                else:
                    vm.destroy()  # Machete's way!
            except libvirt.libvirtError as e:
                if "domain is not running" in str(e).lower():
                    log.debug("Machine %s stopped before destroy completed, skipping", label)
                else:
                    raise CuckooMachineError(f"Error stopping virtual machine {label}: {e}") from e

            # Check state.
            self._wait_status(label, self.POWEROFF)
        finally:
            self._clear_vnc_password(label)

    def shutdown(self):
        """Override shutdown to free libvirt handlers - they print errors."""
        for machine in self.machines():
            # If the machine is already shutdown, move on
            if self._status(machine.label) in (self.POWEROFF, self.ABORTED):
                continue
            try:
                log.info("Shutting down machine '%s'", machine.label)
                self.stop(machine.label)
            except CuckooMachineError as e:
                log.warning("Unable to shutdown machine %s, please check manually. Error: %s", machine.label, e)

        # Drop any remaining in-memory VNC passwords/bindings on daemon shutdown.
        lock = getattr(self, "_vnc_passwords_lock", None)
        if lock is not None:
            with lock:
                passwords = getattr(self, "_vnc_passwords", None)
                if passwords is not None:
                    passwords.clear()
                task_ids = getattr(self, "_vnc_task_ids", None)
                if task_ids is not None:
                    task_ids.clear()

        # Close connection
        with self.conn_lock:
            if self.conn:
                try:
                    self.conn.close()
                except libvirt.libvirtError:
                    pass
                self.conn = None

    def screenshot(self, label, path):
        """Screenshot a running virtual machine.
        @param label: machine name
        @param path: where to store the screenshot
        """
        conn = self._connect()
        try:
            vm = conn.lookupByName(label)
        except libvirt.libvirtError as e:
            raise CuckooMachineError(f"Error screenshotting virtual machine {label}: {e}") from e
        stream0, screen = conn.newStream(), 0
        # ignore the mime type returned by the call to screenshot()
        _ = vm.screenshot(stream0, screen)

        buffer = io.BytesIO()

        def stream_handler(_, data, buffer):
            buffer.write(data)

        folder_name, _ = path.rsplit("/", 1)
        if not path_exists(folder_name):
            path_mkdir(folder_name, parent=True, exist_ok=True)

        stream0.recvAll(stream_handler, buffer)
        stream0.finish()
        streamed_img = PIL.Image.open(buffer)
        streamed_img.convert(mode="RGB").save(path)

    def dump_memory(self, label, path):
        """Takes a memory dump.
        @param path: path to where to store the memory dump.
        """
        log.debug("Dumping memory for machine %s", label)

        conn = self._connect(label)
        try:
            # create the memory dump file ourselves first so it doesn't end up root/root 0600
            # it'll still be owned by root, so we can't delete it, but at least we can read it
            fd = open(path, "w")
            fd.close()
            vm = conn.lookupByName(label)
            vm.coreDump(path, flags=libvirt.VIR_DUMP_MEMORY_ONLY)
        except libvirt.libvirtError as e:
            raise CuckooMachineError(f"Error dumping memory virtual machine {label}: {e}") from e

    def _status(self, label):
        """Gets current status of a vm.
        @param label: virtual machine name.
        @return: status string.
        """
        log.debug("Getting status for %s", label)

        # Stetes mapping of python-libvirt.
        # virDomainState
        # VIR_DOMAIN_NOSTATE = 0
        # VIR_DOMAIN_RUNNING = 1
        # VIR_DOMAIN_BLOCKED = 2
        # VIR_DOMAIN_PAUSED = 3
        # VIR_DOMAIN_SHUTDOWN = 4
        # VIR_DOMAIN_SHUTOFF = 5
        # VIR_DOMAIN_CRASHED = 6
        # VIR_DOMAIN_PMSUSPENDED = 7

        conn = self._connect(label)
        try:
            vm = conn.lookupByName(label)
            state = vm.state(flags=0)
        except libvirt.libvirtError as e:
            raise CuckooMachineError(f"Error getting status for virtual machine {label}: {e}") from e

        if state:
            if state[0] == 1:
                status = self.RUNNING
            elif state[0] == 3:
                status = self.PAUSED
            elif state[0] in {4, 5}:
                status = self.POWEROFF
            else:
                status = self.ERROR

        # Report back status.
        if status:
            self.set_status(label, status)
            return status
        else:
            raise CuckooMachineError(f"Unable to get status for {label}")

    def _connect(self, label=None):
        """Connects to libvirt subsystem.
        @raise CuckooMachineError: when unable to connect to libvirt.
        """
        # Check if a connection string is available.
        if not self.dsn:
            raise CuckooMachineError("You must provide a proper connection string")

        with self.conn_lock:
            if self.conn:
                try:
                    if self.conn.isAlive():
                        return self.conn
                except libvirt.libvirtError:
                    pass

                # Connection is dead
                try:
                    self.conn.close()
                except libvirt.libvirtError:
                    pass
                self.conn = None

            try:
                self.conn = libvirt.open(self.dsn)
            except libvirt.libvirtError as e:
                raise CuckooMachineError("Cannot connect to libvirt") from e

        return self.conn

    def _disconnect(self, _conn):
        """Disconnects to libvirt subsystem.
        @raise CuckooMachineError: if cannot disconnect from libvirt.
        """
        # Do nothing, keep connection open for reuse
        pass

    def _lookup(self, label):
        """Search for a virtual machine.
        @param label: virtual machine name.
        @raise CuckooMachineError: if virtual machine is not found.
        """
        conn = self._connect(label)
        try:
            vm = conn.lookupByName(label)
        except libvirt.libvirtError as e:
            raise CuckooMachineError(f"Cannot find machine {label}") from e
        return vm

    def _list(self):
        """List available virtual machines.
        @raise CuckooMachineError: if unable to list virtual machines.
        """
        conn = self._connect()
        try:
            if hasattr(conn, "listAllDomains"):
                # flags=0 returns all domains (active and inactive)
                return [dom.name() for dom in conn.listAllDomains(0)]

            # Fallback for older libvirt versions
            names = conn.listDefinedDomains()
            for vid in conn.listDomainsID():
                try:
                    dom = conn.lookupByID(vid)
                    names.append(dom.name())
                except libvirt.libvirtError:
                        continue
            return names
        except libvirt.libvirtError as e:
            raise CuckooMachineError("Cannot list domains") from e
    def _version_check(self):
        """Check if libvirt release supports snapshots.
        @return: True or false.
        """
        return libvirt.getVersion() >= 8000

    def _get_snapshot(self, label, vm):
        """Get current snapshot for virtual machine
        @param label: virtual machine name
        @param vm: virtual machine handle
        @return None or current snapshot
        @raise CuckooMachineError: if cannot find current snapshot or
            when there are too many snapshots available
        """

        def _extract_creation_time(node):
            """Extracts creation time from a KVM vm config file.
            @param node: config file node
            @return: extracted creation time
            """
            xml = ET.fromstring(node.getXMLDesc(flags=0))
            return xml.findtext("./creationTime")

        snapshot = None
        try:
            # Try to get the currrent snapshot, otherwise fallback on the latest
            # from config file.
            if vm.hasCurrentSnapshot(flags=0):
                snapshot = vm.snapshotCurrent(flags=0)
            else:
                log.debug("No current snapshot, using latest snapshot")

                # No current snapshot, try to get the last one from config file.
                all_snapshots = vm.listAllSnapshots(flags=0)
                if all_snapshots:
                    snapshot = sorted(all_snapshots, key=_extract_creation_time, reverse=True)[0]
        except libvirt.libvirtError:
            raise CuckooMachineError(f"Unable to get snapshot for virtual machine {label}")

        return snapshot


class Processing:
    """Base abstract class for processing module."""

    order = 1
    enabled = True

    def __init__(self, results=None):
        self.analysis_path = ""
        self.logs_path = ""
        self.task = None
        self.options = None
        self.results = results

    def set_options(self, options):
        """Set report options.
        @param options: report options dict.
        """
        self.options = options

    def set_task(self, task):
        """Add task information.
        @param task: task dictionary.
        """
        self.task = task

    def set_path(self, analysis_path):
        """Set paths.
        @param analysis_path: analysis folder path.
        """
        self.analysis_path = analysis_path
        self.aux_path = os.path.join(self.analysis_path, "aux")
        self.log_path = os.path.join(self.analysis_path, "analysis.log")
        self.package_files = os.path.join(self.analysis_path, "package_files")
        self.file_path = os.path.realpath(os.path.join(self.analysis_path, "binary"))
        self.dropped_path = os.path.join(self.analysis_path, "files")
        self.files_metadata = os.path.join(self.analysis_path, "files.json")
        self.procdump_path = os.path.join(self.analysis_path, "procdump")
        self.CAPE_path = os.path.join(self.analysis_path, "CAPE")
        self.logs_path = os.path.join(self.analysis_path, "logs")
        self.shots_path = os.path.join(self.analysis_path, "shots")
        self.pcap_path = os.path.join(self.analysis_path, "dump.pcap")
        self.pmemory_path = os.path.join(self.analysis_path, "memory")
        self.memory_path = get_memdump_path(analysis_path.rsplit("/", 1)[-1])
        # self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        self.network_path = os.path.join(self.analysis_path, "network")
        self.tlsmaster_path = os.path.join(self.analysis_path, "tlsmaster.txt")
        self.self_extracted = os.path.join(self.analysis_path, "selfextracted")
        self.reports_path = os.path.join(self.analysis_path, "reports")

    def add_statistic_tmp(self, name, field, pretime):
        timediff = timeit.default_timer() - pretime
        value = round(timediff, 3)

        if "temp_processing_stats" not in self.results:
            self.results["temp_processing_stats"] = {}

        if name not in self.results["temp_processing_stats"]:
            self.results["temp_processing_stats"][name] = {}

        # To be able to add yara/capa and others time summary over all processing modules
        if field in self.results["temp_processing_stats"][name]:
            self.results["temp_processing_stats"][name][field] += value
        else:
            self.results["temp_processing_stats"][name][field] = value

    def run(self):
        """Start processing.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError


class Signature:
    """Base class for Cuckoo signatures."""

    name = ""
    description = ""
    severity = 1
    confidence = 100
    weight = 1
    categories = []
    families = []
    authors = []
    references = []
    alert = False
    enabled = True
    minimum = None
    maximum = None
    ttps = []
    mbcs = []

    # Higher order will be processed later (only for non-evented signatures)
    # this can be used for having meta-signatures that check on other lower-
    # order signatures being matched
    order = 0

    evented = False
    filter_processnames = set()
    filter_apinames = set()
    filter_categories = set()
    filter_analysistypes = set()
    banned_suricata_sids = ()

    def __init__(self, results=None):
        # Rules extend class defaults in place, including lists inside MBC mappings.
        for attr in (
            "categories",
            "families",
            "authors",
            "references",
            "mbcs",
            "ttps",
            "filter_processnames",
            "filter_apinames",
            "filter_categories",
            "filter_analysistypes",
        ):
            # Avoid evaluating computed properties before results are available.
            default = getattr_static(self, attr)
            if isinstance(default, (list, dict, tuple, set)):
                setattr(self, attr, deepcopy(default))
        self.data = []
        self.new_data = []
        self.results = results
        self._current_call_cache = None
        self._current_call_dict = None
        self._current_call_raw_cache = None
        self._current_call_raw_dict = None
        self.hostname2ips = {}
        self.machinery_conf = machinery_conf
        self.matched = False

        # These are set during the iteration of evented signatures
        self.pid = None
        self.cid = None
        self.call = None

    def statistics_custom(self, pretime, extracted: bool = False):
        """
        Aux function for custom stadistics on signatures
        @param pretime: start time as datetime object
        @param extracted: conf extraction from inside signature to count success extraction vs sig run
        """
        timediff = timeit.default_timer() - pretime
        self.results["custom_statistics"] = {
            "name": self.name,
            "time": round(timediff, 3),
            "extracted": int(extracted),
        }

    def set_path(self, analysis_path):
        """Set analysis folder path.
        @param analysis_path: analysis folder path.
        """
        self.analysis_path = analysis_path
        self.conf_path = os.path.join(self.analysis_path, "analysis.conf")
        self.file_path = os.path.realpath(os.path.join(self.analysis_path, "binary"))
        self.dropped_path = os.path.join(self.analysis_path, "files")
        self.procdump_path = os.path.join(self.analysis_path, "procdump")
        self.CAPE_path = os.path.join(self.analysis_path, "CAPE")
        self.reports_path = os.path.join(self.analysis_path, "reports")
        self.shots_path = os.path.join(self.analysis_path, "shots")
        self.pcap_path = os.path.join(self.analysis_path, "dump.pcap")
        self.pmemory_path = os.path.join(self.analysis_path, "memory")
        # self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        self.memory_path = get_memdump_path(analysis_path.rsplit("/", 1)[-1])
        self.self_extracted = os.path.join(self.analysis_path, "selfextracted")
        self.files_metadata = os.path.join(self.analysis_path, "files.json")

        try:
            create_folder(folder=self.reports_path)
        except CuckooOperationalError as e:
            CuckooReportError(e)

    def yara_detected(self, name):
        name_pattern = re.compile(name, re.I)

        def _check_matches(data_block, path, label_override=None):
            if not isinstance(data_block, dict):
                return

            for keyword in ("cape_yara", "yara"):
                for yara_block in data_block.get(keyword, []):
                    if name_pattern.search(yara_block.get("name", "")):
                        label = label_override if label_override else keyword
                        yield label, path, yara_block, data_block

        def _process_selfextract(parent_block):
            selfextract = parent_block.get("selfextract")
            if not selfextract:
                return

            tools_iter = selfextract.values() if isinstance(selfextract, dict) else []

            for toolsblock in tools_iter:
                for extracted_file in toolsblock.get("extracted_files", []) or []:
                    yield from _check_matches(
                        extracted_file,
                        path=extracted_file.get("path"),
                        label_override="sample"
                    )

        results = self.results
        target = results.get("target", {})

        # 1. Procesar Target
        if target.get("category") in ("file", "static") and target.get("file"):
            file_info = target["file"]
            yield from _check_matches(file_info, file_info.get("path"), label_override="sample")
            yield from _process_selfextract(file_info)

        cape_payloads = results.get("CAPE", {}).get("payloads", []) or []
        for block in cape_payloads:
            yield from _check_matches(block, block.get("path"))
            yield from _process_selfextract(block)

        search_keys = ("procdump", "procmemory", "extracted", "dropped")
        for keyword in search_keys:
            blocks = results.get(keyword, []) or []
            if not blocks:
                continue

            for block in blocks:
                if not isinstance(block, dict):
                    continue

                path = block.get("path", "")
                yield from _check_matches(block, path, label_override=keyword)

                if keyword == "procmemory":
                    for pe in block.get("extracted_pe", []) or []:
                        yield from _check_matches(pe, pe.get("path"), label_override="extracted_pe")

                yield from _process_selfextract(block)

        # script layers (scripts processing module)
        scripts_info = results.get("scripts") or {}
        if isinstance(scripts_info, dict):
            scripts_base_path = os.path.join(
                CUCKOO_ROOT, "storage", "analyses", str(results.get("info", {}).get("id", "unknown")), "scripts"
            )
            for engine in scripts_info.get("engines") or []:
                for layer in (scripts_info.get(engine) or {}).get("layers") or []:
                    yield from _check_matches(
                        layer,
                        os.path.join(scripts_base_path, f"{layer.get('sha256', '')}{layer.get('ext') or '.ps1'}"),
                        label_override="script",
                    )

        # ToDo not sure if static still exist
        office_info = results.get("static", {}).get("office", {})
        macro_info = office_info.get("Macro", {}).get("info", [])
        analysis_id = str(results.get("info", {}).get("id", "unknown"))
        macro_base_path = os.path.join(CUCKOO_ROOT, "storage", "analyses", analysis_id, "macros")

        if macro_info:
            if isinstance(macro_info, list):
                for item in macro_info:
                    yield from _check_matches(item, os.path.join(macro_base_path, item.get("name", "macro")), label_override="macro")
            elif isinstance(macro_info, dict):
                for macroname, macro_data in macro_info.items():
                    yield from _check_matches(macro_data, os.path.join(macro_base_path, macroname), label_override="macro")

        xlm_info = office_info.get("XLMMacroDeobfuscator", {}).get("info", {})
        if xlm_info:
            for yara_block in xlm_info.get("yara_macro", []) or []:
                if name_pattern.search(yara_block.get("name", "")):
                    yield (
                        "macro",
                        os.path.join(macro_base_path, "xlm_macro"),
                        yara_block,
                        xlm_info
                    )

    def signature_matched(self, signame: str) -> bool:
        # Check if signature has matched (useful for ordered signatures)
        matched_signatures = [sig["name"] for sig in self.results.get("signatures", [])]
        return signame in matched_signatures

    def get_signature_data(self, signame: str) -> List[Dict[str, str]]:
        # Retrieve data from matched signature (useful for ordered signatures)
        if self.signature_matched(signame):
            signature = next((match for match in self.results.get("signatures", []) if match.get("name") == signame), None)

            if signature:
                return signature.get("data", []) + signature.get("new_data", [])
        return []

    def add_statistic(self, name, field, value):
        if name not in self.results["statistics"]["signatures"]:
            self.results["statistics"]["signatures"][name] = {}

        self.results["statistics"]["signatures"][name][field] = value

    def get_pids(self):
        pids = []
        logs = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(self.results["info"]["id"]), "logs")
        processes = self.results.get("behavior", {}).get("processtree", [])
        if processes:
            for pid in processes:
                pids.append(int(pid.get("pid", "")))
                pids += [int(cpid["pid"]) for cpid in pid.get("children", []) if "pid" in cpid]
        # in case if bsons too big
        if path_exists(logs):
            pids += [int(pidb.replace(".bson", "")) for pidb in os.listdir(logs) if ".bson" in pidb]

        #  in case if injection not follows
        if self.results.get("procmemory") is not None:
            pids += [int(block["pid"]) for block in self.results["procmemory"]]
        if self.results.get("procdump") is not None:
            pids += [int(block["pid"]) for block in self.results["procdump"]]

        log.debug(list(set(pids)))
        return list(set(pids))

    def advanced_url_parse(self, url):
        if HAVE_TLDEXTRACT:
            EXTRA_SUFFIXES = ("bit",)
            parsed = False
            try:
                parsed = TLDExtract(extra_suffixes=EXTRA_SUFFIXES, suffix_list_urls=None)(url)
            except Exception as e:
                log.error(e)
            return parsed
        else:
            log.info("missed tldextract dependency")

    def _get_ip_by_host(self, hostname):
        return next(
            (
                [data.get("ip", "")]
                for data in self.results.get("network", {}).get("hosts", [])
                if data.get("hostname", "") == hostname
            ),
            [],
        )

    def _get_ip_by_host_dns(self, hostname):
        ips = []

        try:
            answers = myresolver.resolve(hostname, "A")
            for rdata in answers:
                n = dns.reversename.from_address(rdata.address)
                try:
                    answers_inv = myresolver.resolve(n, "PTR")
                    ips.extend(rdata.address for _ in answers_inv)
                except dns.resolver.NoAnswer:
                    ips.append(rdata.address)
                except dns.resolver.NXDOMAIN:
                    ips.append(rdata.address)
        except dns.name.NeedAbsoluteNameOrOrigin:
            log.warning(
                "An attempt was made to convert a non-absolute name to wire when there was also a non-absolute (or missing) origin"
            )
        except dns.resolver.NoAnswer:
            log.warning("IPs: Impossible to get response")
        except Exception as e:
            log.info(str(e))

        return ips

    def _is_ip(self, ip):
        # is this string an ip?
        try:
            socket.inet_aton(ip)
            return True
        except Exception:
            return False

    def _check_valid_url(self, url, all_checks=False):
        """Checks if url is correct
        @param url: string
        @return: url or None
        """

        try:
            if url_validator(url):
                return url
        except Exception as e:
            log.error(e)

        if all_checks:
            last = url.rfind("://")
            if url[:last] in ("http", "https"):
                url = url[last + 3 :]

        try:
            if url_validator(f"http://{url}"):
                return f"http://{url}"
        except Exception as e:
            log.error(e)

    def _check_value(self, pattern, subject, regex=False, all=False, ignorecase=True):
        """Checks a pattern against a given subject.
        @param pattern: string or expression to check for.
        @param subject: target of the check.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: in non-regex instances, should we ignore case for matches?
                            defaults to true
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        if regex:
            if all:
                retset = set()
            exp = re.compile(pattern, re.IGNORECASE)
            if isinstance(subject, list):
                for item in subject:
                    if exp.match(item):
                        if all:
                            retset.add(item)
                        else:
                            return item
            elif exp.match(subject):
                if all:
                    retset.add(subject)
                else:
                    return subject
            if all and len(retset) > 0:
                return retset
        elif ignorecase:
            lowerpattern = pattern.lower()
            if isinstance(subject, list):
                for item in subject:
                    if item.lower() == lowerpattern:
                        return item
            elif subject.lower() == lowerpattern:
                return subject
        elif isinstance(subject, list):
            for item in subject:
                if item == pattern:
                    return item
        elif subject == pattern:
            return subject

        return None

    def check_process_name(self, pattern, all=False):
        if "behavior" in self.results and "processes" in self.results["behavior"]:
            for process in self.results["behavior"]["processes"]:
                if re.findall(pattern, process["process_name"], re.I):
                    return process if all else True
        return False

    def check_file(self, pattern, regex=False, all=False):
        """Checks for a file being opened.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_read_file(self, pattern, regex=False, all=False):
        """Checks for a file being read from.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("read_files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_write_file(self, pattern, regex=False, all=False):
        """Checks for a file being written to.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("write_files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_delete_file(self, pattern, regex=False, all=False):
        """Checks for a file being deleted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("delete_files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_key(self, pattern, regex=False, all=False):
        """Checks for a registry key being opened.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("keys", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_read_key(self, pattern, regex=False, all=False):
        """Checks for a registry key/value being read
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("read_keys", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_write_key(self, pattern, regex=False, all=False):
        """Checks for a registry key/value being modified
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("write_keys", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_delete_key(self, pattern, regex=False, all=False):
        """Checks for a registry key/value being modified or deleted
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("delete_keys", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_mutex(self, pattern, regex=False, all=False):
        """Checks for a mutex being opened.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("mutexes", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all, ignorecase=False)

    def check_started_service(self, pattern, regex=False, all=False):
        """Checks for a service being started.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("started_services", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_created_service(self, pattern, regex=False, all=False):
        """Checks for a service being created.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("created_services", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_executed_command(self, pattern, regex=False, all=False, ignorecase=True):
        """Checks for a command being executed.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: whether the search should be performed case-insensitive
                      or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("executed_commands", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all, ignorecase=ignorecase)

    def check_api(self, pattern, process=None, regex=False, all=False):
        """Checks for an API being called.
        @param pattern: string or expression to check for.
        @param process: optional filter for a specific process name.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        # Loop through processes.
        if all:
            retset = set()
        for item in self.results["behavior"]["processes"]:
            # Check if there's a process name filter.
            if process and item["process_name"] != process:
                continue

            # Loop through API calls.
            for call in item["calls"]:
                # Check if the name matches.
                ret = self._check_value(pattern=pattern, subject=call["api"], regex=regex, all=all, ignorecase=False)
                if ret:
                    if all:
                        retset.update(ret)
                    else:
                        return call["api"]

        return retset if all and len(retset) > 0 else None

    def check_argument_call(self, call, pattern, name=None, api=None, category=None, regex=False, all=False, ignorecase=False):
        """Checks for a specific argument of an invoked API.
        @param call: API call information.
        @param pattern: string or expression to check for.
        @param name: optional filter for the argument name.
        @param api: optional filter for the API function name.
        @param category: optional filter for a category name.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: boolean representing whether the search is
                    case-insensitive or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        if all:
            retset = set()

        # Check if there's an API name filter.
        if api and call["api"] != api:
            return False

        # Check if there's a category filter.
        if category and call["category"] != category:
            return False

        # Loop through arguments.
        for argument in call["arguments"]:
            # Check if there's an argument name filter.
            if name and argument["name"] != name:
                continue

            # Check if the argument value matches.
            ret = self._check_value(pattern=pattern, subject=argument["value"], regex=regex, all=all, ignorecase=ignorecase)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return argument["value"]

        if all and len(retset) > 0:
            return retset

        return False

    def check_argument(self, pattern, name=None, api=None, category=None, process=None, regex=False, all=False, ignorecase=False):
        """Checks for a specific argument of an invoked API.
        @param pattern: string or expression to check for.
        @param name: optional filter for the argument name.
        @param api: optional filter for the API function name.
        @param category: optional filter for a category name.
        @param process: optional filter for a specific process name.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: boolean representing whether the search is
                    case-insensitive or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        if all:
            retset = set()

        # Loop through processes.
        for item in self.results["behavior"]["processes"]:
            # Check if there's a process name filter.
            if process and item["process_name"] != process:
                continue

            # Loop through API calls.
            for call in item["calls"]:
                r = self.check_argument_call(call, pattern, name, api, category, regex, all, ignorecase)
                if r:
                    if all:
                        retset.update(r)
                    else:
                        return r

        if all and len(retset) > 0:
            return retset

        return None

    def check_threatfox(self, searchterm: str):
        if not integrations_conf.abusech.threatfox or not integrations_conf.abusech.apikey:
            return
        try:
            response = requests.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_ioc", "search_term": searchterm,  "exact_match": True},
                headers={"Auth-Key": integrations_conf.abusech.apikey, "User-Agent": "CAPE Sandbox"},
            )
            return response.json()
        except Exception as e:
            log.error("ThreatFox error: %s", str(e))

    def check_dnsbbl(self, domain: str):
        """
        https://en.wikipedia.org/wiki/Domain_Name_System_blocklist
        @param domain: domain to check in black list
        """
        try:
            ip_address = socket.gethostbyname(domain)
            for server in dnsbl_servers:
                query = ".".join(reversed(str(ip_address).split("."))) + "." + server
                with suppress(socket.error):
                    threading.Thread(target=socket.gethostbyname, args=(query,)).start()
                    return True, server  # Found blacklisted server
            return False, None  # No blacklisted server found
        except socket.gaierror:
            return "Invalid domain or IP address.", None

    def check_ip(self, pattern, regex=False, all=False):
        """Checks for an IP address being contacted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
            expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
            in a set or not
        @return: depending on the value of param 'all', either a set of
            matched items or the first matched item
        """

        if all:
            retset = set()

        if "network" not in self.results:
            return None

        hosts = self.results["network"].get("hosts")
        if not hosts:
            return None

        for item in hosts:
            ret = self._check_value(pattern=pattern, subject=item["ip"], regex=regex, all=all, ignorecase=False)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return item["ip"]

        if all and len(retset) > 0:
            return retset

        return None

    def check_domain(self, pattern, regex=False, all=False):
        """Checks for a domain being contacted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
            expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
            in a set or not
        @return: depending on the value of param 'all', either a set of
            matched items or the first matched item
        """

        if all:
            retset = set()

        if "network" not in self.results:
            return None

        domains = self.results["network"].get("domains")
        if not domains:
            return None

        for item in domains:
            ret = self._check_value(pattern=pattern, subject=item["domain"], regex=regex, all=all)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return item["domain"]

        if all and len(retset) > 0:
            return retset

        return None

    def check_url(self, pattern, regex=False, all=False):
        """Checks for a URL being contacted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
            expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
            in a set or not
        @return: depending on the value of param 'all', either a set of
            matched items or the first matched item
        """

        if all:
            retset = set()

        if "network" not in self.results:
            return None

        httpitems = self.results["network"].get("http")
        if not httpitems:
            return None
        for item in httpitems:
            ret = self._check_value(pattern=pattern, subject=item["uri"], regex=regex, all=all, ignorecase=False)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return item["uri"]

        if all and len(retset) > 0:
            return retset

        return None

    def get_initial_process(self):
        """Obtains the initial process information
        @return: dict containing initial process information or None
        """

        if (
            "behavior" not in self.results
            or "processes" not in self.results["behavior"]
            or not len(self.results["behavior"]["processes"])
        ):
            return None

        return self.results["behavior"]["processes"][0]

    def get_environ_entry(self, proc, env_name):
        """Obtains environment entry from process
        @param proc: Process to inspect
        @param env_name: Name of environment entry
        @return: value of environment entry or None
        """
        if not proc or env_name not in proc.get("environ", {}):
            return None

        return proc["environ"][env_name]

    def get_argument(self, call, name):
        """Retrieves the value of a specific argument from an API call.
        @param call: API call object.
        @param name: name of the argument to retrieve.
        @return: value of the required argument.
        """
        # Check if the call passed to it was cached already.
        # If not, we can start caching it and store a copy converted to a dict.
        if call is not self._current_call_cache:
            self._current_call_cache = call
            self._current_call_dict = {argument["name"]: argument["value"] for argument in call["arguments"]}

        # Return the required argument.
        if name in self._current_call_dict:
            return self._current_call_dict[name]

        return None

    def get_name_from_pid(self, pid):
        """Retrieve a process name from a supplied pid
        @param pid: a Process PID observed in the analysis
        @return: basestring name of the process or None
        """
        if pid:
            if isinstance(pid, str) and pid.isdigit():
                pid = int(pid)
            if self.results.get("behavior", {}).get("processes", []):
                for proc in self.results["behavior"]["processes"]:
                    if proc["process_id"] == pid:
                        return proc["process_name"]

        return None

    def get_raw_argument(self, call, name):
        """Retrieves the raw value of a specific argument from an API call.
        @param call: API call object.
        @param name: name of the argument to retrieve.
        @return: value of the requried argument.
        """
        # Check if the call passed to it was cached already.
        # If not, we can start caching it and store a copy converted to a dict.
        if call is not self._current_call_raw_cache:
            self._current_call_raw_cache = call
            self._current_call_raw_dict = {
                argument["name"]: argument["raw_value"] for argument in call["arguments"] if "raw_value" in argument
            }

        # Return the required argument.
        if name in self._current_call_raw_dict:
            return self._current_call_raw_dict[name]

        return None

    def check_suricata_alerts(self, pattern, blacklist=None):
        """Check for pattern in Suricata alert signature
        @param pattern: string or expression to check for.
        @return: True/False
        """
        if blacklist is None:
            blacklist = []
        res = False
        if isinstance(self.results.get("suricata", {}), dict):
            for alert in self.results.get("suricata", {}).get("alerts", []):
                sid = alert.get("sid", 0)
                if (sid not in self.banned_suricata_sids and sid not in blacklist) and re.findall(
                    pattern, alert.get("signature", ""), re.I
                ):
                    res = True
                    break
        return res

    def mark_call(self, *args, **kwargs):
        """Mark the current call as explanation as to why this signature matched."""

        mark = {
            "type": "call",
            "pid": self.pid,
            "cid": self.cid,
        }

        if args or kwargs:
            log.warning("You have provided extra arguments to the mark_call() method which does not support doing so.")

        self.data.append(mark)

    def add_match(self, process, type, match):
        """Adds a match to the signature data.
        @param process: The process triggering the match.
        @param type: The type of matching data (ex: 'api', 'mutex', 'file', etc.)
        @param match: Value or array of values triggering the match.
        """
        signs = []
        if isinstance(match, list):
            signs.extend({"type": type, "value": item} for item in match)
        else:
            signs.append({"type": type, "value": match})

        process_summary = None
        if process:
            process_summary = {"process_name": process["process_name"], "process_id": process["process_id"]}

        self.new_data.append({"process": process_summary, "signs": signs})

    def has_matches(self) -> bool:
        """Returns true if there is matches (data is not empty)
        @return: boolean indicating if there is any match registered
        """
        return len(self.new_data) > 0 or len(self.data) > 0

    def on_call(self, call, process):
        """Notify signature about API call. Return value determines
        if this signature is done or could still match.
        @param call: logged API call.
        @param process: process doing API call.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def on_complete(self):
        """Evented signature is notified when all API calls are done.
        @return: Match state.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def run(self):
        """Start signature processing.
        @param results: analysis results.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def as_result(self):
        """Properties as a dict (for results).
        @return: result dictionary.
        """
        return dict(
            name=self.name,
            description=self.description,
            categories=self.categories,
            severity=self.severity,
            weight=self.weight,
            confidence=self.confidence,
            references=self.references,
            data=self.data,
            new_data=self.new_data,
            alert=self.alert,
            families=self.families,
        )


class Report:
    """Base abstract class for reporting module."""

    order = 1

    def __init__(self):
        self.analysis_path = ""
        self.reports_path = ""
        self.task = None
        self.options = None

        if not hasattr(Report, "mitre") and HAVE_MITRE:
            # initialize only once
            Report.mitre = mitre

    def set_path(self, analysis_path):
        """Set analysis folder path.
        @param analysis_path: analysis folder path.
        """
        self.analysis_path = analysis_path
        self.conf_path = os.path.join(self.analysis_path, "analysis.conf")
        self.file_path = os.path.realpath(os.path.join(self.analysis_path, "binary"))
        self.dropped_path = os.path.join(self.analysis_path, "files")
        self.procdump_path = os.path.join(self.analysis_path, "procdump")
        self.CAPE_path = os.path.join(self.analysis_path, "CAPE")
        self.reports_path = os.path.join(self.analysis_path, "reports")
        self.shots_path = os.path.join(self.analysis_path, "shots")
        self.pcap_path = os.path.join(self.analysis_path, "dump.pcap")
        self.pmemory_path = os.path.join(self.analysis_path, "memory")
        # self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        self.memory_path = get_memdump_path(analysis_path.rsplit("/", 1)[-1])
        self.files_metadata = os.path.join(self.analysis_path, "files.json")
        self.self_extracted = os.path.join(self.analysis_path, "selfextracted")

        try:
            create_folder(folder=self.reports_path)
        except CuckooOperationalError as e:
            CuckooReportError(e)

    def set_options(self, options):
        """Set report options.
        @param options: report options dict.
        """
        self.options = options

    def set_task(self, task):
        """Add task information.
        @param task: task dictionary.
        """
        self.task = task

    def run(self):
        """Start report processing.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError


class Feed:
    """Base abstract class for feeds."""

    name = ""

    def __init__(self):
        self.data = ""
        self.downloaddata = ""
        self.downloadurl = ""
        self.feedname = ""
        self.feedpath = ""
        # default to once per day
        self.frequency = 24
        self.updatefeed = False

    def update(self) -> bool:
        """Determine if the feed needs to be updated based on the configured
        frequency and update if it we have passed that time threshold.
        """
        self.feedpath = os.path.join(CUCKOO_ROOT, "data", "feeds", f"{self.feedname}.feed")
        freq = self.frequency * 3600
        # Check if feed file exists
        mtime = 0
        if os.path.isfile(self.feedpath):
            mtime = os.path.getmtime(self.feedpath)
            # Check if feed file is older than configured update frequency
            self.updatefeed = time.time() - mtime > freq
        else:
            self.updatefeed = True

        if self.updatefeed:
            headers = {}
            if mtime:
                timestr = datetime.datetime.fromtimestamp(mtime, datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
                headers["If-Modified-Since"] = timestr
            try:
                req = requests.get(self.downloadurl, headers=headers, verify=True)
            except requests.exceptions.RequestException as e:
                log.warning("Error downloading feed for %s: %s", self.feedname, e)
                return False
            if req.status_code == 200:
                self.downloaddata = req.content
                return True

        return False

    def get_feedpath(self) -> str:
        return self.feedpath

    def modify(self):
        """Modify data before saving it to the feed file.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def run(self, modified: bool = False):
        if self.updatefeed:
            lock = threading.Lock()
            with lock:
                if modified and self.data:
                    _ = Path(self.feedpath).write_text(self.data)
                elif self.downloaddata:
                    _ = Path(self.feedpath).write_text(self.downloaddata)


class ProtocolHandler:
    """Abstract class for protocol handlers coming out of the analysis."""

    def __init__(self, task_id, ctx, version=None):
        self.task_id = task_id
        self.handler = ctx
        self.fd = None
        self.version = version

    def __enter__(self):
        self.init()

    def __exit__(self, type, value, traceback):
        self.close()

    def close(self):
        if self.fd:
            self.fd.close()
            self.fd = None

    def handle(self):
        raise NotImplementedError
