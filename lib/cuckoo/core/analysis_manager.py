import contextlib
import datetime
import functools
import logging
import os
import queue
import secrets
import shutil
import threading
from typing import Any, Callable, Generator, MutableMapping, Optional, Tuple

from lib.cuckoo.common.cleaners_utils import free_space_monitor
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.exceptions import (
    CuckooGuestCriticalTimeout,
    CuckooGuestError,
    CuckooMachineError,
    CuckooOperationalError,
    CuckooRooterError,
)
from lib.cuckoo.common.integrations.parse_pe import PortableExecutable
from lib.cuckoo.common.objects import File
from lib.cuckoo.common.path_utils import path_delete, path_exists, path_mkdir
from lib.cuckoo.common.routing import is_no_route, normalize_task_route, resolve_task_route
from lib.cuckoo.common.utils import convert_to_printable, create_folder, get_memdump_path
from lib.cuckoo.core.data.db_common import _utcnow_naive
from lib.cuckoo.core.database import Database, _Database, run_db_unit
from lib.cuckoo.core.data.task import TASK_COMPLETED, TASK_PENDING, TASK_RUNNING, TASK_FAILED_ANALYSIS, Task
from lib.cuckoo.core.data.machines import Machine
from lib.cuckoo.core.data.guests import Guest
from lib.cuckoo.core.guest import GuestManager
from lib.cuckoo.core.log import extract_main_task_id, log_task_context
from lib.cuckoo.core.machinery_manager import MachineryManager
from lib.cuckoo.core.plugins import RunAuxiliary
from lib.cuckoo.core.resultserver import ResultServer
from lib.cuckoo.core.rooter import ROOTER_UNAVAILABLE, _load_socks5_operational, _select_gateway, gateways, rooter, rooter_required, vpns

log = logging.getLogger(__name__)

# os.listdir('/sys/class/net/')
HAVE_NETWORKIFACES = False

try:
    import psutil

    network_interfaces = list(psutil.net_if_addrs().keys())
    HAVE_NETWORKIFACES = True
except ImportError:
    print("Missed dependency: uv pip install psutil")

latest_symlink_lock = threading.Lock()


def is_network_interface(intf: str):
    global network_interfaces
    network_interfaces = list(psutil.net_if_addrs().keys())
    return intf in network_interfaces


def _nexthop_enabled(routing):
    """True when the [nexthop] section exists and is enabled (review M4 hasattr guard)."""
    return hasattr(routing, "nexthop") and routing.nexthop.enabled


class CuckooDeadMachine(Exception):
    """Exception thrown when a machine turns dead.

    When this exception has been thrown, the analysis task will start again,
    and will try to use another machine, when available.
    """

    def __init__(self, machine_name: str):
        super().__init__()
        self.machine_name = machine_name

    def __str__(self) -> str:
        return f"{self.machine_name} is dead!"


def main_thread_only(func):
    # Since most methods of the AnalysisManager class will be called within a child
    # thread, let's decorate ones that must only be called from the main thread so
    # that it's easy to differentiate between them.
    @functools.wraps(func)
    def inner(*args, **kwargs):
        if threading.current_thread() is not threading.main_thread():
            raise AssertionError(f"{func.__name__} must only be called from the main thread")
        return func(*args, **kwargs)

    return inner


class AnalysisLogger(logging.LoggerAdapter):
    """This class will be used by AnalysisManager so that all of its log entries
    will include the task ID, without having to explicitly include it in the log message.
    """

    def process(self, msg: str, kwargs: MutableMapping[str, Any]) -> Tuple[str, MutableMapping[str, Any]]:
        task_id: Optional[int] = self.extra.get("task_id") if self.extra is not None else None
        if task_id is not None:
            msg = f"Task #{task_id}: {msg}"
            extra = dict(kwargs.get("extra") or {})
            extra.setdefault("task_id", task_id)
            kwargs["extra"] = extra
        return msg, kwargs


class AnalysisManager(threading.Thread):
    """Analysis Manager.

    This class handles the full analysis process for a given task. It takes
    care of selecting the analysis machine, preparing the configuration and
    interacting with the guest agent and analyzer components to launch and
    complete the analysis and store, process and report its results.
    """

    def __init__(
        self,
        task: Task,
        *,
        machine: Optional[Machine] = None,
        machinery_manager: Optional[MachineryManager] = None,
        error_queue: Optional[queue.Queue] = None,
        done_callback: Optional[Callable[["AnalysisManager"], None]] = None,
    ):
        """@param task: task object containing the details for the analysis."""
        super().__init__(name=f"task-{task.id}", daemon=True)
        self.db: _Database = Database()
        self.task = task
        self.main_task_id = extract_main_task_id(self.task)
        self.log = AnalysisLogger(log, {"task_id": self.task.id})
        self.machine = machine
        self.machinery_manager = machinery_manager
        self.error_queue = error_queue
        self.done_callback = done_callback
        self.guest: Optional[Guest] = None
        self.cfg = Config()
        self.aux_cfg = Config("auxiliary")
        self.storage = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(self.task.id))
        self.screenshot_path = os.path.join(self.storage, "shots")
        self.num_screenshots = 0
        self.binary = ""
        self.interface = None
        self.rt_table = None
        self.route = None
        self.rooter_response = ""
        self.reject_segments = None
        self.reject_hostports = None
        self.no_local_routing = None
        # per-task [nexthop] binding (None unless this task is bound to a gateway profile)
        self.nexthop_id = None
        self.nexthop_interface = None
        self.nexthop_rt_table = None
        self.nexthop_priority = None
        self.guest_manager: Optional[GuestManager] = None
        self.guest_started_on: Optional[datetime.datetime] = None
        self.stuck_vm_killed: bool = False

    def _db_unit(
        self,
        fn: Callable[[], Any],
        desc: str,
        redact_error: Optional[Callable[[BaseException], str]] = None,
    ) -> Any:
        """Run fn() in its own transaction, retried once on a lost DB connection."""
        return run_db_unit(self.db, fn, desc, logger=self.log, redact_error=redact_error)

    @main_thread_only
    def prepare_task_and_machine_to_start(self) -> None:
        """If the task doesn't use a machine, just set its state to running.
        Otherwise, update the task and machine in the database so that the
        task is running, the machine is locked and assigned to the task, and
        create a Guest row for the analysis.
        """
        self.db.set_task_status(self.task, TASK_RUNNING)
        if self.machine and self.machinery_manager:
            self.db.assign_machine_to_task(self.task, self.machine)
            self.db.lock_machine(self.machine)
            self.guest = self.db.create_guest(
                self.machine,
                self.machinery_manager.machinery.__class__.__name__,
                self.task,
            )

    def init_storage(self):
        """Initialize analysis storage folder."""
        # If the analysis storage folder already exists, we need to abort the
        # analysis or previous results will be overwritten and lost.
        if path_exists(self.storage):
            self.log.error("Analysis results folder already exists at path '%s', analysis aborted", self.storage)
            return False

        # If we're not able to create the analysis storage folder, we have to
        # abort the analysis.
        try:
            create_folder(folder=self.storage)
        except CuckooOperationalError:
            self.log.error("Unable to create analysis folder %s", self.storage)
            return False

        return True

    def check_file(self, sha256):
        """Checks the integrity of the file to be analyzed."""
        with self.db.transaction():
            sample = self.db.view_sample(self.task.sample_id)

        if sample and sha256 != sample.sha256:
            self.log.error("Target file has been modified after submission: '%s'", convert_to_printable(self.task.target))
            return False

        return True

    def store_file(self, sha256):
        """Store a copy of the file being analyzed."""
        if not path_exists(self.task.target):
            self.log.error(
                "The file to analyze does not exist at path '%s', analysis aborted", convert_to_printable(self.task.target)
            )
            return False

        binaries_dir = os.path.join(CUCKOO_ROOT, "storage", "binaries")
        self.binary = os.path.join(binaries_dir, sha256)

        if path_exists(self.binary):
            self.log.info("File already exists at '%s'", self.binary)
        else:
            path_mkdir(binaries_dir, exist_ok=True)
            # TODO: do we really need to abort the analysis in case we are not able to store a copy of the file?
            try:
                shutil.copy(self.task.target, self.binary)
            except (IOError, shutil.Error):
                self.log.error(
                    "Unable to store file from '%s' to '%s', analysis aborted",
                    self.task.target,
                    self.binary,
                )
                return False

        try:
            new_binary_path = os.path.join(self.storage, "binary")
            if hasattr(os, "symlink"):
                os.symlink(self.binary, new_binary_path)
            else:
                shutil.copy(self.binary, new_binary_path)
        except (AttributeError, OSError) as e:
            self.log.error("Unable to create symlink/copy from '%s' to '%s': %s", self.binary, self.storage, e)

        return True

    def screenshot_machine(self):
        if not self.cfg.cuckoo.machinery_screenshots:
            return
        if self.machinery_manager is None or self.machine is None:
            self.log.error("screenshot not possible, no machine is used for this analysis")
            return

        # same format and filename approach here as VM-based screenshots
        self.num_screenshots += 1
        screenshot_filename = f"{str(self.num_screenshots).rjust(4, '0')}.jpg"
        screenshot_path = os.path.join(self.screenshot_path, screenshot_filename)
        try:
            self.machinery_manager.machinery.screenshot(self.machine.label, screenshot_path)
        except Exception as err:
            self.log.warning("Failed to take screenshot of %s: %s", self.machine.label, err)
            self.num_screenshots -= 1

    def build_options(self):
        """Generate analysis options.
        @return: options dict.
        """
        options = {
            "id": self.task.id,
            "ip": self.machine.resultserver_ip,
            "port": self.machine.resultserver_port,
            "category": self.task.category,
            "target": self.task.target,
            "package": self.task.package,
            "options": self.get_machine_specific_options(self.task.options),
            "enforce_timeout": self.task.enforce_timeout,
            "clock": self.task.clock,
            "terminate_processes": self.cfg.cuckoo.terminate_processes,
            "upload_max_size": self.cfg.resultserver.upload_max_size,
            "do_upload_max_size": int(self.cfg.resultserver.do_upload_max_size),
            "enable_trim": int(Config("web").general.enable_trim),
            "timeout": self.task.timeout or self.cfg.timeouts.default,
        }

        if self.cfg.agent_security.agent_auth:
            # Fresh per task: the guest agent is given it at pinning and the analyzer reads it from
            # analysis.conf, so only the analyzer can set the analysis status.
            options["token"] = secrets.token_hex(32)

        if self.task.category == "file":
            file_obj = File(self.task.target)
            options["file_name"] = file_obj.get_name()
            options["file_type"] = file_obj.get_type()
            # if it's a PE file, collect export information to use in more smartly determining the right package to use
            with PortableExecutable(self.task.target) as pe:
                options["exports"] = pe.get_dll_exports()
            del file_obj

        # options from auxiliary.conf
        for plugin in self.aux_cfg.auxiliary_modules.keys():
            options[plugin] = self.aux_cfg.auxiliary_modules[plugin]

        return options

    def category_checks(self) -> Optional[bool]:
        if self.task.category in ("file", "pcap", "static"):
            try:
                sha256 = File(self.task.target).get_sha256()
            except FileNotFoundError:
                # Happens when cleaner deleted target file
                self.log.error("File %s missed", self.task.target)
                return False
            # Check whether the file has been changed for some unknown reason.
            # And fail this analysis if it has been modified.
            if not self.check_file(sha256):
                self.log.debug("check file")
                return False

            # Store a copy of the original file.
            if not self.store_file(sha256):
                self.log.debug("store file")
                return False

        if self.task.category in ("pcap", "static"):
            if self.task.category == "pcap":
                if hasattr(os, "symlink"):
                    os.symlink(self.binary, os.path.join(self.storage, "dump.pcap"))
                else:
                    shutil.copy(self.binary, os.path.join(self.storage, "dump.pcap"))
            # create the logs/files directories as normally the resultserver would do it
            for dirname in ("logs", "files", "aux"):
                try:
                    path_mkdir(os.path.join(self.storage, dirname))
                except Exception:
                    self.log.debug("Failed to create folder %s", dirname)
            return True

        return None

    @contextlib.contextmanager
    def machine_running(self) -> Generator[None, None, None]:
        assert self.machinery_manager and self.machine and self.guest

        is_dead = False
        task_id = self.task.id
        guest_id = self.guest.id
        machine_label = self.machine.label
        machine_name = self.machine.name
        machinery = self.machinery_manager.machinery
        bind_fn = getattr(machinery, "bind_vnc_task", None)
        bound_vnc_task = False
        try:
            if callable(bind_fn):
                bind_res = bind_fn(machine_label, task_id)
                bound_vnc_task = True if bind_res is None else bool(bind_res)
            try:
                self.machinery_manager.start_machine(self.machine)
            finally:
                if bound_vnc_task and callable(getattr(machinery, "unbind_vnc_task", None)):
                    machinery.unbind_vnc_task(machine_label)

            if not bound_vnc_task and callable(getattr(machinery, "get_vnc_password", None)):
                vnc_password = machinery.get_vnc_password(machine_label)
                if vnc_password:
                    try:
                        persisted = self._db_unit(
                            lambda: self.db.set_vnc_password(task_id, vnc_password),
                            f"persist vnc_password for task {task_id}",
                            redact_error=lambda err: str(err).replace(vnc_password, "<redacted>"),
                        )
                        if persisted is False:
                            raise CuckooMachineError(
                                f"Unable to persist per-task VNC password for task {task_id}"
                            )
                    except Exception as err:
                        with contextlib.suppress(Exception):
                            machinery.stop(machine_label)
                        if isinstance(err, CuckooMachineError):
                            raise
                        safe_err = str(err).replace(vnc_password, "<redacted>")
                        raise CuckooMachineError(
                            f"Unable to persist per-task VNC password for task {task_id}: {safe_err}"
                        ) from None

            yield

            # Take a memory dump of the machine before shutting it off.
            self.dump_machine_memory()

            self.machinery_manager.dead_count.pop(machine_name, None)

        except (CuckooMachineError, CuckooGuestCriticalTimeout) as e:
            is_dead = True
            # This machine has turned dead, so we'll throw an exception
            # which informs the AnalysisManager that it should analyze
            # this task again with another available machine.
            self.log.error("%s", e)
            if callable(getattr(machinery, "clear_vnc_password", None)):
                machinery.clear_vnc_password(machine_label)

            self.machinery_manager.register_dead_machine(machine_name)

            # Remove the guest from the database, so that we can assign a
            # new guest when the task is being analyzed with another machine.
            def _forget_dead_machine():
                self.db.guest_remove(guest_id)
                self.db.clear_vnc_password(task_id)
                # Re-read: after a retry the session that loaded self.task is gone.
                self.db.assign_machine_to_task(self.db.view_task(task_id), None)
                # Deleted, not left locked: a locked machine counts towards max_machines_count
                # and keeps x86 tasks from running on a free x64 machine.
                self.machinery_manager.machinery.delete_machine(machine_name)

            self._db_unit(_forget_dead_machine, f"dead machine cleanup for {machine_name}")
            self.machinery_manager.schedule_dead_machine_retry(machine_name)

            # Remove the analysis directory that has been created so
            # far, as perform_analysis() is going to be doing that again.
            shutil.rmtree(self.storage)

            raise CuckooDeadMachine(machine_name) from e
        finally:
            if not is_dead:
                try:
                    self.machinery_manager.stop_machine(self.machine)
                except CuckooMachineError as e:
                    self.log.warning("Unable to stop machine %s: %s", machine_label, e)
                except Exception as e:
                    self.log.error("Unexpected error stopping machine %s: %s", machine_label, e)

                try:
                    self._db_unit(
                        lambda: self.db.clear_vnc_password(task_id),
                        f"clear vnc_password for task {task_id}",
                    )
                except Exception as e:
                    self.log.error("Failed to clear VNC password for task %s in database: %s", task_id, e)

                try:
                    # Release the analysis machine, but only if the machine is not dead.
                    # unlock_machine() merges, so the (possibly detached) self.machine is safe to reuse on retry.
                    self._db_unit(
                        lambda: self.machinery_manager.machinery.release(self.machine),
                        f"release of machine {machine_label}",
                    )
                except CuckooMachineError as e:
                    self.log.error(
                        "Unable to release machine %s, reason %s. You might need to restore it manually",
                        machine_label,
                        e,
                    )
                except Exception as e:
                    self.log.error("Failed to release machine %s in database: %s", machine_label, e)

    def dump_machine_memory(self) -> None:
        if not self.cfg.cuckoo.memory_dump and not self.task.memory:
            return
        if getattr(self, "stopped_by_user", False):
            self.log.info("Skipping machine memory dump for task #%s (stopped early by user)", self.task.id)
            return
        if getattr(self, "stuck_vm_killed", False):
            self.log.info("Skipping machine memory dump for task #%s (killed by stuck-VM watchdog)", self.task.id)
            return

        assert self.machinery_manager and self.machine

        try:
            dump_path = get_memdump_path(self.task.id)
            need_space, space_available = free_space_monitor(os.path.dirname(dump_path), return_value=True)
            if need_space:
                self.log.error("Not enough free disk space! Could not dump ram (Only %d MB!)", space_available)
            else:
                self.machinery_manager.machinery.dump_memory(self.machine.label, dump_path)
        except NotImplementedError:
            self.log.error("The memory dump functionality is not available for the current machine manager")

        except CuckooMachineError as e:
            self.log.exception(str(e))

    @contextlib.contextmanager
    def result_server(self) -> Generator[None, None, None]:
        try:
            ResultServer().add_task(self.task, self.machine)
        except Exception as e:
            self.log.exception("Failed to add task to result-server")
            if self.error_queue and not isinstance(e, CuckooOperationalError):
                self.error_queue.put(e)
            raise
        try:
            yield
        finally:
            # After all this, we can make the ResultServer forget about the
            # internal state for this analysis task.
            ResultServer().del_task(self.task, self.machine)

    @contextlib.contextmanager
    def network_routing(self) -> Generator[None, None, None]:
        try:
            # route_network() is inside the try so a failure part-way through setup (e.g. a rooter
            # timeout) still tears down whatever was already applied. The rooter handles commands
            # sequentially, so a disable queued after a timed-out enable is executed after it.
            self.route_network()
            yield
        finally:
            # Drop the network routing rules if any. Teardown errors are logged, not raised, so they
            # neither mask an exception from the analysis nor fail an analysis that already completed.
            try:
                self.unroute_network()
            except CuckooRooterError as e:
                self.log.error("Failed to fully unroute network: %s", e)
            except Exception:
                self.log.exception("Unexpected error while unrouting network")

    @property
    def effective_route(self) -> Optional[str]:
        """Effective runtime route applied by route_network() (concrete nexthop gateway if bound)."""
        return self.nexthop_id or self.route

    def _record_effective_route(self) -> None:
        """Persist the resolved effective route into task.attributes without mutating tasks.route."""
        effective = normalize_task_route(self.effective_route)
        if not effective:
            return
        if hasattr(self.task, "set_attribute"):
            self.task.set_attribute("effective_route", effective)
        task_id = getattr(self.task, "id", None)
        db = getattr(self, "db", None)
        if db is not None and hasattr(db, "set_task_attribute") and task_id:
            try:
                self._db_unit(
                    lambda: db.set_task_attribute(task_id, "effective_route", effective),
                    f"record effective_route for task {task_id}",
                )
            except Exception as e:
                self.log.warning("Failed to record effective_route '%s' for task %s: %s", effective, task_id, e)

    @contextlib.contextmanager
    def run_auxiliary(self) -> Generator[None, None, None]:
        aux = RunAuxiliary(task=self.task, machine=self.machine, route=self.effective_route)

        aux.start()

        try:
            yield
        finally:
            aux.stop()

    def run_analysis_on_guest(self) -> bool:
        # Generate the analysis configuration file.
        options = self.build_options()

        guest_manager = GuestManager(self.machine.name, self.machine.ip, self.machine.platform, self.task.id, self)
        self.guest_manager = guest_manager

        # Read/store VNC port outside _db_unit so libvirt/SSH XMLDesc RPCs never hold a DB transaction open.
        machinery = self.machinery_manager.machinery
        if Config("web").guacamole.enabled and hasattr(machinery, "store_vnc_port"):
            machinery.store_vnc_port(self.machine.label, self.task.id)

        def _prepare_guest_start():
            clock = self.db.update_clock(self.task.id)
            self.db.guest_set_status(self.task.id, "starting")
            return clock

        options["clock"] = self._db_unit(_prepare_guest_start, f"guest start preparation for task {self.task.id}")
        try:
            guest_manager.start_analysis(options)
        except Exception:
            with contextlib.suppress(Exception):
                guest_manager.set_status_in_db("failed")
            raise
        self.guest_started_on = _utcnow_naive()
        try:
            if self.stuck_vm_killed:
                guest_manager.set_status_in_db("failed")
                return False
            current_status = guest_manager.get_status_from_db()
            if current_status == "failed":
                return False
            if current_status == "starting":
                guest_manager.set_status_in_db("running")
                guest_manager.wait_for_completion()
                if self.stuck_vm_killed:
                    guest_manager.set_status_in_db("failed")
                    return False
                post_status = guest_manager.get_status_from_db()
                if post_status == "stopping":
                    self.stopped_by_user = True
                elif post_status == "failed":
                    return False
            elif current_status == "stopping":
                self.stopped_by_user = True
            if self.stuck_vm_killed:
                guest_manager.set_status_in_db("failed")
                return False
            guest_manager.set_status_in_db("stopping")
        except Exception as e:
            self.log.exception("Unknown exception waiting for guest completion: %s", str(e))
            with contextlib.suppress(Exception):
                guest_manager.set_status_in_db("failed")
            return False

        return True

    def perform_analysis(self) -> bool:
        """Start analysis."""
        succeeded = False
        self.socks5s = _load_socks5_operational()

        # Initialize the analysis folders.
        if not self.init_storage():
            self.log.debug("Failed to initialize the analysis folder")
            return False

        # File hashing/copying happens here: no transaction around it (check_file opens its own).
        category_early_escape = self.category_checks()
        if isinstance(category_early_escape, bool):
            return category_early_escape

        # At this point, we're sure that this analysis requires a machine.
        assert self.machinery_manager and self.machine and self.guest

        self.machinery_manager.scale_pool(self.machine)

        self.log.info("Starting analysis of %s '%s'", self.task.category.upper(), convert_to_printable(self.task.target))

        with self.machine_running(), self.result_server(), self.network_routing(), self.run_auxiliary():
            try:
                guest_ok = self.run_analysis_on_guest()
            except CuckooGuestError as e:
                self.log.exception(str(e))
            else:
                succeeded = guest_ok is not False
            finally:
                def _stop_guest():
                    self.db.guest_stop(self.guest.id)
                    self.db.delete_guac_sessions_for_task(self.task.id)
                    self.db.clear_vnc_password(self.task.id)

                try:
                    self._db_unit(_stop_guest, f"guest_stop for guest {self.guest.id}")
                except Exception as e:
                    self.log.error("Failed to stop guest %s in database: %s", self.guest.id, e)

        return succeeded

    def launch_analysis(self) -> None:
        success = False
        try:
            success = self.perform_analysis()
        except CuckooDeadMachine:
            try:
                # Put the task back in pending so that the schedule can attempt to choose a new machine.
                self._db_unit(lambda: self.db.set_status(self.task.id, TASK_PENDING), f"set TASK_PENDING for task {self.task.id}")
            except Exception as e:
                self.log.error("Failed to set task %s to pending: %s", self.task.id, e)
            raise
        except Exception as e:
            if isinstance(e, CuckooRooterError):
                # Expected operational failure (rooter timeout/error): the message is enough.
                self.log.error("Rooter error during analysis: %s", e)
            else:
                self.log.exception("Unexpected exception during analysis: %s", e)

            def _mark_failed():
                self.db.set_status(self.task.id, TASK_FAILED_ANALYSIS)
                if self.machine:
                    self.db.unlock_machine(self.machine)

            try:
                self._db_unit(_mark_failed, f"set TASK_FAILED_ANALYSIS for task {self.task.id}")
            except Exception as set_status_err:
                self.log.error("Failed to set task %s to failed: %s", self.task.id, set_status_err)
            raise
        else:
            def _mark_completed():
                self.db.set_status(self.task.id, TASK_COMPLETED)
                # Need to be release on unsucess
                if not success and self.machine:
                    self.db.unlock_machine(self.machine)

            try:
                self._db_unit(_mark_completed, f"set TASK_COMPLETED for task {self.task.id}")
            except Exception as e:
                self.log.error("Failed to set task %s to completed in database: %s", self.task.id, e)
            else:
                self.log.info("Completed analysis %ssuccessfully.", "" if success else "un")

            self.update_latest_symlink()

    def update_latest_symlink(self):
        # We make a symbolic link ("latest") which links to the latest analysis this is useful for debugging purposes.
        # This is only supported under systems that support symbolic links.
        if not hasattr(os, "symlink"):
            return

        latest = os.path.join(CUCKOO_ROOT, "storage", "analyses", "latest")

        # First we have to remove the existing symbolic link, then we have to create the new one.
        # Deal with race conditions using a lock.
        with latest_symlink_lock:
            try:
                # As per documentation, lexists() returns True for dead symbolic links.
                if os.path.lexists(latest):
                    path_delete(latest)

                os.symlink(self.storage, latest)
            except OSError as e:
                self.log.warning("Error pointing latest analysis symlink: %s", e)

    def run(self):
        """Run manager thread."""
        machine_label = self.machine.label if self.machine else None
        with log_task_context(task_id=self.task.id, main_task_id=self.main_task_id, machine=machine_label):
            try:
                self.launch_analysis()
            except (CuckooDeadMachine, CuckooMachineError) as e:
                self.log.error("failure in AnalysisManager.run: %s", e)
            except CuckooRooterError:
                # Already logged by launch_analysis().
                pass
            except Exception:
                self.log.exception("failure in AnalysisManager.run")
            else:
                self.log.info("analysis procedure completed")
            finally:
                if self.done_callback:
                    self.done_callback(self)

    def _rooter_optional_and_unavailable(self, response) -> bool:
        """True when the rooter is not running and neither the task route nor routing.conf requires it."""
        if not (response and response.get(ROOTER_UNAVAILABLE)):
            return False
        if str(self.route).lower() not in ("none", "false"):
            return False
        return not rooter_required()

    def _rooter_response_check(self):
        if self.rooter_response and self.rooter_response["exception"] is not None:
            raise CuckooRooterError(f"Error execution rooter command: {self.rooter_response['exception']}")

    def _resolve_nexthop(self, routing):
        """Resolve self.route to a LIVE gateway profile and bind this task to it.

        Returns True if it OWNS the route (bound a profile); False if the id is
        unresolved/typo'd or the pool is empty/all-down, in which case it forces
        self.route="drop" so the existing none/drop/false dispatch drops the VM
        (review B1: never fall through to host default forwarding).

        Always sets self.interface = None and self.rt_table = None so the generic
        forward/srcroute block is skipped (review H2 option b) regardless of outcome.
        """
        self.interface = None  # nexthop owns enable/disable; skip the generic block
        self.rt_table = None
        # Clear any binding a PRIOR resolve left, so a failure path here (route -> "drop") cannot
        # leave a stale self.nexthop_* that _dispatch_nexthop would still install -- fail-open on
        # route_network re-entry / machine retry (Copilot).
        self.nexthop_id = self.nexthop_interface = self.nexthop_rt_table = self.nexthop_priority = None
        # Resolve the selector, FAILING CLOSED on a typo'd/unknown route (review B1 + gemini #14):
        #  - an explicit gateway id, or a policy token (roundrobin/random), selects directly;
        #  - ONLY the node's configured DEFAULT route falls back to default_policy;
        #  - anything else (a typo'd/unconfigured id like "gw9"/"vpn9") DROPS rather than
        #    silently egressing via some live gateway (that would be an isolation-boundary bypass).
        # A reserved route (none/drop/false/internet/tor/inetsim) must NEVER resolve to a gateway
        # even if it is the configured default — those are owned by earlier route_network branches;
        # reaching here with one means drop, not gateway (gemini #15 security-critical).
        if str(self.route).lower() in ("none", "drop", "false", "internet", "tor", "inetsim"):
            self.route = "drop"
            return False
        if self.route in gateways or self.route in ("roundrobin", "random"):
            sel = self.route
        elif self.route == "nexthop" or self.route == normalize_task_route(routing.routing.route):
            # the "nexthop" sentinel (explicit) OR the node's configured default route falls back
            # to default_policy and picks from the live pool. "nexthop" is a reserved token (a
            # [gwX] may not be named it), so this is not the gemini-#15 typo'd-route leak.
            sel = routing.nexthop.default_policy
        else:
            self.route = "drop"
            return False
        profile = _select_gateway(sel)
        if profile is None:
            # empty/all-down pool => FAIL CLOSED (review B1)
            self.route = "drop"
            return False
        self.nexthop_id = profile.name
        self.nexthop_interface = str(profile.interface)
        self.nexthop_rt_table = str(profile.rt_table)
        # deterministic per-task priority: 10000 + last octet of the VM IP (review M6).
        # Unique within one guest /24 (the shipped vm_net); across multiple /24s two VMs
        # could share a priority number but keep distinct `from <vm_ip>` selectors, so no
        # leak — teardown's by-priority band sweep still clears them all.
        self.nexthop_priority = str(10000 + int(self.machine.ip.rsplit(".", 1)[1]))
        return True

    def _dispatch_nexthop(self):
        """Issue the per-task nexthop bind (source rule + SNAT). No-op unless this
        task is bound to a gateway profile. Every rooter arg is str() (review B3)."""
        if not self.nexthop_id:
            return
        self.rooter_response = rooter(
            "nexthop_enable",
            str(self.machine.ip),
            str(self.machine.interface),   # guest ingress bridge -- constrains forwarding (anti-spoof)
            self.nexthop_interface,
            self.nexthop_rt_table,
            self.nexthop_priority,
        )
        self._rooter_response_check()

    def _unroute_nexthop(self):
        """Mirror-teardown the per-task bind with the PERSISTED self.nexthop_* tuple;
        never re-run the selector (review M5). No-op unless bound to a gateway."""
        if not self.nexthop_id:
            return
        self.rooter_response = rooter(
            "nexthop_disable",
            str(self.machine.ip),
            str(self.machine.interface),   # mirror the ingress bridge enable used (persisted machine)
            self.nexthop_interface,
            self.nexthop_rt_table,
            self.nexthop_priority,
        )
        self._rooter_response_check()

    def route_network(self):
        """Enable network routing if desired."""
        # Determine the desired routing strategy (none, internet, VPN).
        routing = Config("routing")
        self.route = resolve_task_route(self.task.route, routing)

        if is_no_route(self.route):
            self.interface = None
            self.rt_table = None
        elif self.route.lower() == "inetsim":
            self.route = "inetsim"
            self.interface = routing.inetsim.interface
        elif self.route.lower() == "tor":
            self.route = "tor"
            self.interface = routing.tor.interface
        elif self.route.lower() == "internet" and routing.routing.internet and str(routing.routing.internet).lower() not in ("none", "false"):
            self.route = "internet"
            self.interface = routing.routing.internet
            self.rt_table = routing.routing.rt_table
            self.no_local_routing = routing.routing.no_local_routing and not routing.routing.nat
            if routing.routing.reject_segments != "none":
                self.reject_segments = routing.routing.reject_segments
            if routing.routing.reject_hostports != "none":
                self.reject_hostports = str(routing.routing.reject_hostports)
        elif self.route in vpns:
            self.interface = vpns[self.route].interface
            self.rt_table = vpns[self.route].rt_table
        elif self.route in self.socks5s:
            self.interface = ""
        elif isinstance(self.route, str) and self.route[:3] == "tun" and is_network_interface(self.route):
            # tunnel interface starts with "tun" and interface exists on machine. Checked BEFORE
            # the nexthop branch: _resolve_nexthop rewrites self.route="drop" for any route it does
            # not own, which would otherwise clobber an explicit tunX route into a drop when
            # [nexthop] is enabled (Copilot). Legacy explicit routes win over nexthop resolution.
            self.interface = self.route
        elif _nexthop_enabled(routing):
            # When [nexthop] is enabled it OWNS every route not claimed by a legacy branch above:
            # it binds a gateway profile (setting self.nexthop_* and self.interface=None so the
            # generic forward/srcroute block is skipped) or, for an unresolved/typo'd id, forces
            # self.route="drop". Consuming the route here (rather than an `and`-guarded `pass`)
            # means a nexthop-dropped task falls into the none/drop/false dispatch below and fails
            # closed cleanly, instead of the misleading "Unknown ... ignoring routing" else (Copilot).
            self._resolve_nexthop(routing)
        else:
            self.log.warning("Unknown network routing destination specified, ignoring routing for this analysis: %s", self.route)
            self.interface = None
            self.rt_table = None

        # Check if the network interface is still available. If a VPN dies for
        # some reason, its tunX interface will no longer be available.
        # rooter() returns a dict, so check for a rooter error first and then test "output".
        if self.interface:
            self.rooter_response = rooter("nic_available", self.interface)
            if self.rooter_response and self.rooter_response.get("exception") is not None:
                self.route = None
                self.interface = None
                self.rt_table = None
                self.no_local_routing = False
                self._rooter_response_check()
            if not (self.rooter_response and self.rooter_response.get("output")):
                self.log.error(
                    "The network interface '%s' configured for this analysis is "
                    "not available at the moment, switching to route=none mode",
                    self.interface,
                )
                self.route = "none"
                self.interface = None
                self.rt_table = None
                self.no_local_routing = False

        if self.route == "inetsim":
            self.rooter_response = rooter(
                "inetsim_enable",
                self.machine.ip,
                str(routing.inetsim.server),
                str(routing.inetsim.dnsport),
                str(self.machine.resultserver_port),
                str(routing.inetsim.ports),
            )

        elif self.route == "tor":
            self.rooter_response = rooter(
                "socks5_enable",
                self.machine.ip,
                str(self.machine.resultserver_port),
                str(routing.tor.dnsport),
                str(routing.tor.proxyport),
            )

        elif self.route in self.socks5s:
            self.rooter_response = rooter(
                "socks5_enable",
                self.machine.ip,
                str(self.machine.resultserver_port),
                str(self.socks5s[self.route]["dnsport"]),
                str(self.socks5s[self.route]["port"]),
            )
            self._rooter_response_check()
            self.rooter_response = rooter("libvirt_fwo_enable", self.machine.interface, self.machine.ip)

        elif is_no_route(self.route):
            self.rooter_response = rooter("drop_enable", self.machine.ip, str(self.machine.resultserver_port))
            if self._rooter_optional_and_unavailable(self.rooter_response):
                # Default configuration: no rooter is running and none is required, so there are no drop rules to apply.
                self.rooter_response = None
        elif isinstance(self.route, str) and self.route[:3] == "tun" and is_network_interface(self.route):
            self.log.info("Network interface %s is tunnel", self.interface)
            self.rooter_response = rooter("interface_route_tun_enable", self.machine.ip, self.route, str(self.task.id))

        self._rooter_response_check()

        # nexthop bind (self.interface is None for a gateway route, so the generic
        # block below is skipped; this issues the per-task source rule + SNAT).
        self._dispatch_nexthop()

        # check if the interface is up
        if HAVE_NETWORKIFACES and routing.routing.verify_interface and self.interface and self.interface not in network_interfaces:
            self.log.info("Network interface %s not found, falling back to dropping network traffic", self.interface)
            self.interface = None
            self.rt_table = None
            self.route = "drop"

        if self.interface:
            self.rooter_response = rooter("libvirt_fwo_enable", self.machine.interface, self.machine.ip)
            self._rooter_response_check()
            if self.no_local_routing:
                input_interface = "dirty-line"
                # Traffic from lan to machine
                self.rooter_response = rooter(
                    "forward_enable", input_interface, self.machine.interface, "0.0.0.0/0", self.machine.ip
                )
                self._rooter_response_check()
            else:
                input_interface = self.machine.interface
            # Traffic outbound from machine
            self.rooter_response = rooter("forward_enable", input_interface, self.interface, self.machine.ip)
            self._rooter_response_check()
            if self.reject_segments:
                self.rooter_response = rooter(
                    "forward_reject_enable", self.machine.interface, self.interface, self.machine.ip, self.reject_segments
                )
                self._rooter_response_check()
            if self.no_local_routing:
                # Need for forward traffic between sandbox and CAPE
                self.rooter_response = rooter(
                    "forward_enable",
                    input_interface,
                    self.interface,
                    self.machine.ip,
                    self.cfg.resultserver.ip,
                    "tcp",
                    str(self.machine.resultserver_port),
                )
                self._rooter_response_check()
                self.rooter_response = rooter(
                    "forward_enable", input_interface, self.machine.interface, self.cfg.resultserver.ip, self.machine.ip
                )
                self._rooter_response_check()
            if self.reject_hostports:
                self.rooter_response = rooter(
                    "hostports_reject_enable", self.machine.interface, self.machine.ip, self.reject_hostports
                )
                self._rooter_response_check()

        self.log.info("Enabled route '%s'.", self.effective_route)

        if self.no_local_routing:
            self.rooter_response = rooter("add_dev_to_vrf", self.machine.interface)
            self._rooter_response_check()
        elif self.rt_table:
            self.rooter_response = rooter("srcroute_enable", self.rt_table, self.machine.ip)
            self._rooter_response_check()

        self._record_effective_route()

    def unroute_network(self):
        """Disable network routing.

        Best effort: every teardown command is sent even if an earlier one fails, so one rooter
        timeout or error cannot leave the remaining rules for this VM in place for the next task.
        All failures are collected and raised together as a single CuckooRooterError at the end.
        """
        routing = Config("routing")
        errors = []

        def disable(command, *args):
            self.rooter_response = rooter(command, *args)
            if self._rooter_optional_and_unavailable(self.rooter_response):
                # Nothing was applied without a rooter, so there is nothing to tear down.
                return
            if self.rooter_response and self.rooter_response.get("exception") is not None:
                errors.append(f"{command}: {self.rooter_response['exception']}")

        if self.interface:
            disable("libvirt_fwo_disable", self.machine.interface, self.machine.ip)
            if self.no_local_routing:
                input_interface = "dirty-line"
                # Traffic from lan to machine
                disable("forward_disable", input_interface, self.machine.interface, "0.0.0.0/0", self.machine.ip)
            else:
                input_interface = self.machine.interface
            # Traffic outbound from machine
            disable("forward_disable", input_interface, self.interface, self.machine.ip)
            if self.reject_segments:
                disable("forward_reject_disable", self.machine.interface, self.interface, self.machine.ip, self.reject_segments)
            if self.no_local_routing:
                disable(
                    "forward_disable",
                    input_interface,
                    self.interface,
                    self.machine.ip,
                    self.cfg.resultserver.ip,
                    "tcp",
                    str(self.machine.resultserver_port),
                )
                disable("forward_disable", input_interface, self.machine.interface, self.cfg.resultserver.ip, self.machine.ip)
            if self.reject_hostports:
                disable("hostports_reject_disable", self.machine.interface, self.machine.ip, self.reject_hostports)
            self.log.info("Disabled route '%s'", self.effective_route)

        if self.no_local_routing:
            disable("delete_dev_from_vrf", self.machine.interface)
        elif self.rt_table:
            disable("srcroute_disable", self.rt_table, self.machine.ip)

        route_lower = self.route.lower() if isinstance(self.route, str) else ""
        if route_lower == "inetsim":
            disable(
                "inetsim_disable",
                self.machine.ip,
                routing.inetsim.server,
                str(routing.inetsim.dnsport),
                str(self.machine.resultserver_port),
                str(routing.inetsim.ports),
            )

        elif route_lower == "tor":
            disable(
                "socks5_disable",
                self.machine.ip,
                str(self.machine.resultserver_port),
                str(routing.tor.dnsport),
                str(routing.tor.proxyport),
            )

        elif self.route in self.socks5s:
            disable(
                "socks5_disable",
                self.machine.ip,
                str(self.machine.resultserver_port),
                str(self.socks5s[self.route]["dnsport"]),
                str(self.socks5s[self.route]["port"]),
            )
            disable("libvirt_fwo_disable", self.machine.interface, self.machine.ip)

        elif self.route is not None and is_no_route(self.route):
            disable("drop_disable", self.machine.ip, str(self.machine.resultserver_port))
        elif isinstance(self.route, str) and self.route[:3] == "tun":
            self.log.info("Disable tunnel interface: %s", self.interface)
            disable("interface_route_tun_disable", self.machine.ip, self.route, str(self.task.id))

        # nexthop teardown with the PERSISTED tuple (the generic disable block above
        # was skipped because self.interface is None). No-op unless bound (review M5).
        try:
            self._unroute_nexthop()
        except CuckooRooterError as e:
            errors.append(str(e))

        if errors:
            raise CuckooRooterError("Error execution rooter command(s): " + "; ".join(errors))

    def get_machine_specific_options(self, task_opts: str) -> str:
        """This function may be used to return an updated version of the
        provided options string based on the machine that has been selected
        (self.machine).
        """
        return task_opts
