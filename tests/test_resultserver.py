import errno
import fcntl
import logging
import os
import sys
import types
from unittest.mock import MagicMock

import pytest

import cuckoo as cuckoo_mod
from lib.cuckoo.common.dictionary import Dictionary
from lib.cuckoo.common.exceptions import CuckooCriticalError, CuckooStartupError
from lib.cuckoo.common.utils import Singleton
import lib.cuckoo.core.resultserver as rs_mod


class _FakeSocket:
    def __init__(self, bind_behaviors, listen_error=None):
        self._bind_behaviors = bind_behaviors
        self._listen_error = listen_error
        self.closed = False
        self.bound_addr = None
        self.listened = False
        self.options = []

    def setsockopt(self, level, optname, value):
        self.options.append((level, optname, value))

    def bind(self, addr):
        action = self._bind_behaviors.pop(0) if self._bind_behaviors else None
        if isinstance(action, BaseException):
            raise action
        self.bound_addr = addr

    def getsockname(self):
        return self.bound_addr

    def listen(self, backlog):
        if self._listen_error is not None:
            raise self._listen_error
        self.listened = True

    def close(self):
        self.closed = True


def _make_cfg(**overrides):
    rs_cfg = Dictionary(
        {
            "ip": "192.168.1.1",
            "port": 2042,
            "pool_size": 0,
            "force_port": True,
            "multiworker": False,
            "base_port": 2042,
            "bind_retries": 2,
            "bind_retry_delay": 0.1,
        }
    )
    rs_cfg.update(overrides)
    return Dictionary({"resultserver": rs_cfg})


def test_legacy_bind_retries_and_succeeds_after_transient_eaddrinuse(monkeypatch):
    created_sockets = []
    bind_plan = [
        OSError(errno.EADDRINUSE, "Address already in use"),
        OSError(errno.EADDRINUSE, "Address already in use"),
        None,
    ]
    sleeps = []

    def fake_socket(*_args, **_kwargs):
        s = _FakeSocket(bind_plan)
        created_sockets.append(s)
        return s

    monkeypatch.setattr(rs_mod, "cfg", _make_cfg(bind_retries=3, bind_retry_delay=0.25))
    monkeypatch.setattr(rs_mod, "categories_need_VM", True)
    monkeypatch.setattr(rs_mod.gevent.socket, "socket", fake_socket)
    monkeypatch.setattr(rs_mod.time, "sleep", sleeps.append)
    monkeypatch.setattr(rs_mod, "Thread", lambda target, args: MagicMock())
    Singleton._instances.pop(rs_mod.ResultServer, None)

    try:
        server = rs_mod.ResultServer()
        assert server.port == 2042
        assert len(created_sockets) == 3
        assert created_sockets[0].closed is True
        assert created_sockets[1].closed is True
        assert created_sockets[2].closed is False
        assert created_sockets[2].listened is True
        assert sleeps == [0.25, 0.25]
    finally:
        rs_mod.ResultServer.shutdown_if_running()


def test_legacy_bind_eaddrinuse_raises_clean_startup_error_with_holder(monkeypatch):
    created_sockets = []
    bind_plan = [
        OSError(errno.EADDRINUSE, "Address already in use"),
        OSError(errno.EADDRINUSE, "Address already in use"),
    ]

    def fake_socket(*_args, **_kwargs):
        s = _FakeSocket(bind_plan)
        created_sockets.append(s)
        return s

    monkeypatch.setattr(rs_mod, "cfg", _make_cfg(bind_retries=1, bind_retry_delay=0.05))
    monkeypatch.setattr(rs_mod, "categories_need_VM", True)
    monkeypatch.setattr(rs_mod.gevent.socket, "socket", fake_socket)
    monkeypatch.setattr(rs_mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(rs_mod, "_describe_port_holder", lambda ip, port: "PID 4242 (python: python cuckoo.py)")
    Singleton._instances.pop(rs_mod.ResultServer, None)

    with pytest.raises(CuckooStartupError) as exc_info:
        rs_mod.ResultServer()

    err = exc_info.value
    msg = str(err)
    assert isinstance(err, CuckooCriticalError)
    assert err.__suppress_context__ is True
    assert "192.168.1.1:2042" in msg
    assert "PID 4242 (python: python cuckoo.py)" in msg
    assert "sudo systemctl stop cape.service" in msg
    assert "bailingThis" not in msg
    assert "run the just use" not in msg
    assert all(s.closed for s in created_sockets)
    assert rs_mod.ResultServer not in Singleton._instances


def test_legacy_bind_force_port_false_increments_port(monkeypatch):
    created_sockets = []
    bind_plan = [
        OSError(errno.EADDRINUSE, "Address already in use"),
        None,
    ]

    def fake_socket(*_args, **_kwargs):
        s = _FakeSocket(bind_plan)
        created_sockets.append(s)
        return s

    monkeypatch.setattr(rs_mod, "cfg", _make_cfg(force_port=False, bind_retries=2))
    monkeypatch.setattr(rs_mod, "categories_need_VM", True)
    monkeypatch.setattr(rs_mod.gevent.socket, "socket", fake_socket)
    monkeypatch.setattr(rs_mod, "Thread", lambda target, args: MagicMock())
    Singleton._instances.pop(rs_mod.ResultServer, None)

    try:
        server = rs_mod.ResultServer()
        assert server.port == 2043
        assert created_sockets[0].closed is True
        assert created_sockets[1].bound_addr == ("192.168.1.1", 2043)
    finally:
        rs_mod.ResultServer.shutdown_if_running()


def test_legacy_bind_eaddrnotavail_raises_clean_startup_error_and_closes_socket(monkeypatch):
    created_sockets = []
    bind_plan = [OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")]

    def fake_socket(*_args, **_kwargs):
        s = _FakeSocket(bind_plan)
        created_sockets.append(s)
        return s

    monkeypatch.setattr(rs_mod, "cfg", _make_cfg(bind_retries=2))
    monkeypatch.setattr(rs_mod, "categories_need_VM", True)
    monkeypatch.setattr(rs_mod.gevent.socket, "socket", fake_socket)
    Singleton._instances.pop(rs_mod.ResultServer, None)

    with pytest.raises(CuckooStartupError) as exc_info:
        rs_mod.ResultServer()

    msg = str(exc_info.value)
    assert "192.168.1.1:2042" in msg
    assert "informationOne" not in msg
    assert "cuckoo.conf.Make" not in msg
    assert created_sockets[0].closed is True


def test_resultserver_shutdown_if_running_closes_legacy_socket_and_clears_singleton(monkeypatch):
    sock = _FakeSocket([None])
    monkeypatch.setattr(rs_mod, "cfg", _make_cfg())
    monkeypatch.setattr(rs_mod, "categories_need_VM", True)
    monkeypatch.setattr(rs_mod.gevent.socket, "socket", lambda *_a, **_kw: sock)
    monkeypatch.setattr(rs_mod, "Thread", lambda target, args: MagicMock())
    Singleton._instances.pop(rs_mod.ResultServer, None)

    server = rs_mod.ResultServer()
    fake_instance = MagicMock()
    server.instance = fake_instance

    rs_mod.ResultServer.shutdown_if_running()
    fake_instance.stop.assert_called_once_with(timeout=2)
    assert sock.closed is True
    assert rs_mod.ResultServer not in Singleton._instances
    # Second call is a safe no-op
    rs_mod.ResultServer.shutdown_if_running()


def test_describe_port_holder_matches_listening_socket(monkeypatch):
    fake_conn = types.SimpleNamespace(
        status="LISTEN",
        laddr=types.SimpleNamespace(ip="0.0.0.0", port=2042),
        pid=os.getpid() + 100,
    )

    class _FakeProc:
        def __init__(self, pid):
            self.pid = pid

        def name(self):
            return "python"

        def cmdline(self):
            return ["/opt/CAPEv2/.venv/bin/python", "cuckoo.py"]

    fake_psutil = types.SimpleNamespace(
        CONN_LISTEN="LISTEN",
        net_connections=lambda kind="inet": [fake_conn],
        Process=_FakeProc,
    )
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    holder = rs_mod._describe_port_holder("192.168.1.1", 2042)
    assert holder == f"PID {os.getpid() + 100} (python: /opt/CAPEv2/.venv/bin/python cuckoo.py)"


def test_cuckoo_instance_lock_blocks_second_instance_and_releases(tmp_path):
    cuckoo_mod._release_cuckoo_lock()
    lock_file = cuckoo_mod._acquire_cuckoo_lock(str(tmp_path))
    assert lock_file is not None
    try:
        # Simulate a second process trying to acquire the same lock
        cuckoo_mod._CUCKOO_LOCK_FD = None
        with pytest.raises(CuckooStartupError) as exc_info:
            cuckoo_mod._acquire_cuckoo_lock(str(tmp_path))
        msg = str(exc_info.value)
        assert f"PID {os.getpid()}" in msg
        assert "sudo systemctl stop cape.service" in msg
    finally:
        cuckoo_mod._CUCKOO_LOCK_FD = lock_file
        cuckoo_mod._release_cuckoo_lock()

    # Lock must now be acquirable again
    probe = open(tmp_path / "log" / "cuckoo.lock", "r+")
    try:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(probe, fcntl.LOCK_UN)
    finally:
        probe.close()


def test_cuckoo_forked_child_closes_inherited_lock_fd(tmp_path):
    cuckoo_mod._release_cuckoo_lock()
    lock_file = cuckoo_mod._acquire_cuckoo_lock(str(tmp_path))
    assert lock_file is not None

    ready_r, ready_w = os.pipe()
    hold_r, hold_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(ready_r)
        os.close(hold_w)
        os.write(ready_w, b"1")
        os.close(ready_w)
        os.read(hold_r, 1)
        os.close(hold_r)
        os._exit(0)

    os.close(ready_w)
    os.close(hold_r)
    try:
        assert os.read(ready_r, 1) == b"1"
        cuckoo_mod._release_cuckoo_lock()

        probe = open(tmp_path / "log" / "cuckoo.lock", "r+")
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(probe, fcntl.LOCK_UN)
        finally:
            probe.close()
    finally:
        os.close(ready_r)
        os.close(hold_w)
        os.waitpid(pid, 0)


def test_cuckoo_init_acquires_lock_before_mutating_tasks_or_routing(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(cuckoo_mod, "CUCKOO_ROOT", str(tmp_path))
    monkeypatch.setattr(cuckoo_mod, "logo", lambda: called.append("logo"))
    monkeypatch.setattr(cuckoo_mod, "check_working_directory", lambda: called.append("cwd"))
    monkeypatch.setattr(cuckoo_mod, "check_configs", lambda: called.append("configs"))
    monkeypatch.setattr(cuckoo_mod, "create_structure", lambda: (tmp_path / "log").mkdir(exist_ok=True))
    monkeypatch.setattr(cuckoo_mod, "init_database", lambda: called.append("db"))
    monkeypatch.setattr(cuckoo_mod, "init_logging", lambda _lvl: called.append("log"))
    monkeypatch.setattr(cuckoo_mod, "check_webgui_mongo", lambda: called.append("mongo"))
    monkeypatch.setattr(cuckoo_mod, "init_modules", lambda: called.append("modules"))
    monkeypatch.setattr(cuckoo_mod, "init_tasks", lambda: called.append("init_tasks"))
    monkeypatch.setattr(cuckoo_mod, "init_rooter", lambda **_kw: called.append("init_rooter"))
    monkeypatch.setattr(cuckoo_mod, "init_routing", lambda **_kw: called.append("init_routing"))
    monkeypatch.setattr(cuckoo_mod, "ResultServer", lambda: called.append("ResultServer"))

    # Hold the lock in another open file descriptor before calling cuckoo_init
    (tmp_path / "log").mkdir(exist_ok=True)
    holder = open(tmp_path / "log" / "cuckoo.lock", "w+")
    holder.write("99999\n")
    holder.flush()
    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
    cuckoo_mod._release_cuckoo_lock()

    orig_cwd = os.getcwd()
    try:
        with pytest.raises(CuckooStartupError, match="PID 99999"):
            cuckoo_mod.cuckoo_init()
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        holder.close()

    assert os.getcwd() == orig_cwd
    assert "init_tasks" not in called
    assert "init_rooter" not in called
    assert "init_routing" not in called
    assert "ResultServer" not in called


def test_log_critical_error_suppresses_traceback_for_startup_error_unless_debug(monkeypatch):
    recorded = []

    class _CaptureHandler(logging.Handler):
        def emit(self, record):
            recorded.append(record)

    handler = _CaptureHandler()
    monkeypatch.setattr(cuckoo_mod.log, "handlers", [handler])

    try:
        raise CuckooStartupError("port 2042 in use")
    except CuckooCriticalError as exc:
        cuckoo_mod._log_critical_error(exc, debug=False)
        cuckoo_mod._log_critical_error(exc, debug=True)

    try:
        raise CuckooCriticalError("unexpected internal failure")
    except CuckooCriticalError as exc:
        cuckoo_mod._log_critical_error(exc, debug=False)

    assert len(recorded) == 3
    assert not recorded[0].exc_info
    assert isinstance(recorded[1].exc_info, tuple)
    assert isinstance(recorded[2].exc_info, tuple)


def test_multiworker_add_task_raises_and_cleans_up_on_set_task_failure(monkeypatch):
    from lib.cuckoo.common.exceptions import CuckooOperationalError

    class _FailingWorker:
        def __init__(self, ip, port, listen_ip):
            self.ip = ip
            self.port = port
            self.listen_ip = listen_ip
            self.pid = 99999
            self.started = False
            self.closed = False

        def start(self):
            self.started = True

        def is_alive(self):
            return False

        def set_task(self, task_id, main_task_id=None):
            return False

        def close(self):
            self.closed = True

    created = []

    def _factory(**kw):
        w = _FailingWorker(**kw)
        created.append(w)
        return w

    monkeypatch.setattr(rs_mod, "ResultServerWorkerProcess", _factory)
    rs = object.__new__(rs_mod.ResultServer)
    rs.multiworker = True
    rs.ip = "127.0.0.1"
    rs.workers = {}

    task = types.SimpleNamespace(id=77, attributes={})
    machine = types.SimpleNamespace(ip="192.168.56.10", resultserver_port=2043)

    with pytest.raises(CuckooOperationalError, match="failed to start for task #77"):
        rs._add_task_multiworker(task, machine)

    assert "192.168.56.10" not in rs.workers
    assert len(created) == 1 and created[0].started and created[0].closed


def test_multiworker_add_task_joins_after_kill_when_terminate_times_out(monkeypatch):
    from lib.cuckoo.common.exceptions import CuckooOperationalError

    class _StubbornWorker:
        def __init__(self, ip, port, listen_ip):
            self.pid = 88888
            self.events = []
            self._alive = True

        def start(self):
            self.events.append("start")

        def is_alive(self):
            return self._alive

        def set_task(self, task_id, main_task_id=None):
            return False

        def terminate(self):
            self.events.append("terminate")

        def kill(self):
            self.events.append("kill")

        def join(self, timeout=None):
            self.events.append(("join", timeout))
            if "kill" in self.events:
                self._alive = False

        def close(self):
            self.events.append("close")

    created = []

    def _factory(**kw):
        w = _StubbornWorker(**kw)
        created.append(w)
        return w

    monkeypatch.setattr(rs_mod, "ResultServerWorkerProcess", _factory)
    rs = object.__new__(rs_mod.ResultServer)
    rs.multiworker = True
    rs.ip = "127.0.0.1"
    rs.workers = {}

    task = types.SimpleNamespace(id=78, attributes={})
    machine = types.SimpleNamespace(ip="192.168.56.12", resultserver_port="2045")

    with pytest.raises(CuckooOperationalError, match="failed to start for task #78"):
        rs._add_task_multiworker(task, machine)

    assert "192.168.56.12" not in rs.workers
    assert created[0].events == ["start", "terminate", ("join", 5), "kill", ("join", 5), "close"]


def test_worker_set_task_returns_false_immediately_when_failed_flag_set():
    import time

    w = rs_mod.ResultServerWorkerProcess("127.0.0.1", 0, "127.0.0.1")
    w._failed.value = 1
    w.is_alive = lambda: True

    t0 = time.monotonic()
    assert w.set_task(12) is False
    assert time.monotonic() - t0 < 1.0


def test_ready_worker_must_still_dispatch_events(monkeypatch):
    worker = rs_mod.ResultServerWorkerProcess("127.0.0.1", 0, "127.0.0.1")
    monkeypatch.setattr(worker, "is_alive", lambda: True)
    # A worker which previously ran but now stalls cannot reuse an old heartbeat.
    worker._heartbeat.value = 42
    clock = iter([0.0, 11.0])
    monkeypatch.setattr(rs_mod.time, "monotonic", lambda: next(clock))
    assert not worker.set_task(81)


def test_multiworker_replaces_unresponsive_worker_once(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG, logger=rs_mod.log.name)
    stale = MagicMock(pid=1)
    stale.is_alive.side_effect = [True, True, False]
    stale.set_task.return_value = False
    replacement = MagicMock(pid=2)
    replacement.set_task.return_value = True
    factory = MagicMock(return_value=replacement)
    monkeypatch.setattr(rs_mod, "ResultServerWorkerProcess", factory)
    rs = object.__new__(rs_mod.ResultServer)
    rs.ip = "127.0.0.1"
    machine = types.SimpleNamespace(ip="192.168.56.12", resultserver_port="2045")
    rs.workers = {machine.ip: stale}
    task = types.SimpleNamespace(id=82, attributes={})

    rs._add_task_multiworker(task, machine, main_task_id=80)

    assert "Started worker for 192.168.56.12 on port 2045" in caplog.text
    stale.terminate.assert_called_once()
    stale.close.assert_called_once()
    factory.assert_called_once()
    replacement.start.assert_called_once()
    replacement.set_task.assert_called_once_with(82, main_task_id=80)
    assert rs.workers[machine.ip] is replacement


def test_worker_heartbeat_from_real_event_loop():
    worker = rs_mod.ResultServerWorkerProcess("127.0.0.1", 0, "127.0.0.1")
    worker.start()
    try:
        assert worker.set_task(83)
        worker.clear_task()
        assert worker.set_task(84, main_task_id=83)
        assert worker.get_task_id() == 84
        assert worker.get_main_task_id() == 83
    finally:
        worker.terminate()
        worker.join(timeout=5)
        if worker.is_alive():
            worker.kill()
            worker.join(timeout=5)
        worker.close()


def test_stalled_reader_cannot_block_task_assignment_or_clear(monkeypatch):
    import threading

    worker = rs_mod.ResultServerWorkerProcess("127.0.0.1", 0, "127.0.0.1")
    monkeypatch.setattr(worker, "is_alive", lambda: True)
    results = []
    worker._main_task_id.value = 84
    worker._task_id.value = 83

    def register():
        results.append(worker.set_task(85, main_task_id=86))
        results.append(worker.clear_task())

    with worker._task_id.get_lock():
        thread = threading.Thread(target=register, daemon=True)
        thread.start()
        thread.join(timeout=3)
        assert not thread.is_alive()
    assert results == [False, False]
    assert (worker.get_task_id(), worker.get_main_task_id()) == (83, 84)


def test_multiworker_reuse_logs_registration(caplog):
    rs = object.__new__(rs_mod.ResultServer)
    worker = MagicMock()
    rs.workers = {"127.0.0.1": worker}
    with caplog.at_level(logging.DEBUG, logger=rs_mod.log.name):
        rs._add_task_multiworker(types.SimpleNamespace(id=86, attributes={}), types.SimpleNamespace(ip="127.0.0.1"))
    assert "Task #86: Registered with worker for 127.0.0.1" in caplog.text


def test_failed_cleanup_does_not_mask_analysis_error(caplog):
    rs = object.__new__(rs_mod.ResultServer)
    worker = MagicMock()
    worker.clear_task.return_value = False
    rs.workers = {"127.0.0.1": worker}
    with pytest.raises(RuntimeError, match="original analysis error"):
        try:
            raise RuntimeError("original analysis error")
        finally:
            rs._del_task_multiworker(types.SimpleNamespace(id=87), types.SimpleNamespace(ip="127.0.0.1"))
    assert "Could not stop ResultServer worker" in caplog.text
    assert rs.workers["127.0.0.1"] is worker
    worker.close.assert_not_called()
