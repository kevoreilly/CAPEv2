# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import errno
import hashlib
import json
import logging
import multiprocessing
import os
import signal
import socket
import struct
import tempfile
import time
from contextlib import suppress
from threading import Lock, Thread

HAVE_BSON = False
with suppress(ImportError):
    import bson

    HAVE_BSON = True

HAVE_PROTOBUF = False
with suppress(ImportError):
    import google.protobuf  # noqa: F401

    HAVE_PROTOBUF = True

import gevent.pool
import gevent.server
import gevent.socket

from lib.cuckoo.common.abstracts import ProtocolHandler

# https://github.com/cuckoosandbox/cuckoo/blob/13cbe0d9e457be3673304533043e992ead1ea9b2/cuckoo/core/resultserver.py#L9
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.exceptions import CuckooOperationalError, CuckooStartupError
from lib.cuckoo.common.files import open_exclusive, open_inclusive
from lib.cuckoo.common.path_utils import path_exists, path_get_filename

# from lib.cuckoo.common.netlog import BsonParser
from lib.cuckoo.common.utils import Singleton, create_folder, default_converter, load_categories
from lib.cuckoo.core.log import (
    extract_main_task_id,
    register_task_main_id,
    task_log_start,
    task_log_stop,
    task_log_stop_force,
)

log = logging.getLogger(__name__)
cfg = Config()

_, categories_need_VM = load_categories()

# Maximum line length to read for netlog messages, to avoid memory exhaustion
MAX_NETLOG_LINE = 4 * 1024

# Maximum number of bytes to buffer for a single connection
BUFSIZE = 16 * 1024

# Prevent malicious clients from using potentially dangerous filenames
# E.g. C API confusion by using null, or using the colon on NTFS (Alternate
# Data Streams); XXX: just replace illegal chars?
BANNED_PATH_CHARS = b"\x00:"

# Directories in which analysis-related files will be stored; also acts as
# whitelist
RESULT_UPLOADABLE = (
    b"CAPE",
    b"aux",
    b"aux/amsi_etw",
    b"aux/js_console",
    b"aux/sslkeylogfile",
    b"browser",
    b"curtain",
    b"debugger",
    b"evtx",
    b"files",
    b"htmldump",
    b"memory",
    b"procdump",
    b"shots",
    b"sysmon",
    b"tlsdump",
    b"tracee",
)

RESULT_DIRECTORIES = RESULT_UPLOADABLE + (b"reports", b"logs")

REPLACEABLE_RESULT_UPLOADS = (
    b"tlsdump/",
    b"aux/dns_etw.json",
    b"aux/js_console/",
    b"aux/network_etw.json",
    b"aux/wmi_etw.json",
    b"aux/sslkeylogfile/sslkeys.log",
)


def netlog_sanitize_fname(path):
    """Validate agent-provided path for result files"""
    path = path.replace(b"\\", b"/")
    dir_part, name = os.path.split(path)
    if dir_part not in RESULT_DIRECTORIES:
        raise CuckooOperationalError(f"Netlog client requested banned path: {path}")
    if any(c in BANNED_PATH_CHARS for c in name):
        for c in BANNED_PATH_CHARS:
            path = path.replace(bytes([c]), b"X")

    return path


def is_replaceable_result_upload(path):
    """Return True for result uploads that are expected to overwrite prior
    content with a full snapshot rather than append a distinct artifact."""
    return path.startswith(REPLACEABLE_RESULT_UPLOADS)


class Disconnect(Exception):
    pass


class HandlerContext:
    """Holds context for protocol handlers.
    Can safely be cancelled from another thread, though in practice this will
    not occur often -- usually the connection between VM and the ResultServer
    will be reset during shutdown."""

    def __init__(self, task_id, storagepath, sock):
        self.task_id = task_id
        self.command = None

        # The path where artifacts will be stored
        self.storagepath = storagepath
        self.sock = sock
        self.buf = b""

    def __repr__(self):
        return f"<Context for {self.command}>"

    def cancel(self):
        """Cancel this context; gevent might complain about this with an
        exception later on."""
        try:
            self.sock.shutdown(socket.SHUT_RD)
        except socket.error:
            pass

    def read(self):
        try:
            # Test
            self.sock.settimeout(None)
            return self.sock.recv(16384)
        except socket.timeout as e:
            print(f"Do we need to fix it?. <Context for {self.command}>", e)
            return b""
        except socket.error as e:
            if e.errno == errno.EBADF:
                return b""

            if e.errno != errno.ECONNRESET:
                raise
            log.debug("Task #%s had %s for %s", self.task_id, e.strerror.lower(), self)
            return b""
        except Exception as e:
            print(e)

    def drain_buffer(self):
        """Drain buffer and end buffering"""
        buf, self.buf = self.buf, None
        return buf

    def read_newline(self):
        """Read until the next newline character, but never more than
        `MAX_NETLOG_LINE`."""
        while True:
            pos = self.buf.find(b"\n")
            if pos < 0:
                if len(self.buf) >= MAX_NETLOG_LINE:
                    raise CuckooOperationalError("Received overly long line")
                buf = self.read()
                if buf == b"":
                    raise EOFError
                self.buf += buf
                continue
            line, self.buf = self.buf[:pos], self.buf[pos + 1 :]
            return line

    def copy_to_fd(self, fd, max_size=None, hasher=None):
        if max_size:
            fd = WriteLimiter(fd, max_size, hasher=hasher)
            hasher = None
        buf = self.drain_buffer()
        if buf:
            fd.write(buf)
            if hasher is not None:
                hasher.update(buf)
        while True:
            buf = self.read()
            if buf == b"":
                break
            fd.write(buf)
            if hasher is not None:
                hasher.update(buf)
        fd.flush()

    def discard(self):
        self.drain_buffer()
        while _ := self.read():
            pass

    def __del__(self):
        if self.sock:
            self.sock.close()


class WriteLimiter:
    def __init__(self, fd, remain, hasher=None):
        self.fd = fd
        self.remain = remain
        self.hasher = hasher
        self.warned = False

    def write(self, buf):
        size = len(buf)
        write = min(size, self.remain)
        try:
            if write:
                chunk = buf[:write]
                self.fd.write(chunk)
                if self.hasher is not None:
                    self.hasher.update(chunk)
                self.remain -= write
            if size and size != write:
                if not self.warned:
                    log.warning("Uploaded file length larger than upload_max_size, stopping upload")
                    trunc = b"... (truncated)"
                    self.fd.write(trunc)
                    if self.hasher is not None:
                        self.hasher.update(trunc)
                    self.warned = True
        except Exception as e:
            log.debug("Failed to upload file due to '%s'", e)

    def flush(self):
        self.fd.flush()

    def tell(self):
        return self.fd.tell()

    def __del__(self):
        if self.fd:
            self.fd.close()


# Per-task locks and state for ResultServer file deduplication and versioning
_task_file_state_lock = Lock()
_task_file_locks = {}
_task_sha256_to_path = {}
_task_path_to_sha256 = {}
_task_filelog_seen = {}


def _get_task_file_state(task_id):
    with _task_file_state_lock:
        if task_id not in _task_file_locks:
            _task_file_locks[task_id] = Lock()
            _task_sha256_to_path[task_id] = {}
            _task_path_to_sha256[task_id] = {}
            _task_filelog_seen[task_id] = set()
        return (
            _task_file_locks[task_id],
            _task_sha256_to_path[task_id],
            _task_path_to_sha256[task_id],
            _task_filelog_seen[task_id],
        )


def _cleanup_task_file_state(task_id):
    with _task_file_state_lock:
        _task_file_locks.pop(task_id, None)
        _task_sha256_to_path.pop(task_id, None)
        _task_path_to_sha256.pop(task_id, None)
        _task_filelog_seen.pop(task_id, None)


def _compute_file_sha256(filepath):
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class FileUpload(ProtocolHandler):
    def init(self):
        self.upload_max_size = cfg.resultserver.upload_max_size
        self.storagepath = self.handler.storagepath
        self.fd = None
        self.filelog = os.path.join(self.handler.storagepath, "files.json")

    def __del__(self):
        if self.fd:
            self.fd.close()

    def _write_filelog(self, rel_path, filepath, pids, ppids, metadata, category, seen_set=None):
        if rel_path.startswith(
            ("shots/", "curtain/", "aux/", "sysmon/", "debugger/", "tlsdump/", "evtx", "htmldump/")
        ):
            return

        filepath_str = filepath.decode("utf-8", "replace") if filepath else ""
        metadata_str = metadata.decode("utf-8", "replace") if metadata else ""
        cat_str = category.decode() if category in (b"CAPE", b"files", b"memory", b"procdump") else ""

        entry_key = (rel_path, filepath_str, tuple(pids), tuple(ppids), metadata_str, cat_str)
        if seen_set is not None:
            if entry_key in seen_set:
                return
            seen_set.add(entry_key)

        with open(self.filelog, "a") as f:
            print(
                json.dumps(
                    {
                        "path": rel_path,
                        "filepath": filepath_str,
                        "pids": pids,
                        "ppids": ppids,
                        "metadata": metadata_str,
                        "category": cat_str,
                    },
                    ensure_ascii=False,
                ),
                file=f,
            )

    def handle(self):
        # Read until newline for file path, e.g.,
        # shots/0001.jpg or files/9498687557/libcurl-4.dll.bin
        self.handler.sock.settimeout(30)
        dump_path = netlog_sanitize_fname(self.handler.read_newline())
        if cfg.cuckoo.machinery_screenshots and dump_path.startswith(b"shots/"):
            log.debug("Task #%s: discarding screenshot; machinery screenshots enabled", self.task_id)
            self.handler.discard()
            return

        if self.version and self.version >= 2:
            # NB: filepath is only used as metadata
            filepath = self.handler.read_newline()
            pids = list(map(int, self.handler.read_newline().split()))
            ppids = list(map(int, self.handler.read_newline().split()))
            metadata = self.handler.read_newline()
            category = self.handler.read_newline()
            duplicated = int(self.handler.read_newline()) or 0
        else:
            filepath, pids, ppids, metadata, category, duplicated = None, [], [], b"", b"", False

        rel_dump_path = dump_path.decode("utf-8", "replace")
        log.debug("Task #%s: Uploading file %s", self.task_id, rel_dump_path)

        task_lock, sha256_map, path_map, seen_set = _get_task_file_state(self.task_id)

        if duplicated:
            with task_lock:
                self._write_filelog(rel_dump_path, filepath, pids, ppids, metadata, category, seen_set=seen_set)
            return

        file_path = os.path.join(self.storagepath, rel_dump_path)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)

        if file_path.endswith("_script.log") or is_replaceable_result_upload(dump_path):
            self.fd = open_inclusive(file_path) if file_path.endswith("_script.log") else open(file_path, "wb")
            with task_lock:
                self._write_filelog(rel_dump_path, filepath, pids, ppids, metadata, category, seen_set=seen_set)
            self.handler.sock.settimeout(None)
            try:
                return self.handler.copy_to_fd(self.fd, self.upload_max_size)
            except Exception as e:
                log.debug("Task #%s: Failed to upload replaceable log %s due to '%s'", self.task_id, rel_dump_path, e)
            return

        # Stream to a temporary file in the target folder while computing SHA256
        hasher = hashlib.sha256()
        tmp_fd = tempfile.NamedTemporaryFile(
            dir=os.path.dirname(file_path),
            prefix=".tmp_upload_",
            delete=False,
        )
        tmp_path = tmp_fd.name
        self.fd = tmp_fd
        self.handler.sock.settimeout(None)
        try:
            self.handler.copy_to_fd(self.fd, self.upload_max_size, hasher=hasher)
        except Exception as e:
            log.debug(
                "Task #%s: Failed to upload file %s due to '%s'",
                self.task_id,
                rel_dump_path,
                e,
            )
            self.fd.close()
            self.fd = None
            with suppress(OSError):
                os.unlink(tmp_path)
            return
        finally:
            if self.fd:
                self.fd.close()
                self.fd = None

        new_sha256 = hasher.hexdigest()
        try:
            new_size = os.path.getsize(tmp_path)
        except OSError:
            new_size = 0

        with task_lock:
            # Ensure existing target file on disk is indexed in path_map / sha256_map
            if path_exists(file_path) and rel_dump_path not in path_map:
                existing_sha = _compute_file_sha256(file_path)
                if existing_sha:
                    path_map[rel_dump_path] = existing_sha
                    try:
                        ex_size = os.path.getsize(file_path)
                    except OSError:
                        ex_size = 0
                    if ex_size > 0 or existing_sha not in sha256_map:
                        sha256_map.setdefault(existing_sha, rel_dump_path)

            # Check if we already stored a file with this exact SHA256.
            # Process memory dumps (memory/<pid>.dmp) are scanned per-PID from disk
            # by ProcessMemory, so only deduplicate against the same rel_dump_path.
            if rel_dump_path.startswith("memory/"):
                existing_same_hash_rel = rel_dump_path if path_map.get(rel_dump_path) == new_sha256 else None
            else:
                existing_same_hash_rel = sha256_map.get(new_sha256)
                if existing_same_hash_rel and existing_same_hash_rel.startswith("memory/"):
                    existing_same_hash_rel = None
            if existing_same_hash_rel:
                existing_same_hash_full = os.path.join(self.storagepath, existing_same_hash_rel)
                try:
                    ex_same_size = os.path.getsize(existing_same_hash_full) if path_exists(existing_same_hash_full) else -1
                except OSError:
                    ex_same_size = -1
                if ex_same_size < 0 or (ex_same_size == 0 and new_size > 0):
                    existing_same_hash_rel = None

            if existing_same_hash_rel:
                # Duplicate SHA256: discard temp file and map metadata to existing file
                with suppress(OSError):
                    os.unlink(tmp_path)
                final_rel_path = existing_same_hash_rel
                log.debug(
                    "Task #%s: Deduplicated uploaded file %s (SHA256 %s matches %s)",
                    self.task_id,
                    rel_dump_path,
                    new_sha256,
                    final_rel_path,
                )
            elif not path_exists(file_path):
                # Destination is free and content is unique
                os.replace(tmp_path, file_path)
                path_map[rel_dump_path] = new_sha256
                sha256_map[new_sha256] = rel_dump_path
                final_rel_path = rel_dump_path
            else:
                # Destination path already exists on disk
                try:
                    existing_size = os.path.getsize(file_path)
                except OSError:
                    existing_size = 0

                if existing_size == 0 and new_size > 0:
                    # Replace 0-byte placeholder file in-place
                    old_sha = path_map.get(rel_dump_path)
                    if old_sha and sha256_map.get(old_sha) == rel_dump_path:
                        sha256_map.pop(old_sha, None)
                    os.replace(tmp_path, file_path)
                    path_map[rel_dump_path] = new_sha256
                    sha256_map[new_sha256] = rel_dump_path
                    final_rel_path = rel_dump_path
                    log.debug(
                        "Task #%s: Replaced 0-byte file %s with %d bytes (SHA256 %s)",
                        self.task_id,
                        rel_dump_path,
                        new_size,
                        new_sha256,
                    )
                elif new_size == 0 and existing_size > 0:
                    # Ignore 0-byte upload when a non-empty file already exists
                    with suppress(OSError):
                        os.unlink(tmp_path)
                    final_rel_path = rel_dump_path
                elif rel_dump_path.startswith("memory/"):
                    # Process memory dumps are keyed strictly by <pid>.dmp; never version to <pid>_1.dmp
                    if new_size >= existing_size:
                        old_sha = path_map.get(rel_dump_path)
                        if old_sha and sha256_map.get(old_sha) == rel_dump_path:
                            sha256_map.pop(old_sha, None)
                        os.replace(tmp_path, file_path)
                        path_map[rel_dump_path] = new_sha256
                        sha256_map[new_sha256] = rel_dump_path
                        log.info(
                            "Task #%s: Replaced memory dump %s (%d -> %d bytes, SHA256 %s)",
                            self.task_id,
                            rel_dump_path,
                            existing_size,
                            new_size,
                            new_sha256,
                        )
                    else:
                        with suppress(OSError):
                            os.unlink(tmp_path)
                        log.debug(
                            "Task #%s: Kept larger existing memory dump %s (%d bytes vs %d bytes)",
                            self.task_id,
                            rel_dump_path,
                            existing_size,
                            new_size,
                        )
                    final_rel_path = rel_dump_path
                else:
                    # Different content for same filename -> create versioned file
                    dirname, basename = os.path.split(rel_dump_path)
                    stem, ext = os.path.splitext(basename)
                    version = 1
                    while True:
                        candidate_rel = os.path.join(dirname, f"{stem}_{version}{ext}") if dirname else f"{stem}_{version}{ext}"
                        candidate_full = os.path.join(self.storagepath, candidate_rel)
                        if not path_exists(candidate_full):
                            break
                        version += 1
                    os.replace(tmp_path, candidate_full)
                    path_map[candidate_rel] = new_sha256
                    sha256_map[new_sha256] = candidate_rel
                    final_rel_path = candidate_rel
                    log.info(
                        "Task #%s: Versioned colliding file %s -> %s (SHA256 %s)",
                        self.task_id,
                        rel_dump_path,
                        final_rel_path,
                        new_sha256,
                    )

            self._write_filelog(final_rel_path, filepath, pids, ppids, metadata, category, seen_set=seen_set)


class LogHandler(ProtocolHandler):
    """The live analysis log. Can only be opened once in a single session."""

    def init(self):
        self.logpath = os.path.join(self.handler.storagepath, "analysis.log")
        try:
            self.fd = open_exclusive(self.logpath)
        except OSError:
            log.error("Task #%s: attempted to reopen live log analysis.log", self.task_id)
            return

        log.debug("Task #%s: live log analysis.log initialized", self.task_id)

    def handle(self):
        if self.fd:
            return self.handler.copy_to_fd(self.fd)

    def __del__(self):
        if self.fd:
            self.fd.close()

TYPECONVERTERS = {"h": lambda v: f"0x{default_converter(v):08x}", "p": lambda v: f"0x{default_converter(v):08x}"}


def check_names_for_typeinfo(arginfo):
    argnames = [i[0] if isinstance(i, (list, tuple)) else i for i in arginfo]

    converters = []
    for i in arginfo:
        if isinstance(i, (list, tuple)):
            r = TYPECONVERTERS.get(i[1])
            if not r:
                log.debug("Analyzer sent unknown format specifier '%s'", i[1])
                r = default_converter
            converters.append(r)
        else:
            converters.append(default_converter)

    return argnames, converters


class BsonStore(ProtocolHandler):
    def init(self):
        if self.version is None:
            log.warning("Agent is sending BSON files without PID parameter, you should probably update it")
            self.fd = None
            return

        self.infomap = {}
        self.fd = open(os.path.join(self.handler.storagepath, "logs", f"{self.version}.bson"), "wb")

    def parse_message(self, buffer):
        if not HAVE_BSON:
            log.debug("Task #%s is sending a BSON stream for pid %d", self.task_id, self.version)
            return

        while True:
            data = buffer[:4]
            if not data:
                return
            if len(data) < 4:
                log.debug("BsonParser lacking data")
                return

            blen = struct.unpack("I", data)[0]
            if blen < 4:
                log.debug("BsonParser invalid message length %d", blen)
                return
            data = buffer[:blen]
            buffer = buffer[blen:]

            if len(data) < blen:
                log.debug("BsonParser lacking data")
                return

            try:
                dec = bson.decode(data)
            except Exception as e:
                log.warning("BsonParser decoding problem %s on data[:50] %s", e, data[:50])
                return

            mtype = dec.get("type", "none")
            index = dec.get("I", -1)

            if mtype == "info":
                name = dec.get("name", "NONAME")
                arginfo = dec.get("args", [])
                category = dec.get("category")

                if not category:
                    category = "unknown"

                argnames, converters = check_names_for_typeinfo(arginfo)
                self.infomap[index] = name, arginfo, argnames, converters, category

            else:
                if index not in self.infomap:
                    log.warning("Got API with unknown index - monitor needs to explain first: %s", dec)
                    return

                apiname, arginfo, argnames, converters, category = self.infomap[index]
                args = dec.get("args", [])

                if len(args) != len(argnames):
                    log.warning("Inconsistent arg count (compared to arg names) on %s: %s names %s", dec, argnames, apiname)
                    continue

                argdict = {argnames[i]: converters[i](arg) for i, arg in enumerate(args)}

                if apiname == "__process__":
                    # pid = argdict["ProcessIdentifier"]
                    ppid = argdict["ParentProcessIdentifier"]
                    modulepath = argdict["ModulePath"]
                    procname = path_get_filename(modulepath)

                    log.info(
                        "Task #%d: Process %d (parent %d): %s, path %s",
                        self.task_id,
                        self.version,
                        ppid,
                        procname,
                        modulepath.decode(),
                    )

    def handle(self):
        """Read a BSON stream, attempting at least basic validation, and
        log failures."""
        self.parse_message(self.handler.buf)
        if self.fd:
            self.handler.sock.settimeout(None)
            return self.handler.copy_to_fd(self.fd)

    def __del__(self):
        if self.fd:
            self.fd.close()


class ProtobufStore(ProtocolHandler):
    def init(self):
        if self.version is None:
            log.warning("Agent is sending Protobuf files without PID parameter, you should probably update it")
            self.fd = None
            return

        self.fd = open(os.path.join(self.handler.storagepath, "logs", f"{self.version}.protobuf"), "wb")

    def handle(self):
        """Read a Protobuf stream, attempting at least basic validation, and
        log failures."""
        if self.fd:
            self.handler.sock.settimeout(None)
            return self.handler.copy_to_fd(self.fd)

    def __del__(self):
        if self.fd:
            self.fd.close()


class GeventResultServerWorker(gevent.server.StreamServer):
    """The new ResultServer, providing a huge performance boost as well as
    implementing a new dropped file storage format avoiding small fd limits.
    The old ResultServer would start a new thread per socket, greatly impacting
    the overall performance of Cuckoo Sandbox. The new ResultServer uses
    so-called Greenlets, low overhead green-threads by Gevent, imposing much
    less kernel overhead.
    Furthermore, instead of writing each dropped file to its own location (in
    $CWD/storage/analyses/<task_id>/files/<partial_hash>_filename.ext) it's
    capable of storing all dropped files in a streamable container format. This
    is one of various steps to start being able to use less fd's in Cuckoo.
    """

    commands = {
        b"BSON": BsonStore,
        b"PROTO": ProtobufStore,
        b"FILE": FileUpload,
        b"LOG": LogHandler,
    }
    task_mgmt_lock = Lock()

    def __init__(self, *args, **kwargs):
        super(GeventResultServerWorker, self).__init__(*args, **kwargs)

        # Store IP address to task_id mapping
        self.tasks = {}

        # Store running handlers for task_id
        self.handlers = {}
        self.log_start_count = 0
        self.log_stop_count = 0
        self.task_id = None

    def do_run(self):
        self.serve_forever()

    def add_task(self, task_id, ipaddr, main_task_id=None):
        with self.task_mgmt_lock:
            self.tasks[ipaddr] = task_id
            register_task_main_id(task_id, main_task_id)
            log.debug("Task #%s: The associated machine IP is %s", task_id, ipaddr)

    def del_task(self, task_id, ipaddr, main_task_id=None):
        """Delete ResultServer state and abort pending RequestHandlers. Since
        we're about to shutdown the VM, any remaining open connections can
        be considered a bug from the VM side, since all connections should
        have been closed after the analyzer signalled completion."""
        with self.task_mgmt_lock:
            if main_task_id is not None:
                register_task_main_id(task_id, main_task_id)
            if self.tasks.pop(ipaddr, None) is None:
                log.warning("ResultServer did not have a task with ID %s and IP %s", task_id, ipaddr)
            else:
                log.debug("Task #%s: Stopped tracking machine %s", task_id, ipaddr)
            ctxs = self.handlers.pop(task_id, set())
            for ctx in ctxs:
                log.debug("Task #%s: Cancel %s", task_id, ctx)
                ctx.cancel()
            task_log_stop_force(task_id)
        _cleanup_task_file_state(task_id)

    def create_folders(self):
        for folder in list(RESULT_UPLOADABLE) + [b"logs"]:
            try:
                create_folder(self.storagepath, folder=folder.decode())
            except Exception as e:
                log.exception(e)
            # ToDo
            # except CuckooOperationalError as e:
            #    log.error("Unable to create folder %s", folder)
            #    return False

    def handle(self, sock, addr):
        """Handle the incoming connection.
        Gevent will close the socket when the function returns."""
        ipaddr = addr[0]

        with self.task_mgmt_lock:
            task_id = self.tasks.get(ipaddr)
            if not task_id:
                log.warning("ResultServer did not have a task for IP %s", ipaddr)
                return

        self.task_id = task_id
        self.storagepath = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(task_id))

        # Create all missing folders for this analysis.
        self.create_folders()

        ctx = HandlerContext(task_id, self.storagepath, sock)
        task_log_start(task_id)
        self.log_start_count += 1
        try:
            try:
                log.debug("Task #%s: Negotiation started", task_id)
                protocol = self.negotiate_protocol(task_id, ctx)
            except EOFError:
                log.debug("Task #%s: Negotiation failed on start", task_id)
                return

            # Registering the context allows us to abort the handler by
            # shutting down its socket when the task is deleted; this should
            # prevent lingering sockets
            with self.task_mgmt_lock:
                # NOTE: the task may have been cancelled during the negotation
                # protocol and a different task for that IP address may have
                # been registered
                if self.tasks.get(ipaddr) != task_id:
                    log.warning("Task #%s for IP %s was cancelled during negotiation", task_id, ipaddr)
                    log.debug("Task #%s: Negotiation failed inside task_mgmt_lock manager", task_id)
                    return
                s = self.handlers.setdefault(task_id, set())
                s.add(ctx)

            try:
                if protocol:
                    with protocol:
                        log.debug("Task #%s: Negotiation succeeded", task_id)
                        protocol.handle()
                        log.debug("Task #%s: Negotiation succeeded handled", task_id)
            except CuckooOperationalError as e:
                log.exception(e)
            finally:
                with self.task_mgmt_lock:
                    s.discard(ctx)
                ctx.cancel()
                if ctx.buf:
                    # This is usually not a good sign
                    log.warning("Task #%s with protocol %s has unprocessed data before getting disconnected", task_id, protocol)
        finally:
            log.debug("Task #%s: Negotiation finished", task_id)
            task_log_stop(task_id)
            self.log_stop_count += 1

        log.debug("Task #%s: Connection closed. Start count %d, stop count %d", task_id, self.log_start_count, self.log_stop_count)

    def negotiate_protocol(self, task_id, ctx):
        header = ctx.read_newline()
        if b" " in header:
            command, version = header.split()
            version = int(version)
        else:
            command, version = header, None
        klass = self.commands.get(command)
        if not klass:
            log.warning(
                "Task #%s: unknown netlog protocol requested (%s), terminating connection",
                task_id,
                command,
            )
            return
        ctx.command = command
        return klass(task_id, ctx, version)


class SingleVMResultServerWorker(GeventResultServerWorker):
    """A GeventResultServerWorker variant for multiworker mode.

    Instead of maintaining an IP-to-task mapping, this worker reads
    the current task_id from a shared multiprocessing.Value, since
    it only serves a single VM.
    """

    def __init__(self, sock, shared_task_id, vm_ip, shared_main_task_id=None, **kwargs):
        super().__init__(sock, **kwargs)
        self._shared_task_id = shared_task_id
        self._shared_main_task_id = shared_main_task_id
        self._vm_ip = vm_ip
        self._active_task_id = 0

    def sync_active_task(self):
        """Cancel and clean up previous task state when shared_task_id changes or resets."""
        current = self._shared_task_id.value
        prev = self._active_task_id
        if prev and prev != current:
            self._active_task_id = current
            self.cancel_task(prev)
        else:
            self._active_task_id = current
        return current

    def watch_task_changes(self, interval=0.2):
        """Background greenlet that runs cancel_task when parent calls clear_task()."""
        import gevent

        while True:
            self.sync_active_task()
            gevent.sleep(interval)

    def handle(self, sock, addr):
        """Override handle to use shared task_id instead of IP lookup."""
        task_id = self.sync_active_task()
        if not task_id:
            log.warning("Worker for %s has no active task, rejecting connection from %s", self._vm_ip, addr[0])
            return
        main_task_id = (self._shared_main_task_id.value if self._shared_main_task_id is not None else 0) or None
        if self._shared_task_id.value != task_id:
            return

        self.task_id = task_id
        self.storagepath = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(task_id))
        self.create_folders()

        ctx = HandlerContext(task_id, self.storagepath, sock)
        register_task_main_id(task_id, main_task_id)
        task_log_start(task_id, main_task_id=main_task_id)
        try:
            try:
                protocol = self.negotiate_protocol(task_id, ctx)
            except EOFError:
                return

            # Re-check task_id after negotiation - the task could have been
            # cancelled and a new one started while we were blocking on I/O
            if self._shared_task_id.value != task_id:
                log.warning(
                    "Task #%s for VM %s was cancelled during negotiation, new task is %s",
                    task_id, self._vm_ip, self._shared_task_id.value or "none",
                )
                return

            if not protocol:
                return

            # Register context for cancellation
            with self.task_mgmt_lock:
                s = self.handlers.setdefault(task_id, set())
                s.add(ctx)

            try:
                with protocol:
                    protocol.handle()
            except CuckooOperationalError as e:
                log.exception(e)
            finally:
                with self.task_mgmt_lock:
                    s.discard(ctx)
                ctx.cancel()
                if ctx.buf:
                    log.warning("Task #%s with protocol %s has unprocessed data", task_id, protocol)
        finally:
            task_log_stop(task_id)

    def cancel_task(self, task_id):
        """Cancel all handlers for a task."""
        with self.task_mgmt_lock:
            ctxs = self.handlers.pop(task_id, set())
            for ctx in ctxs:
                ctx.cancel()
            task_log_stop_force(task_id)
        _cleanup_task_file_state(task_id)


# Use a SPAWN context (not the default fork) for the per-VM ResultServer worker
# processes. cape monkey-patches threading with gevent, and gevent's Thread lacks
# CPython's _reset_internal_locks; forking a running gevent-patched process makes
# threading._after_fork raise AttributeError on every live aux Thread (Mitmdump,
# QEMUScreenshots, ...) in the child, leaving locks unreset -> intermittent
# deadlocks (e.g. a later sniffer subprocess fork wedging an analysis). spawn
# starts a fresh interpreter with NO inherited threads, so _after_fork never runs
# on them. (2026-07-02: a 12-job multiworker load test wedged a task and logged
# _after_fork AttributeErrors for Mitmdump + QEMUScreenshots.)
_rs_spawn_ctx = multiprocessing.get_context("spawn")


class ResultServerWorkerProcess(_rs_spawn_ctx.Process):
    """Dedicated ResultServer process for a single VM.

    Each worker runs its own gevent event loop and StreamServer,
    listening on a unique port assigned to one VM. This bypasses
    the GIL limitation of the single-process model by giving each
    VM its own Python process for handling result uploads.
    """

    def __init__(self, ip, port, listen_ip):
        super().__init__(daemon=True, name=f"ResultServerWorker-{ip}:{port}")
        self.ip = ip
        self.port = port
        self.listen_ip = listen_ip
        # Shared values must come from the same spawn context as the Process so they
        # are shared correctly across the spawn boundary (pickled into the child).
        self._task_id = _rs_spawn_ctx.Value("i", 0)
        self._main_task_id = _rs_spawn_ctx.Value("i", 0, lock=self._task_id.get_lock())
        # Only the child writes this counter. Never wait on a lock held by a stalled child.
        self._heartbeat = _rs_spawn_ctx.RawValue("I", 0)
        self._failed = _rs_spawn_ctx.RawValue("b", 0)

    def run(self):
        """Entry point for the worker process. Sets up a standalone
        gevent StreamServer and serves forever."""
        signal.signal(signal.SIGINT, signal.SIG_IGN)

        # Reinitialize gevent's event loop after fork to avoid
        # inheriting the parent's loop state (watchers, callbacks, etc.)
        import gevent
        import gevent.socket

        gevent.reinit()
        gevent.get_hub()

        sock = gevent.socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.listen_ip, self.port))
        except OSError as e:
            with suppress(OSError):
                sock.close()
            self._failed.value = 1
            log.error("Worker for %s failed to bind on %s:%s: %s", self.ip, self.listen_ip, self.port, e)
            return
        try:
            sock.listen(32)
        except OSError as e:
            with suppress(OSError):
                sock.close()
            self._failed.value = 1
            log.error("Worker for %s failed to listen on %s:%s: %s", self.ip, self.listen_ip, self.port, e)
            return

        try:
            server = SingleVMResultServerWorker(
                sock,
                self._task_id,
                self.ip,
                shared_main_task_id=self._main_task_id,
                spawn="default",
            )
            gevent.spawn(server.watch_task_changes)
        except Exception as e:
            with suppress(OSError):
                sock.close()
            self._failed.value = 1
            log.error("Worker for %s failed to initialize on %s:%s: %s", self.ip, self.listen_ip, self.port, e)
            return

        log.info("ResultServer worker for VM %s started on port %d (pid %d)", self.ip, self.port, os.getpid())
        server.start()
        gevent.spawn(self._pulse, server)
        server.serve_forever()

    def _pulse(self, server):
        """Publish progress from the same gevent hub that accepts uploads."""
        while server.started:
            self._heartbeat.value += 1
            gevent.sleep(0.05)

    def _write_ids(self, task_id, main_task_id):
        # Publish both IDs under one lock. A stopped reader must not block
        # assignment or cleanup indefinitely, or leave a half-updated pair.
        lock = self._task_id.get_lock()
        if not lock.acquire(timeout=0.5):
            return False
        try:
            self._main_task_id.get_obj().value = main_task_id
            self._task_id.get_obj().value = task_id
            return True
        finally:
            lock.release()

    def set_task(self, task_id, main_task_id=None):
        """Register a task with this worker (called from parent process)."""
        if not self._write_ids(task_id, int(main_task_id) if main_task_id else 0):
            return False
        previous = self._heartbeat.value
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            if self._failed.value or not self.is_alive():
                break
            if self._heartbeat.value != previous:
                ready = True
                break
            time.sleep(0.05)
        if not ready or self._failed.value or not self.is_alive():
            log.error(
                "ResultServer worker for %s on %s:%s failed to become ready for task #%s",
                self.ip,
                self.listen_ip,
                self.port,
                task_id,
            )
            return False
        return True

    def clear_task(self):
        """Clear the current task (called from parent process)."""
        return self._write_ids(0, 0)

    def get_task_id(self):
        return self._task_id.value

    def get_main_task_id(self):
        return self._main_task_id.value or None


def _describe_port_holder(ip: str, port: int):
    """Best-effort lookup of the process listening on ip:port for EADDRINUSE diagnostics."""
    try:
        import psutil

        my_pid = os.getpid()
        listen_status = getattr(psutil, "CONN_LISTEN", "LISTEN")
        wildcard_ips = ("", "0.0.0.0", "::")
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != listen_status or not conn.laddr:
                continue
            if conn.laddr.port != port:
                continue
            if ip not in wildcard_ips and conn.laddr.ip not in wildcard_ips and conn.laddr.ip != ip:
                continue
            pid = conn.pid
            if not pid or pid == my_pid:
                continue
            try:
                proc = psutil.Process(pid)
                name = proc.name()
                cmdline = " ".join(proc.cmdline()[:4])
                if cmdline:
                    return f"PID {pid} ({name}: {cmdline})"
                return f"PID {pid} ({name})"
            except Exception:
                return f"PID {pid}"
    except Exception:
        return None
    return None


class ResultServer(metaclass=Singleton):
    """Manager for the ResultServer worker and task state.

    Supports two modes:
    - Legacy (default): Single gevent StreamServer on one port for all VMs
    - Multiworker: One dedicated process per VM, each on its own port
    """

    def __init__(self):
        if not categories_need_VM:
            return

        self.multiworker = cfg.resultserver.get("multiworker", False)
        self.ip = cfg.resultserver.ip
        self._sock = None
        self.instance = None

        if self.multiworker:
            self.workers = {}  # ip -> ResultServerWorkerProcess
            self.port = cfg.resultserver.get("base_port", 2042)
            log.info("ResultServer starting in multiworker mode (base_port=%d)", self.port)
        else:
            self._start_legacy_server()

    def _start_legacy_server(self):
        """Start the traditional single-port ResultServer."""
        ip = cfg.resultserver.ip
        port = cfg.resultserver.port
        pool_size = cfg.resultserver.pool_size
        force_port = cfg.resultserver.get("force_port", True)
        if force_port is None:
            force_port = True
        raw_retries = cfg.resultserver.get("bind_retries", 3)
        bind_retries = max(0, int(3 if raw_retries is None else raw_retries))
        raw_delay = cfg.resultserver.get("bind_retry_delay", 0.5)
        bind_retry_delay = max(0.0, float(0.5 if raw_delay is None else raw_delay))

        attempts = 0
        while True:
            sock = gevent.socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((ip, port))
                break
            except OSError as e:
                with suppress(OSError):
                    sock.close()

                if e.errno == errno.EADDRINUSE:
                    if not force_port and 0 < port < 65535:
                        log.warning(
                            "ResultServer port %s:%d is already in use (force_port=no), trying port %d",
                            ip,
                            port,
                            port + 1,
                        )
                        port += 1
                        continue

                    if attempts < bind_retries:
                        attempts += 1
                        log.warning(
                            "ResultServer port %s:%d is in use, retrying (%d/%d) in %.1fs...",
                            ip,
                            port,
                            attempts,
                            bind_retries,
                            bind_retry_delay,
                        )
                        time.sleep(bind_retry_delay)
                        continue

                    holder = _describe_port_holder(ip, port)
                    holder_info = f"\nPort {ip}:{port} is currently held by {holder}." if holder else ""
                    raise CuckooStartupError(
                        f"Cannot bind ResultServer on {ip}:{port}: address already in use.{holder_info}\n"
                        "This usually happens because CAPE is already running in the background as cape.service.\n"
                        "Run 'sudo systemctl stop cape.service' to stop the background service, "
                        "or use the running background service instead of starting another instance here."
                    ) from None
                elif e.errno == errno.EADDRNOTAVAIL:
                    raise CuckooStartupError(
                        f"Unable to bind ResultServer on {ip}:{port}: {e}.\n"
                        "This usually happens when the virtual network interface for the ResultServer IP is not up, "
                        "or when [resultserver] ip in conf/cuckoo.conf is not set to a valid host IP.\n"
                        "See https://cuckoo.sh/docs/faq/#troubles-problem for more information."
                    ) from None
                else:
                    raise CuckooStartupError(f"Unable to bind ResultServer on {ip}:{port}: {e}") from None

        # We allow user to specify port 0 to get a random port, report it back
        # here
        _, self.port = sock.getsockname()
        try:
            sock.listen(128)
        except OSError as e:
            with suppress(OSError):
                sock.close()
            raise CuckooStartupError(f"Unable to listen on ResultServer {ip}:{self.port}: {e}") from None

        self._sock = sock
        self.thread = Thread(target=self.create_server, args=(sock, pool_size))
        self.thread.daemon = True
        self.thread.start()

    def add_task(self, task, machine):
        """Register a task/machine with the ResultServer."""
        main_task_id = extract_main_task_id(task)
        if self.multiworker:
            self._add_task_multiworker(task, machine, main_task_id=main_task_id)
        else:
            self.instance.add_task(task.id, machine.ip, main_task_id=main_task_id)

    def del_task(self, task, machine):
        """Delete running task and cancel existing handlers."""
        extract_main_task_id(task)
        if self.multiworker:
            self._del_task_multiworker(task, machine)
        else:
            self.instance.del_task(task.id, machine.ip)

    def _add_task_multiworker(self, task, machine, main_task_id=None):
        """Start or reuse a worker process for this VM and register the task."""
        if main_task_id is None:
            main_task_id = extract_main_task_id(task)
        worker = self.workers.get(machine.ip)

        if worker is not None:
            if worker.is_alive() and worker.set_task(task.id, main_task_id=main_task_id):
                log.debug("Task #%d: Registered with worker for %s", task.id, machine.ip)
                return
            log.warning("Replacing unresponsive ResultServer worker for %s (pid %s)", machine.ip, worker.pid)
            self._discard_worker(machine.ip, worker)

        # One fresh attempt only, even when the replacement also fails.
        worker = ResultServerWorkerProcess(ip=machine.ip, port=int(machine.resultserver_port), listen_ip=self.ip)
        worker.start()
        self.workers[machine.ip] = worker
        log.debug("Task #%d: Started worker for %s on port %s", task.id, machine.ip, machine.resultserver_port)
        if not worker.set_task(task.id, main_task_id=main_task_id):
            self._discard_worker(machine.ip, worker)
            raise CuckooOperationalError(
                f"ResultServer worker for {machine.ip} on {self.ip}:{machine.resultserver_port} failed to start for task #{task.id}"
            )
        log.debug("Task #%d: Registered with worker for %s", task.id, machine.ip)

    def _discard_worker(self, ip, worker):
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5)
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)
                if worker.is_alive():
                    raise CuckooOperationalError(f"Could not stop ResultServer worker for {ip}")
        self.workers.pop(ip, None)
        worker.close()

    def _del_task_multiworker(self, task, machine):
        """Clear task from worker. Worker stays alive for reuse."""
        worker = self.workers.get(machine.ip)
        if worker and worker.is_alive():
            if not worker.clear_task():
                try:
                    self._discard_worker(machine.ip, worker)
                except CuckooOperationalError:
                    # Keep tracking the live process, preserving the original analysis outcome.
                    log.exception("Task #%d: Failed to clean up ResultServer worker for %s", task.id, machine.ip)
                return
            log.debug("Task #%d: Cleared from worker for %s", task.id, machine.ip)
        else:
            log.warning("Task #%d: No alive worker found for %s", task.id, machine.ip)

    def shutdown_workers(self):
        """Terminate all multiworker processes."""
        if not getattr(self, "multiworker", False):
            return
        for ip, worker in self.workers.items():
            if worker.is_alive():
                log.info("Terminating ResultServer worker for %s (pid %d)", ip, worker.pid)
                worker.terminate()
                worker.join(timeout=5)
                if worker.is_alive():
                    worker.kill()
                    worker.join(timeout=5)
        self.workers.clear()

    def shutdown(self):
        """Stop the ResultServer (legacy listener or multiworker processes)."""
        if getattr(self, "multiworker", False):
            self.shutdown_workers()
            return
        instance = getattr(self, "instance", None)
        if instance is not None:
            with suppress(Exception):
                instance.stop(timeout=2)
            self.instance = None
        sock = getattr(self, "_sock", None)
        if sock is not None:
            with suppress(OSError):
                sock.close()
            self._sock = None

    @classmethod
    def shutdown_if_running(cls):
        """Shut down the ResultServer singleton if it was instantiated."""
        instance = Singleton._instances.pop(cls, None)
        if instance is not None:
            instance.shutdown()

    def create_server(self, sock, pool_size):
        if pool_size:
            pool = gevent.pool.Pool(pool_size)
        else:
            pool = "default"
        self.instance = GeventResultServerWorker(sock, spawn=pool)
        self.instance.do_run()
