# Copyright (C) 2016-2018 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import base64
import dataclasses
import datetime
import hashlib
import os
import pathlib
import shutil
from tempfile import NamedTemporaryFile

import pytest
from sqlalchemy import event, select, func
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from lib.cuckoo.common.exceptions import CuckooDatabaseError, CuckooUnserviceableTaskError
from lib.cuckoo.common.path_utils import path_mkdir
from lib.cuckoo.common.utils import store_temp_file
from lib.cuckoo.core.data import tasking
from lib.cuckoo.core.data.task import (
    TASK_BANNED,
    TASK_COMPLETED,
    TASK_PENDING,
    TASK_REPORTED,
    TASK_RUNNING,
    Task)
from lib.cuckoo.core.data.guests import Guest
from lib.cuckoo.core.data.samples import Sample
from lib.cuckoo.core.data.machines import Machine, machines_tags
from lib.cuckoo.core.data.db_common import _utcnow_naive, Tag, Error
import lib.cuckoo.core.database
from lib.cuckoo.core.database import _Database


@dataclasses.dataclass
class StorageLayout:
    tmp_path: pathlib.Path
    storage: str
    binary_storage: str
    analyses_storage: str
    tmpdir: str


@pytest.fixture
def storage(tmp_path, request):
    storage = tmp_path / "storage"
    binaries = storage / "binaries"
    binaries.mkdir(mode=0o755, parents=True)
    analyses = storage / "analyses"
    analyses.mkdir(mode=0o755, parents=True)
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir(mode=0o755, parents=True)
    yield StorageLayout(
        tmp_path=tmp_path,
        storage=str(storage),
        binary_storage=str(binaries),
        analyses_storage=str(analyses),
        tmpdir=str(tmpdir),
    )
    shutil.rmtree(str(tmp_path))


@pytest.fixture
def temp_filename(storage: StorageLayout):
    with NamedTemporaryFile(mode="w+", delete=False, dir=storage.storage) as f:
        f.write("hehe")
    yield f.name


@pytest.fixture
def temp_pcap(temp_filename: str, storage: StorageLayout):
    pcap_header_base64 = b"1MOyoQIABAAAAAAAAAAAAAAABAABAAAA"
    pcap_bytes = base64.b64decode(pcap_header_base64)
    yield store_temp_file(pcap_bytes, "%s.pcap" % temp_filename, storage.tmpdir.encode())


@pytest.mark.usefixtures("tmp_cuckoo_root", "storage")
class TestDatabaseEngine:
    """Test database stuff."""

    URI = None

    def add_machine(self, db: _Database, **kwargs) -> Machine:
        dflt = dict(
            name="name0",
            label="label0",
            ip="1.2.3.0",
            platform="windows",
            tags="tag1,x64",
            interface="int0",
            snapshot="snap0",
            resultserver_ip="5.6.7.8",
            resultserver_port="2043",
            arch="x64",
            reserved=False,
        )
        dflt.update(kwargs)
        return db.add_machine(**dflt)

    def test_add_tasks(self, db: _Database, temp_filename: str):
        with db.session.begin():
            # Define the modern count statement once.
            count_stmt = select(func.count(Task.id))

            # Initial state: assert count is 0.
            assert db.session.scalar(count_stmt) == 0

            # Add task path.
            db.add_path(temp_filename)
            assert db.session.scalar(count_stmt) == 1

            # Add task URL.
            db.add_url("http://foo.bar")
            assert db.session.scalar(count_stmt) == 2

    @pytest.mark.parametrize("finish", ("commit", "rollback"))
    def test_add_url_leaves_transaction_to_caller(self, db: _Database, finish):
        db.session.remove()
        session = db.session()
        assert not session.in_transaction()
        commits = []
        rollbacks = []

        def record_commit(connection):
            commits.append(connection)

        def record_rollback(connection):
            rollbacks.append(connection)

        event.listen(db.engine, "commit", record_commit)
        event.listen(db.engine, "rollback", record_rollback)
        try:
            clock = datetime.datetime(2026, 1, 2, 3, 4, 5)
            try:
                with db.session.begin():
                    task_id = db.add_url("https://owned.example/", user_id=42, tags="owned", clock=clock)
                    transaction = session.get_transaction()
                    assert transaction is not None
                    assert transaction.is_active
                    assert commits == []
                    assert rollbacks == []
                    if finish == "rollback":
                        raise RuntimeError("abort caller transaction")
            except RuntimeError:
                pass

            assert not session.in_transaction()
            assert len(commits) == (finish == "commit")
            assert len(rollbacks) == (finish == "rollback")
        finally:
            event.remove(db.engine, "commit", record_commit)
            event.remove(db.engine, "rollback", record_rollback)

        db.session.remove()
        with db.session.begin():
            task = db.session.get(Task, task_id)
            if finish == "rollback":
                assert task is None
            else:
                assert task.user_id == 42
                assert task.clock == clock
                assert {tag.name for tag in task.tags} == {"owned", "x64", "x86"}

    def test_add_url_standalone_commits_complete_task(self, db: _Database):
        clock = datetime.datetime(2026, 2, 3, 4, 5, 6)
        task_id = db.add_url("https://standalone.example/", user_id=7, tags="standalone", clock=clock)
        assert not db.session().in_transaction()
        db.session.remove()
        with db.session.begin():
            task = db.session.get(Task, task_id)
            assert task is not None
            assert task.user_id == 7
            assert task.clock == clock
            assert {tag.name for tag in task.tags} == {"standalone", "x64", "x86"}

    def test_add_path_reuses_concurrent_sample_without_rolling_back_outer_transaction(
        self, db: _Database, temp_filename: str, monkeypatch
    ):
        with db.session.begin():
            existing_sample = db.register_sample(tasking.File(temp_filename))
            sample_id = existing_sample.id

        scalar = db.session.scalar
        sample_lookups = []

        def stale_first_sample_lookup(statement, *args, **kwargs):
            sample_lookups.append(statement)
            if len(sample_lookups) == 1:
                # Another submitter won the insert after our initial lookup.
                return None
            return scalar(statement, *args, **kwargs)

        with db.session.begin():
            before_id = db.add_url("https://before.example/")
            with monkeypatch.context() as patch:
                patch.setattr(db.session, "scalar", stale_first_sample_lookup)
                task_id = db.add_path(temp_filename)

            assert db.session().is_active
            assert db.session.get(Task, task_id).sample_id == sample_id
            after_id = db.add_url("https://after.example/")

        # Both surrounding writes must survive the failed duplicate INSERT,
        # not just remain in the identity map of the submitting session.
        db.session.remove()
        with db.session.begin():
            assert db.session.scalar(select(func.count(Sample.id))) == 1
            assert db.session.get(Task, task_id).sample_id == sample_id
            assert db.session.get(Task, before_id).target == "https://before.example/"
            assert db.session.get(Task, after_id).target == "https://after.example/"

    def test_add_path_skips_extended_hashes_and_reuses_precomputed_hashes(
        self, db: _Database, temp_filename: str, tmp_path, monkeypatch
    ):
        import io

        from lib.cuckoo.common.utils import SampleHashReader

        calc_calls = []
        sha256_calls = []
        orig_calc_hashes = tasking.File.calc_hashes
        orig_calc_sha256 = tasking.File.calc_sha256

        def spy_calc_hashes(file_self, include_extended=True):
            calc_calls.append(include_extended)
            return orig_calc_hashes(file_self, include_extended=include_extended)

        def spy_calc_sha256(file_self):
            sha256_calls.append(file_self.file_path)
            return orig_calc_sha256(file_self)

        monkeypatch.setattr(tasking.File, "calc_hashes", spy_calc_hashes)
        monkeypatch.setattr(tasking.File, "calc_sha256", spy_calc_sha256)

        # Direct add_path without precomputed hashes runs a single pass (no double read) and skips SHA3-384/TLSH.
        task_id_1 = db.add_path(temp_filename)
        assert task_id_1 is not None
        assert calc_calls == [False]
        assert sha256_calls == []

        # Submitting with precomputed downstream hashes (streamed during upload) performs zero hashing reads in db.add().
        new_sample = tmp_path / "streamed_new.bin"
        payload = b"unique-streamed-sample-payload" * 16
        new_sample.write_bytes(payload)
        reader = SampleHashReader(io.BytesIO(payload))
        while reader.read(1024):
            pass
        digests = reader.digests()

        calc_calls.clear()
        sha256_calls.clear()
        task_id_2 = db.add_path(str(new_sample), file_hashes=digests)
        assert task_id_2 is not None
        assert calc_calls == []
        assert sha256_calls == []

        # Second insert of the same sample with precomputed hashes skips hashing and ssdeep completely.
        ssdeep_calls = []
        monkeypatch.setattr(tasking.File, "get_ssdeep", lambda _self: ssdeep_calls.append(1))
        task_id_3 = db.add_path(str(new_sample), file_hashes=digests)
        assert task_id_3 is not None
        assert calc_calls == []
        assert sha256_calls == []
        assert ssdeep_calls == []

        with db.session.begin():
            sample_row = db.session.scalar(select(Sample).where(Sample.sha256 == digests["sha256"]))
            assert sample_row is not None
            assert sample_row.md5 == digests["md5"]
            assert sample_row.crc32 == digests["crc32"]
            assert sample_row.sha1 == digests["sha1"]
            assert sample_row.sha512 == digests["sha512"]


    @pytest.mark.parametrize(
        "detected_platform",
        ("windows", "linux"),
    )
    def test_demuxed_file_platform_is_used_for_task(
        self,
        db: _Database,
        temp_filename: str,
        monkeypatch,
        detected_platform,
    ):
        extracted_file = temp_filename.encode()

        monkeypatch.setattr(
            tasking,
            "demux_sample",
            lambda *_args, **_kwargs: (
                [(extracted_file, detected_platform)],
                [],
            ),
        )

        with db.session.begin():
            task_ids, details = db.demux_sample_and_add_to_db(
                file_path=temp_filename,
                platform="",
            )

        assert details == {}
        assert len(task_ids) == 1

        with db.session.begin():
            task = db.session.get(Task, task_ids[0])
            assert task.platform == detected_platform

    def test_demuxed_archive_with_linux_static_uses_extracted_file(
        self,
        db: _Database,
        storage: StorageLayout,
        monkeypatch,
    ):
        archive_path = pathlib.Path(storage.tmpdir) / "sample_linux.zip"
        archive_path.write_bytes(b"PK\x03\x04archive-placeholder")
        extracted_path = pathlib.Path(storage.tmpdir) / "extracted_elf"
        extracted_path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)

        def fake_demux(target_path, *_args, **_kwargs):
            target_bytes = target_path if isinstance(target_path, bytes) else target_path.encode()
            if target_bytes == str(archive_path).encode():
                return [(str(extracted_path).encode(), "linux")], []
            if os.path.exists(target_bytes):
                return [(target_bytes, "linux")], []
            # Mirrors demux_sample fallback when target file no longer exists on disk
            return [(target_bytes, "")], []

        monkeypatch.setattr(tasking, "demux_sample", fake_demux)
        monkeypatch.setattr(tasking, "LINUX_STATIC", True)
        monkeypatch.setattr(tasking.conf.cuckoo, "delete_archive", True)

        with db.session.begin():
            task_ids, details = db.demux_sample_and_add_to_db(
                file_path=str(archive_path).encode(),
            )

        assert details == {}
        assert len(task_ids) == 1
        assert not archive_path.exists()

        with db.session.begin():
            task = db.session.get(Task, task_ids[0])
            assert task.category == "static"
            assert task.platform == "linux"
            assert task.target == str(extracted_path)
            assert task.association is not None

    @pytest.mark.parametrize(
        "detected_platform,expected_labels",
        (
            ("windows", {"win-label-1", "win-label-2"}),
            ("linux", {"linux-label-1", "linux-label-2"}),
        ),
    )
    def test_machine_all_uses_demuxed_platform(
        self,
        db: _Database,
        temp_filename: str,
        monkeypatch,
        detected_platform,
        expected_labels,
    ):
        extracted_file = temp_filename.encode()

        monkeypatch.setattr(
            tasking,
            "demux_sample",
            lambda *_args, **_kwargs: (
                [(extracted_file, detected_platform)],
                [],
            ),
        )

        with db.session.begin():
            self.add_machine(
                db,
                name="win-name-1",
                label="win-label-1",
                platform="windows",
            )
            self.add_machine(
                db,
                name="win-name-2",
                label="win-label-2",
                platform="windows",
            )
            self.add_machine(
                db,
                name="linux-name-1",
                label="linux-label-1",
                platform="linux",
            )
            self.add_machine(
                db,
                name="linux-name-2",
                label="linux-label-2",
                platform="linux",
            )

            task_ids, details = db.demux_sample_and_add_to_db(
                file_path=temp_filename,
                platform="",
                machine="all",
            )

        assert details == {}
        assert len(task_ids) == 2

        with db.session.begin():
            tasks = [
                db.session.get(Task, task_id)
                for task_id in task_ids
            ]

            assert {task.machine for task in tasks} == expected_labels
            assert {task.platform for task in tasks} == {
                detected_platform
            }

    @pytest.mark.parametrize("runtime", ("nodejs", "bun", "deno"))
    def test_identify_submission_package_js_runtimes(self, db: _Database, monkeypatch, runtime):
        monkeypatch.setattr(tasking.SflockFile, "from_path", lambda _path: None)
        monkeypatch.setattr(tasking, "sflock_identify", lambda _file, check_shellcode=True: runtime)

        assert db.identify_submission_package(b"sample.js") == (runtime, runtime, False)

    def test_error_exists(self, db: _Database):
        err_msg = "A" * 1024
        with db.session.begin():
            task_id = db.add_url("http://google.com/")
        # add_error uses its own session so it persists regardless of the caller's transaction.
        db.add_error(err_msg, task_id)
        with db.session.begin():
            errs = db.view_errors(task_id)
            assert len(errs) == 1
            assert errs[0].message == err_msg
        db.add_error(err_msg, task_id)
        with db.session.begin():
            assert len(db.view_errors(task_id)) == 2

    def test_task_set_options(self, db: _Database, temp_filename: str):
        with pytest.raises(SQLAlchemyError):
            with db.session.begin():
                # Make sure options passed in as a dict are not allowed.
                db.add_path(temp_filename, options={"foo": "bar"})

        with db.session.begin():
            t1 = db.add_path(temp_filename, options="foo=bar")

        with db.session.begin():
            assert db.view_task(t1).options == "foo=bar"

    def test_task_tags_str(self, db: _Database, temp_filename: str):
        with db.session.begin():
            t1 = db.add_path(temp_filename, tags="foo,,bar")
            t2 = db.add_path(temp_filename, tags="boo,,far")

        with db.session.begin():
            t1_tag_list = [str(x.name) for x in list(db.view_task(t1).tags)]
            t2_tag_list = [str(x.name) for x in list(db.view_task(t2).tags)]

        t1_tag_list.sort()
        t2_tag_list.sort()

        assert t1_tag_list == ["bar", "foo"]
        assert t2_tag_list == ["boo", "far"]

    def test_task_tags_pe32(self, db: _Database, temp_pe32: str):
        with db.session.begin():
            t1 = db.add_path(temp_pe32, tags="")

        with db.session.begin():
            task = db.view_task(t1)
            assert ["x86"] == [str(x.name) for x in list(task.tags)]

    def test_task_tags_pe64(self, db: _Database, temp_pe64: str):
        with db.session.begin():
            t1 = db.add_path(temp_pe64, tags="")

        with db.session.begin():
            task = db.view_task(t1)
            assert ["x64"] == [str(x.name) for x in list(task.tags)]

    def test_task_tags_elf(self, db: _Database, temp_elf64: str):
        with db.session.begin():
            t1 = db.add_path(temp_elf64, tags="")

        with db.session.begin():
            task = db.view_task(t1)
            assert ["x64"] == [str(x.name) for x in list(task.tags)]

    def test_truncate_error_msg(self, monkeypatch):
        monkeypatch.setattr(Error, "MAX_LENGTH", 20)
        err = Error("abcdefghijklmnopqrstuvwxyz", 1)
        assert err.message == "abcdefgh...rstuvwxyz"

    def test_reschedule_file(self, db: _Database, temp_filename: str, storage: StorageLayout):
        with db.session.begin():
            task_id = db.add_path(temp_filename)
        with db.session.begin():
            count_stmt = select(func.count(Task.id))
            assert db.session.scalar(count_stmt) == 1

            task = db.view_task(task_id)
            assert task is not None

        db.session.expunge(task)
        assert task.category == "file"

        # write a real sample to storage
        task_path = os.path.join(storage.analyses_storage, str(task.id))
        path_mkdir(task_path)
        shutil.copy(temp_filename, os.path.join(task_path, "binary"))

        with db.session.begin():
            new_task_id = db.reschedule(task_id)
        assert new_task_id is not None

        with db.session.begin():
            new_task = db.view_task(new_task_id)
        assert new_task.category == "file"

    def test_reschedule_static(self, db: _Database, temp_filename: str, storage: StorageLayout):
        with db.session.begin():
            task_ids = db.add_static(temp_filename)
        assert len(task_ids) == 1
        task_id = task_ids[0]
        with db.session.begin():
            count_stmt = select(func.count(Task.id))
            assert db.session.scalar(count_stmt) == 1
            task = db.view_task(task_id)
            assert task is not None
            db.session.expunge_all()
        assert task.category == "static"

        # write a real sample to storage
        static_path = os.path.join(storage.binary_storage, task.sample.sha256)
        shutil.copy(temp_filename, static_path)

        with db.session.begin():
            new_task_id = db.reschedule(task_id)
            assert new_task_id is not None
        with db.session.begin():
            new_task = db.view_task(new_task_id[0])
            assert new_task.category == "static"

    def test_reschedule_pcap(self, db: _Database, temp_pcap: str, storage: StorageLayout):
        with db.session.begin():
            task_id = db.add_pcap(temp_pcap)
        with db.session.begin():
            count_stmt = select(func.count(Task.id))
            assert db.session.scalar(count_stmt) == 1
            task = db.view_task(task_id)
            assert task is not None
            db.session.expunge_all()
        assert task.category == "pcap"

        # write a real sample to storage
        pcap_path = os.path.join(storage.binary_storage, task.sample.sha256)
        shutil.copy(temp_pcap, pcap_path)

        # reschedule the PCAP task
        with db.session.begin():
            new_task_id = db.reschedule(task_id)
        assert new_task_id is not None
        with db.session.begin():
            new_task = db.view_task(new_task_id)
            assert new_task.category == "pcap"

    def test_reschedule_url(self, db: _Database):
        # add a URL task
        with db.session.begin():
            task_id = db.add_url("test_reschedule_url")
        with db.session.begin():
            count_stmt = select(func.count(Task.id))
            assert db.session.scalar(count_stmt) == 1
            task = db.view_task(task_id)
            assert task is not None
            assert task.category == "url"

        # reschedule the URL task
        with db.session.begin():
            new_task_id = db.reschedule(task_id)
        assert new_task_id is not None
        with db.session.begin():
            new_task = db.view_task(new_task_id)
            assert new_task.category == "url"

    def test_add_machine(self, db: _Database):
        with db.session.begin():
            self.add_machine(db, name="name1", label="label1", tags="tag1 tag2,tag3")
            self.add_machine(db, name="name2", label="label2", tags="tag1 tag2", reserved=True)
        with db.session.begin():
            m1 = db.view_machine("name1")
            m2 = db.view_machine("name2")

            assert m1.to_dict() == {
                "status": None,
                "locked": False,
                "name": "name1",
                "resultserver_ip": "5.6.7.8",
                "ip": "1.2.3.0",
                "tags": ["tag1tag2", "tag3"],
                "label": "label1",
                "locked_changed_on": None,
                "platform": "windows",
                "snapshot": "snap0",
                "interface": "int0",
                "status_changed_on": None,
                "id": 1,
                "resultserver_port": "2043",
                "arch": "x64",
                "reserved": False,
                "attributes": {},
            }

            assert m2.to_dict() == {
                "id": 2,
                "interface": "int0",
                "ip": "1.2.3.0",
                "label": "label2",
                "locked": False,
                "locked_changed_on": None,
                "name": "name2",
                "platform": "windows",
                "resultserver_ip": "5.6.7.8",
                "resultserver_port": "2043",
                "snapshot": "snap0",
                "status": None,
                "status_changed_on": None,
                "tags": ["tag1tag2"],
                "arch": "x64",
                "reserved": True,
                "attributes": {},
            }

    def test_machine_attributes(self, db: _Database):
        with db.session.begin():
            self.add_machine(db, name="attr1", label="attrlabel1")

        with db.session.begin():
            m = db.view_machine("attr1")
            assert m.attributes == {}
            assert m.get_attribute("missing") is None
            assert m.get_attribute("missing", "fallback") == "fallback"
            m.set_attribute("provider", "proxmox")
            m.set_attribute("nested", {"vmid": 100})
            m.attributes["direct"] = True

        with db.session.begin():
            m = db.view_machine("attr1")
            assert m.get_attribute("provider") == "proxmox"
            assert m.get_attribute("nested") == {"vmid": 100}
            assert m.get_attribute("direct") is True
            assert m.to_dict()["attributes"] == {
                "provider": "proxmox",
                "nested": {"vmid": 100},
                "direct": True,
            }

        with db.session.begin():
            m = db.view_machine("attr1")
            m.attributes = None

        with db.session.begin():
            m = db.view_machine("attr1")
            assert m.get_attribute("provider") is None
            assert m.get_attribute("provider", "default") == "default"
            m.set_attribute("reinitialized", 1)

        with db.session.begin():
            m = db.view_machine("attr1")
            assert m.attributes == {"reinitialized": 1}

    def test_task_attributes_and_main_task_id(self, db: _Database, temp_filename: str):
        with db.session.begin():
            tid1 = db.add_path(
                temp_filename,
                attributes={"main_task_id": 4242, "worker_node": "worker-1"},
            )
            tid2 = db.add_url(
                "http://example.com",
                attributes='{"main_task_id": 9999, "origin": "dist"}',
            )

        with db.session.begin():
            t1 = db.view_task(tid1)
            assert t1.get_attribute("main_task_id") == 4242
            assert t1.get_attribute("worker_node") == "worker-1"
            assert t1.to_dict()["attributes"] == {
                "main_task_id": 4242,
                "worker_node": "worker-1",
            }
            t1.attributes["in_place"] = True

            t2 = db.view_task(tid2)
            assert t2.get_attribute("main_task_id") == 9999
            assert t2.get_attribute("origin") == "dist"

        with db.session.begin():
            t1 = db.view_task(tid1)
            assert t1.get_attribute("in_place") is True
            t1.attributes = None

        with db.session.begin():
            t1 = db.view_task(tid1)
            assert t1.get_attribute("main_task_id") is None
            assert t1.get_attribute("main_task_id", 0) == 0
            t1.set_attribute("main_task_id", 5555)

        with db.session.begin():
            t1 = db.view_task(tid1)
            assert t1.attributes == {"main_task_id": 5555}

    def test_find_machine_to_service_task_tags_reserved(self, db: _Database):
        with db.session.begin():
            self.add_machine(db, name="name0", label="label0", tags="tag1,x64", reserved=False)
            self.add_machine(db, name="name1", label="label1", tags="tag1,x64", reserved=True)
            self.add_machine(db, name="name2", label="label2", tags="tag1,tag2,x64", reserved=True)
            self.add_machine(db, name="name3", label="label3", tags="tag3,x64", locked=True)
            self.add_machine(db, name="name4", label="label4", tags="tag4,x64", locked=True, reserved=True)
        task1 = Task()
        task1.tags = [Tag("tag1")]
        task2 = Task()
        task2.tags = [Tag("tag2")]
        task3 = Task()
        task3.machine = "label0"
        task4 = Task()
        task4.machine = "label1"
        task5 = Task()
        task5.tags = [Tag("tag3")]
        task6 = Task()
        task6.tags = [Tag("tag4")]
        task7 = Task()
        task7.tags = [Tag("idontexist")]
        with db.session.begin():
            # A task with a tag. An unreserved, unlocked machine exists.
            assert db.find_machine_to_service_task(task1).name == "name0"
            # A task with a tag. A reserved, unlocked machine exists.
            assert db.find_machine_to_service_task(task2).name == "name2"
            # A task with a requested machine that is unreserved and unlocked.
            assert db.find_machine_to_service_task(task3).name == "name0"
            # A task with a requested machine that is reserved and unlocked.
            assert db.find_machine_to_service_task(task4).name == "name1"
            # A task with a tag. An unreserved, locked machine exists.
            assert db.find_machine_to_service_task(task5) is None
            # A task with a tag. A reserved, locked machine exists.
            assert db.find_machine_to_service_task(task6) is None
            # A task with a tag that doesn't match any machines.
            with pytest.raises(CuckooUnserviceableTaskError):
                db.find_machine_to_service_task(task7)

    def test_clean_machines(self, db: _Database):
        """Add a couple machines and make sure that clean_machines removes them and their tags."""
        with db.session.begin():
            for i, tags in ((1, "tag1"), (2, None)):
                self.add_machine(
                    db,
                    name=f"name{i}",
                    label=f"label{i}",
                    ip=f"1.2.3.{i}",
                    tags=tags,
                )
        with db.session.begin():
            db.clean_machines()

        with db.session.begin():
            assert db.session.scalar(select(func.count(Machine.id))) == 0
            assert db.session.scalar(select(func.count(Tag.id))) == 1
            assert db.session.scalar(select(func.count()).select_from(machines_tags)) == 0

    def test_delete_machine(self, db: _Database):
        machines = []
        with db.session.begin():
            for i, tags in ((1, "tag1"), (2, None)):
                machines.append(f"name{i}")
                self.add_machine(
                    db,
                    name=machines[-1],
                    label=f"label{i}",
                    ip=f"1.2.3.{i}",
                    tags=tags,
                )
        with db.session.begin():
            assert db.delete_machine(machines[0])
            assert db.session.scalar(select(func.count(Machine.id))) == 1
            # Attempt to delete the same machine.
            assert not db.delete_machine(machines[0])
            assert db.session.scalar(select(func.count(Machine.id))) == 1
            assert db.delete_machine(machines[1])
            assert db.session.scalar(select(func.count(Machine.id))) == 0

    def test_set_machine_interface(self, db: _Database):
        intf = "newintf"
        with db.session.begin():
            self.add_machine(db)
            assert db.set_machine_interface("label0", intf) is not None
            assert db.set_machine_interface("idontexist", intf) is None

        with db.session.begin():
            assert db.session.scalar(select(Machine).where(Machine.label == "label0")).interface == intf

    def test_set_vnc_port(self, db: _Database):
        with db.session.begin():
            id1 = db.add_url("http://foo.bar")
            id2 = db.add_url("http://foo.bar", options="nomonitor=1")
        with db.session.begin():
            db.set_vnc_port(id1, 6001)
            db.set_vnc_port(id2, 6002)
            # Make sure that it doesn't fail if giving a task ID that doesn't exist.
            db.set_vnc_port(id2 + 1, 6003)
        with db.session.begin():
            t1 = db.session.get(Task, id1)
            assert t1.options == "vnc_port=6001"
            t2 = db.session.get(Task, id2)
            assert t2.options == "nomonitor=1,vnc_port=6002"

    def test_update_clock_file(self, db: _Database, temp_filename: str, monkeypatch, freezer):
        with db.session.begin():
            # This task ID doesn't exist.
            assert db.update_clock(1) is None

            task_id = db.add_path(temp_filename)
            now = _utcnow_naive()
            monkeypatch.setattr(db.cfg.cuckoo, "daydelta", 1)
            new_clock = now + datetime.timedelta(days=1)
            assert db.update_clock(task_id) == new_clock
        with db.session.begin():
            assert db.session.scalar(select(Task)).clock == new_clock

    def test_update_clock_url(self, db: _Database, monkeypatch, freezer):
        with db.session.begin():
            task_id = db.add_url("https://www.google.com")
            now = _utcnow_naive()
            monkeypatch.setattr(tasking.datetime, "utcnow", lambda: now)
            # URL's are unaffected by the daydelta setting.
            monkeypatch.setattr(db.cfg.cuckoo, "daydelta", 1)
            assert db.update_clock(task_id) == now
        with db.session.begin():
            assert db.session.scalar(select(Task)).clock == now

    def test_set_status(self, db: _Database, freezer):
        with db.session.begin():
            assert db.set_status(1, TASK_COMPLETED) is None
            task_id = db.add_url("https://www.google.com")
        with db.session.begin():
            task = db.session.get(Task, task_id)
            assert task.started_on is None
            assert task.completed_on is None
            now = _utcnow_naive()
            freezer.move_to(now)
            db.set_status(task_id, TASK_RUNNING)
            task = db.session.get(Task, task_id)
            assert task.status == TASK_RUNNING
            assert task.started_on == now
            assert task.completed_on is None

            new_now = now + datetime.timedelta(seconds=1)
            freezer.move_to(new_now)
            db.set_status(task_id, TASK_COMPLETED)
            task = db.session.get(Task, task_id)
            assert task.status == TASK_COMPLETED
            assert task.started_on == now
            assert task.completed_on == new_now

    def test_create_guest(self, db: _Database):
        with db.session.begin():
            machine = self.add_machine(db)
            task_id = db.add_url("http://foo.bar")
        with db.session.begin():
            task = db.session.get(Task, task_id)
            guest = db.create_guest(machine, "kvm", task)
            assert guest.name == "name0"
            assert guest.label == "label0"
            assert guest.manager == "kvm"
            assert guest.task_id == task_id
            assert guest.status == "init"
        with db.session.begin():
            assert guest == db.session.scalar(select(Guest))

    @pytest.mark.parametrize(
        "kwargs,expected_machines",
        (
            ({"locked": True}, {"n2"}),
            ({"locked": False}, {"n1", "n4", "n5", "n6"}),
            # Make sure providing a label overrides "include_reserved"
            ({"label": "l3"}, {"n3"}),
            ({"label": "foo"}, set()),
            ({"platform": "windows"}, {"n1", "n2", "n5", "n6"}),
            ({"platform": "osx"}, set()),
            ({"tags": ["tag1"]}, {"n1", "n2", "n4", "n6"}),
            ({"tags": ["foo"]}, set()),
            ({"arch": ["x86"]}, {"n1", "n2", "n4", "n5", "n6"}),
            ({"arch": ["x64"]}, {"n1", "n2", "n4", "n5"}),
            ({"arch": ["xy"]}, set()),
            ({"os_version": ["win10"]}, {"n5"}),
            ({"os_version": ["winxp"]}, set()),
            ({"include_reserved": True}, {"n1", "n2", "n3", "n4", "n5", "n6"}),
        ),
    )
    def test_list_machines(self, db: _Database, kwargs, expected_machines):
        with db.session.begin():
            self.add_machine(db, name="n1", label="l1")
            m = self.add_machine(db, name="n2", label="l2")
            m.locked = True
            self.add_machine(db, name="n3", label="l3", reserved=True)
            self.add_machine(db, name="n4", label="l4", platform="linux")
            self.add_machine(db, name="n5", label="l5", tags="win10")
            self.add_machine(db, name="n6", label="l6", arch="x86")
        with db.session.begin():
            actual_machines = [machine.name for machine in db.list_machines(**kwargs)]
            if kwargs == {"arch": ["x86"]}:
                # This is the only parameter that causes the returned value to be in any
                # guaranteed order.
                assert actual_machines[0] == "n6"
            actual_machines_set = set(actual_machines)
            assert actual_machines_set == expected_machines

    def test_assign_machine_to_task(self, db: _Database):
        with db.session.begin():
            t1 = db.add_url("http://one.com")
            t2 = db.add_url("http://two.com")
            m1 = self.add_machine(db)
        with db.session.begin():
            task1 = db.session.get(Task, t1)
            task2 = db.session.get(Task, t2)
            db.assign_machine_to_task(task1, m1)
            db.assign_machine_to_task(task2, None)
        with db.session.begin():
            task1 = db.session.get(Task, t1)
            task2 = db.session.get(Task, t2)
            assert task1.machine == "label0"
            assert task1.machine_id == m1.id
            assert task2.machine is None
            assert task2.machine_id is None

    def test_lock_machine(self, db: _Database, freezer):
        with db.session.begin():
            m1 = self.add_machine(db)
        with db.session.begin():
            db.lock_machine(m1)
        with db.session.begin():
            m1 = db.session.get(Machine, m1.id)
            assert m1.locked
            assert m1.locked_changed_on == _utcnow_naive()
            assert m1.status == "running"
        freezer.move_to(_utcnow_naive() + datetime.timedelta(minutes=5))
        with db.session.begin():
            assert db.count_machines_running() == 1
            db.unlock_machine(m1)
        with db.session.begin():
            m1 = db.session.get(Machine, m1.id)
            assert not m1.locked
            assert m1.locked_changed_on == _utcnow_naive()
        with db.session.begin():
            assert db.count_machines_running() == 0

    @pytest.mark.parametrize(
        "kwargs,expected_retval",
        (
            ({"machine": "l1"}, None),  # The specified machine is in use.
            ({"machine": "l2"}, "n2"),  # The specified machine is not in use.
            ({"machine": "l3"}, "n3"),  # The specific machine is reserved but not in use.
            ({"machine": "foo"}, CuckooUnserviceableTaskError),  # No such machine exists.
            ({"platform": "windows"}, "n2"),
            ({"platform": "osx"}, CuckooUnserviceableTaskError),
            ({"tags": "tag1"}, "n2"),
            ({"tags": "foo"}, CuckooUnserviceableTaskError),
            ({"tags": "x64"}, "n2"),
            ({"tags": ""}, "n2"),
            ({"tags": "arm"}, CuckooUnserviceableTaskError),
            # msix requires a machine with the win10 or win11 tag.
            ({"package": "msix"}, CuckooUnserviceableTaskError),
            ({"package": "foo"}, "n2"),
        ),
    )
    def test_find_machine_to_service_task(self, db: _Database, temp_filename: str, kwargs, expected_retval):
        with db.session.begin():
            self.add_machine(db, name="n1", label="l1", locked=True)
            self.add_machine(db, name="n2", label="l2", tags="tag1,x64")
            self.add_machine(db, name="n3", label="l3", reserved=True)

            task_id = db.add_path(temp_filename, **kwargs)
        with db.session.begin():
            task = db.session.get(Task, task_id)
            if isinstance(expected_retval, type) and issubclass(expected_retval, Exception):
                with pytest.raises(expected_retval):
                    db.find_machine_to_service_task(task)
            else:
                result = db.find_machine_to_service_task(task)
                if expected_retval is None:
                    assert result is None
                else:
                    assert result.name == expected_retval

    @pytest.mark.parametrize(
        "categories,expected_task",
        (
            (None, "t3"),
            (["url"], "t3"),
            (["file"], "t4"),
            (["other"], None),
        ),
    )
    def test_fetch_task(self, db: _Database, temp_filename, categories, expected_task):
        with db.session.begin():
            tasks = dict(
                t1=db.add_url("https://www.google.com"),
                t2=db.add_url("https://www.google.com"),
                t3=db.add_url("https://www.google.com", priority=2),
                t4=db.add_path(temp_filename),
            )
            db.set_status(tasks["t2"], TASK_RUNNING)
        with db.session.begin():
            task = db.fetch_task(categories)
            if expected_task is None:
                assert task is None
            else:
                assert task.id == tasks[expected_task]
                assert task.status == TASK_RUNNING

    def test_guest(self, db: _Database, freezer):
        with db.session.begin():
            machine = self.add_machine(db)
            task_id = db.add_url("http://foo.bar")
            task = db.session.get(Task, task_id)
            guest = db.create_guest(machine, "kvm", task)
        with db.session.begin():
            db.guest_set_status(task_id, "completed")
            # Make sure it doesn't fall over when given a task that doesn't exist.
            db.guest_set_status(task_id + 1, "completed")
        with db.session.begin():
            guest_id = guest.id
            guest = db.session.scalar(select(Guest))
            assert guest is not None and guest.status == "completed"
            assert db.guest_get_status(task_id) == "completed"
            assert db.guest_get_status(task_id + 1) is None
            db.guest_stop(guest_id)
        with db.session.begin():
            guest = db.session.scalar(select(Guest))
            assert guest is not None and guest.shutdown_on == _utcnow_naive()
            db.guest_stop(guest_id + 1)
            db.guest_remove(guest_id)
        with db.session.begin():
            assert db.session.scalar(select(Guest)) is None
            db.guest_remove(guest_id + 1)

    @pytest.mark.parametrize(
        "kwargs,expected_retval",
        (
            ({"label": "l1"}, 0),
            ({"label": "l2"}, 1),
            ({"label": "l3"}, 1),
            ({"label": "foo"}, 0),
            ({"platform": "windows"}, 2),
            ({"platform": "osx"}, 0),
            ({"tags": ["tag1"]}, 2),
            ({"tags": ["foo"]}, 0),
            ({"arch": ["x64"]}, 1),
            ({"arch": ["x86"]}, 2),
            ({"arch": ["arm"]}, 0),
            # msix requires a machine with the win10 or win11 tag.
            ({"os_version": ["win10"]}, 1),
            ({"os_version": ["foo"]}, 0),
            ({"include_reserved": True}, 3),
        ),
    )
    def test_count_machines_available(self, db: _Database, kwargs, expected_retval):
        with db.session.begin():
            m = self.add_machine(db, name="n1", label="l1")
            m.locked = True
            self.add_machine(db, name="n2", label="l2", tags="tag1,x64")
            self.add_machine(db, name="n3", label="l3", reserved=True)
            self.add_machine(db, name="n4", label="l4", tags="tag1,win10", arch="x86")
        with db.session.begin():
            assert db.count_machines_available(**kwargs) == expected_retval

    def test_get_available_machines(self, db: _Database):
        with db.session.begin():
            m = self.add_machine(db, name="n1", label="l1")
            m.locked = True
            self.add_machine(db, name="n2", label="l2", tags="tag1,x64")
            self.add_machine(db, name="n3", label="l3", reserved=True)
        with db.session.begin():
            assert set(m.label for m in db.get_available_machines()) == {"l2", "l3"}

    def test_set_machine_status(self, db: _Database, freezer):
        with db.session.begin():
            self.add_machine(db, name="n1", label="l1")
            self.add_machine(db, name="n2", label="l2")
        with db.session.begin():
            db.set_machine_status("l2", "running")
        with db.session.begin():
            machine = db.session.scalar(select(Machine).where(Machine.label == "l2"))
            assert machine.status == "running"
            assert machine.status_changed_on == _utcnow_naive()

            machine = db.session.scalar(select(Machine).where(Machine.label == "l1"))
            assert machine.status != "running"

    def test_set_machine_status_handles_operational_error(self, db: _Database, mocker):
        mocker.patch.object(
            db.session,
            "scalar",
            side_effect=OperationalError("SELECT 1", {}, Exception("server closed the connection unexpectedly")),
        )
        mock_rollback = mocker.spy(db.session, "rollback")
        db.set_machine_status("l1", "poweroff")
        assert mock_rollback.called

    def test_set_machine_status_propagates_operational_error(self, db: _Database, mocker):
        """When inside an outer caller transaction, DB errors propagate so the outer unit rolls back."""
        mocker.patch.object(
            db.session,
            "scalar",
            side_effect=OperationalError("SELECT 1", {}, Exception("server closed the connection unexpectedly")),
        )
        mock_remove = mocker.spy(db.session, "remove")
        with pytest.raises(OperationalError):
            with db.session.begin():
                db.set_machine_status("l1", "poweroff")
        assert mock_remove.call_count == 1

    @pytest.mark.parametrize(
        "kwargs,expected_count",
        (
            ({}, 3),
            ({"category": "url"}, 2),
            ({"category": "foo"}, 0),
            ({"status": "running"}, 1),
            ({"status": "foo"}, 0),
            ({"not_status": "running"}, 2),
            ({"not_status": "foo"}, 3),
            ({"status": "running", "not_status": "running"}, 0),
        ),
    )
    def test_count_matching_tasks(self, db: _Database, temp_filename, kwargs, expected_count):
        with db.session.begin():
            db.add_path(temp_filename)
            db.add_url("https://www.google.com")
            t3 = db.add_url("https://www.bing.com")
            db.set_status(t3, "running")
        with db.session.begin():
            assert db.count_matching_tasks(**kwargs) == expected_count

    def test_check_file_uniq(self, db: _Database, temp_filename, freezer):
        with db.session.begin():
            assert not db.check_file_uniq("a")
            db.add_path(temp_filename)
        with db.session.begin():
            with open(temp_filename, "rb") as fil:
                sha256 = hashlib.sha256(fil.read()).hexdigest()
            assert db.check_file_uniq(sha256)
            freezer.move_to(_utcnow_naive() + datetime.timedelta(hours=2))
            assert not db.check_file_uniq(sha256, hours=1)

    # ToDo upgrade to add really parent check
    def test_get_parent_sample_by_task(self, db: _Database, temp_filename):
        dct = dict(
            md5="md5",
            crc32="crc32",
            sha1="sha1",
            sha256="sha256",
            sha512="sha512",
            file_size=100,
            file_type="file_type",
            ssdeep="ssdeep",
            source_url="source_url",
        )
        with db.session.begin():
            with db.session.begin_nested():
                sample = Sample(**dct)
                db.session.add(sample)
            sample_id = sample.id
            task_id = db.add_path(temp_filename)
            sample2 = db.session.scalar(select(Sample).where(Sample.id != sample.id))
            sample2.parent = sample_id

        with db.session.begin():
            # exp_val = dict(**dct, parent=None, id=sample_id)
            assert db.get_parent_sample_from_task(task_id=task_id) is None
            assert db.get_parent_sample_from_task(task_id=task_id + 1) is None

    def test_create_parent_child_link(self, db: _Database, temp_filename):
        """
        Tests that creating a parent, child, task, and the association
        link between them works correctly.
        """
        # 1. Create the objects in Python
        parent_dct = dict(
            md5="md5",
            crc32="crc32",
            sha1="sha1",
            sha256="sha256",
            sha512="sha512",
            file_size=100,
            file_type="file_type",
            ssdeep="ssdeep",
            source_url="source_url",
        )

        with db.session.begin():
            parent_archive = Sample(**parent_dct)
            task_id = db.add_path(temp_filename, parent_sample=parent_archive)

        with db.session.begin():
            child = db.find_sample(task_id=task_id)
            child_by_parent = db.find_sample(parent=parent_archive.id)
            assert child[0].sample.id == child_by_parent[0].id
            assert db.get_children_by_parent_id(parent_archive.id)[0].id == child[0].sample.id

    def test_list_tasks(self, db: _Database, temp_filename, freezer):
        with db.session.begin():
            t1 = db.add_path(temp_filename, options="minhook=1")
            t2 = db.add_url("https://2.com", tags_tasks="tag1")
            t3 = db.add_url("https://3.com", user_id=5)
        start = _utcnow_naive()
        with db.session.begin():

            def get_ids(**kwargs):
                return [t.id for t in db.list_tasks(**kwargs)]

            assert get_ids(limit=1) == [t3]
            assert get_ids(category="url") == [t2, t3]
            assert get_ids(offset=1) == [t2, t1]
            with db.session.begin_nested() as nested:
                now = start + datetime.timedelta(minutes=1)
                freezer.move_to(now)
                db.set_status(t2, TASK_COMPLETED)
                task = db.session.get(Task, t1)
                task2 = db.session.get(Task, t2)
                task3 = db.session.get(Task, t3)

                task.added_on = start
                task2.added_on = start + datetime.timedelta(seconds=1)
                task3.added_on = now
                assert get_ids(status=TASK_COMPLETED) == [t2]
                assert get_ids(not_status=TASK_COMPLETED) == [t3, t1]
                assert get_ids(completed_after=start) == [t2]
                assert get_ids(order_by=(Task.completed_on, Task.id)) == [t1, t3, t2]
                assert get_ids(order_by=(Task.id)) == [t1, t2, t3]
                assert get_ids(added_before=now) == [t2, t1]
                nested.rollback()
            assert get_ids(sample_id=1) == [t1]
            assert get_ids(id_before=t3) == [t2, t1]
            assert get_ids(id_after=t2) == [t3]
            assert get_ids(options_like="minhook") == [t1]
            assert get_ids(options_not_like="minhook") == [t3, t2]
            assert get_ids(tags_tasks_like="1") == [t2]
            assert get_ids(task_ids=(t1, t2)) == [t1, t2]
            assert get_ids(task_ids=(t3 + 1,)) == []
            assert get_ids(user_id=5) == [t3]
            assert get_ids(user_id=0) == [t2, t1]

    def test_minmax_tasks(self, db: _Database, freezer):
        with db.session.begin():
            assert db.minmax_tasks() == (0, 0)

        start_time = _utcnow_naive()
        with db.session.begin():
            t1 = db.add_url("https://1.com")
            t2 = db.add_url("https://2.com")
            t3 = db.add_url("https://3.com")
            t4 = db.add_url("https://4.com")
            _t5 = db.add_url("https://5.com")
            t2_started = start_time
            freezer.move_to(t2_started)
            db.set_status(t2, TASK_RUNNING)
            freezer.move_to(start_time + datetime.timedelta(minutes=1))
            db.set_status(t1, TASK_RUNNING)
            freezer.move_to(start_time + datetime.timedelta(minutes=2))
            db.set_status(t3, TASK_RUNNING)
            freezer.move_to(start_time + datetime.timedelta(minutes=3))
            db.set_status(t4, TASK_RUNNING)
            # t5 has not started

            freezer.move_to(start_time + datetime.timedelta(minutes=4))
            db.set_status(t1, TASK_COMPLETED)
            # t2 is still running
            freezer.move_to(start_time + datetime.timedelta(minutes=5))
            db.set_status(t4, TASK_COMPLETED)
            t3_completed = start_time + datetime.timedelta(minutes=6)
            freezer.move_to(t3_completed)
            db.set_status(t3, TASK_COMPLETED)
        with db.session.begin():
            assert db.minmax_tasks() == (int(t2_started.timestamp()), int(t3_completed.timestamp()))

    def test_get_tlp_tasks(self, db: _Database):
        with db.session.begin():
            db.add_url("https://1.com")
        with db.session.begin():
            assert db.get_tlp_tasks() == []
        with db.session.begin():
            t2 = db.add_url("https://2.com", tlp="true")
        with db.session.begin():
            assert db.get_tlp_tasks() == [t2]

    def test_get_file_types(self, db: _Database, temp_filename):
        with db.session.begin():
            assert db.get_file_types() == []
        with db.session.begin():
            for i in range(2):
                db.session.add(
                    Sample(
                        md5=f"md5_{i}",
                        sha1=f"sha1_{i}",
                        crc32=f"crc32_{i}",
                        sha256=f"sha256_{i}",
                        sha512=f"sha512_{i}",
                        file_size=100 + i,
                        file_type=f"file_type_{i}",
                    )
                )
        with db.session.begin():
            assert db.get_file_types() == ["file_type_0", "file_type_1"]

    def test_get_tasks_status_count(self, db: _Database):
        with db.session.begin():
            assert db.get_tasks_status_count() == {}
        with db.session.begin():
            _t1 = db.add_url("https://1.com")
            t2 = db.add_url("https://2.com")
            t3 = db.add_url("https://3.com")
            db.set_status(t2, TASK_RUNNING)
            db.set_status(t3, TASK_RUNNING)
        with db.session.begin():
            assert db.get_tasks_status_count() == {
                TASK_PENDING: 1,
                TASK_RUNNING: 2,
            }

    def test_count_tasks(self, db: _Database):
        with db.session.begin():
            assert db.count_tasks() == 0
        with db.session.begin():
            _t1 = db.add_url("https://1.com")
            t2 = db.add_url("https://2.com")
            t3 = db.add_url("https://3.com")
            db.set_status(t2, TASK_RUNNING)
            db.set_status(t3, TASK_RUNNING)
        with db.session.begin():
            assert db.count_tasks() == 3
            assert db.count_tasks(status=TASK_RUNNING) == 2
            assert db.count_tasks(status=TASK_COMPLETED) == 0

    def test_delete_task(self, db: _Database, temp_filename):
        with db.session.begin():
            t1 = db.add_url("https://1.com")
            t2 = db.add_path(temp_filename, tags="x86")
        with db.session.begin():
            db.delete_task(t2)
        with db.session.begin():
            tasks = db.session.scalars(select(Task)).all()
            assert len(tasks) == 1
            assert tasks[0].id == t1
            assert not db.delete_task(t2)

    def test_delete_tasks(self, db: _Database, temp_filename):
        """Test the delete_tasks method.

        We need a new session after calling delete_tasks.
        """
        with db.session.begin():
            t1 = db.add_url("https://1.com")
            t2 = db.add_path(temp_filename, tags="x86")
            t3 = db.add_url("https://3.com")
        with db.session.begin():
            assert db.delete_tasks(task_ids=[])
            assert db.delete_tasks(task_ids=[t1, t2, t3 + 1])
        with db.session.begin():
            tasks = db.session.scalars(select(Task)).all()
            assert len(tasks) == 1
            assert tasks[0].id == t3
            assert db.delete_tasks(task_ids=[t1, t2])
        with db.session.begin():
            tasks = db.session.scalars(select(Task)).all()
            assert len(tasks) == 1
            assert tasks[0].id == t3

    def test_delete_tasks_commits_with_caller_transaction(self, db: _Database, temp_filename: str):
        """delete_tasks/delete_task do not commit themselves; the caller's transaction does."""
        with db.session.begin():
            t1 = db.add_url("https://1.com")
            t2 = db.add_path(temp_filename, tags="x86")
            t3 = db.add_url("https://3.com")

        with db.session.begin():
            assert len(db.list_tasks(id_after=(t1 - 1), id_before=(t3 + 1))) == 3
            assert db.delete_tasks(task_ids=[t1, t2])

        # Simulate a cleaner script exit; the delete must already be committed.
        db.session.remove()
        with db.session.begin():
            remaining = db.list_tasks(id_after=(t1 - 1), id_before=(t3 + 1))
            assert [t.id for t in remaining] == [t3]

    def test_delete_tasks_with_errors(self, db: _Database):
        """Test delete_tasks when tasks have associated Error records."""
        if db.engine.dialect.name == "sqlite":
            from sqlalchemy import text

            with db.session.begin():
                db.session.execute(text("PRAGMA foreign_keys = ON"))

        with db.session.begin():
            t1 = db.add_url("https://1.com")
            t2 = db.add_url("https://2.com")

        # Add error messages associated with the tasks
        db.add_error("Test error message 1", t1)
        db.add_error("Test error message 2", t2)

        # Assert that the tasks are deleted successfully
        with db.session.begin():
            assert db.delete_tasks(task_ids=[t1])

        with db.session.begin():
            # Check tasks and errors remaining
            tasks = db.session.scalars(select(Task)).all()
            assert len(tasks) == 1
            assert tasks[0].id == t2

            errors = db.session.scalars(select(Error)).all()
            assert len(errors) == 1
            assert errors[0].task_id == t2

    def test_view_sample(self, db: _Database):
        with db.session.begin():
            samples = []
            for i in range(2):
                samples.append(
                    Sample(
                        md5=f"md5_{i}",
                        sha1=f"sha1_{i}",
                        crc32=f"crc32_{i}",
                        sha256=f"sha256_{i}",
                        sha512=f"sha512_{i}",
                        file_size=100 + i,
                        file_type=f"file_type_{i}",
                    )
                )
                with db.session.begin_nested():
                    db.session.add(samples[-1])
                db.session.expunge(samples[-1])
        with db.session.begin():
            assert db.view_sample(samples[-1].id).to_dict() == samples[-1].to_dict()
            assert db.view_sample(samples[-1].id + 1) is None

    # ToDo update test to add parent/children checks
    def test_find_sample(self, db: _Database, temp_filename):
        with db.session.begin():
            samples = []
            for i in range(2):
                sample = Sample(
                    md5=f"md5_{i}",
                    sha1=f"sha1_{i}",
                    crc32=f"crc32_{i}",
                    sha256=f"sha256_{i}",
                    sha512=f"sha512_{i}",
                    file_size=100 + i,
                    file_type=f"file_type_{i}",
                )
                with db.session.begin_nested():
                    db.session.add(sample)
                samples.append(sample)
            t1 = db.add_path(temp_filename)
            with open(temp_filename, "rb") as fil:
                sha256 = hashlib.sha256(fil.read()).hexdigest()
            task_sample = db.session.scalar(select(Sample.id).where(Sample.sha256 == sha256))
        with db.session.begin():
            assert db.find_sample() is None
            assert db.find_sample(md5="md5_1").id == samples[1].id
            assert db.find_sample(sha1="sha1_1").id == samples[1].id
            assert db.find_sample(sha256="sha256_0").id == samples[0].id
            # ToDo fix here
            # assert [s.id for s in db.find_sample(parent=samples[0].id)] == samples[1:]
            # assert [s.id for s in db.find_sample(parent=samples[1].id)] == []
            # When a task_id is passed, find_sample returns Task objects instead of Sample objects.
            assert [t.sample.id for t in db.find_sample(task_id=t1)] == [task_sample]
            assert [s.id for s in db.find_sample(sample_id=samples[1].id)] == [samples[1].id]

    def test_sample_still_used(self, db: _Database, temp_filename):
        with db.session.begin():
            t1 = db.add_path(temp_filename)
        with open(temp_filename, "rb") as fil:
            sha256 = hashlib.sha256(fil.read()).hexdigest()
        with db.session.begin():
            # No other tasks are associated with this sample.
            assert not db.sample_still_used(sha256, t1)
        with db.session.begin():
            # Add another task for the sample.
            t2 = db.add_path(temp_filename)
        with db.session.begin():
            # So now it IS still being used.
            assert db.sample_still_used(sha256, t1)
        with db.session.begin():
            # Mark the second task as completed...
            db.set_status(t2, TASK_COMPLETED)
        with db.session.begin():
            # So it is no longer "used".
            assert not db.sample_still_used(sha256, t1)

    def test_count_samples(self, db: _Database, temp_filename):
        with db.session.begin():
            assert db.count_samples() == 0
            db.add_path(temp_filename)
        with db.session.begin():
            assert db.count_samples() == 1

    def test_view_machine_by_label(self, db: _Database):
        with db.session.begin():
            m0 = self.add_machine(db, name="name0", label="label0")
            self.add_machine(db, name="name1", label="label1")
            assert db.view_machine_by_label("foo") is None
            m0_dict = db.session.get(Machine, m0.id)
            assert db.view_machine_by_label("label0").id == m0_dict.id

    def test_get_source_url(self, db: _Database, temp_filename):
        with db.session.begin():
            assert db.get_source_url() is None
            assert db.get_source_url(1) is None
            db.add_path(temp_filename)
            with open(temp_filename, "a") as fil:
                fil.write("a")
            db.add_path(temp_filename)
            url = "https://badguys.com"
            sample = db.session.get(Sample, 1)
            sample.source_url = url
        with db.session.begin():
            assert db.get_source_url(1) == url
            assert db.get_source_url(2) is None

    def test_ban_user_tasks(self, db: _Database):
        with db.session.begin():
            t1 = db.add_url("https://1.com", user_id=0)
            t2 = db.add_url("https://2.com", user_id=1)
            t3 = db.add_url("https://3.com", user_id=1)
            t4 = db.add_url("https://3.com", user_id=1)
            db.set_status(t4, TASK_COMPLETED)
        with db.session.begin():
            db.ban_user_tasks(1)
            assert db.session.get(Task, t1).status == TASK_PENDING
            assert db.session.get(Task, t2).status == TASK_BANNED
            assert db.session.get(Task, t3).status == TASK_BANNED
            assert db.session.get(Task, t4).status == TASK_COMPLETED

    def test_tasks_reprocess(self, db: _Database):
        with db.session.begin():
            err, _msg, old_status = db.tasks_reprocess(1)
            assert err is True
            assert old_status == ""
            t1 = db.add_url("https://1.com")
        with db.session.begin():
            err, _msg, old_status = db.tasks_reprocess(t1)
            assert err is True
            assert old_status == TASK_PENDING
            db.set_status(t1, TASK_REPORTED)
        with db.session.begin():
            err, _msg, old_status = db.tasks_reprocess(t1)
            assert err is False
            assert old_status == TASK_REPORTED
            assert db.session.get(Task, t1).status == TASK_COMPLETED

    @pytest.mark.parametrize(
        "task,machines,expected_result",
        # @param task : dictionary describing the task to be created
        # @param machines : list of machines to be created
        # @param expected_result : expected_result of the function (number of machines after being filtered)
        (
            # No filter and all machines are returned
            (
                {
                    "label": "task0",
                    "machine": None,
                    "platform": None,
                    "tags": None,
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                ],
                2,
            ),
            # Filtering by label only
            (
                {
                    "label": "task1",
                    "machine": "machine1",
                    "platform": None,
                    "tags": None,
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                ],
                1,
            ),
            # Filtering by label only
            (
                {
                    "label": "task2",
                    "machine": "machine1",
                    "platform": None,
                    "tags": None,
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine2", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine3", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag2"},
                ],
                0,
            ),
            # Filtering by platform only
            (
                {
                    "label": "task3",
                    "machine": None,
                    "platform": "windows",
                    "tags": None,
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag2"},
                ],
                2,
            ),
            # Filtering by platform only
            (
                {
                    "label": "task4",
                    "machine": None,
                    "platform": "windows",
                    "tags": None,
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag2"},
                ],
                0,
            ),
            # Filtering by tags only
            (
                {
                    "label": "task5",
                    "machine": None,
                    "platform": None,
                    "tags": "tag1",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                2,
            ),
            # Filtering by tags only
            (
                {
                    "label": "task6",
                    "machine": None,
                    "platform": None,
                    "tags": "tag1",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag2"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag2"},
                ],
                0,
            ),
            # Filtering by archs only
            (
                {
                    "label": "task7",
                    "machine": None,
                    "platform": None,
                    "tags": "tag1,x64",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                2,
            ),
            # Filtering by archs only
            (
                {
                    "label": "task8",
                    "machine": None,
                    "platform": None,
                    "tags": "tag1,x64",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x86", "tags": "tag2"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x86", "tags": "tag2"},
                ],
                0,
            ),
            # Filtering by os_version only
            (
                {
                    "label": "task9",
                    "machine": None,
                    "platform": None,
                    "tags": None,
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [
                    {
                        "label": "machine1",
                        "reserved": False,
                        "platform": "windows",
                        "arch": "x64",
                        "tags": "tag1,win10",
                    },
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                1,
            ),
            # Filtering by os_version only
            (
                {
                    "label": "task10",
                    "machine": None,
                    "platform": None,
                    "tags": None,
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                0,
            ),
            # Filtering including the reserved machines
            (
                {
                    "label": "task11",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": None,
                    "include_reserved": True,
                },
                [
                    {"label": "machine1", "reserved": True, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                ],
                2,
            ),
            # Filtering excluding the reserved machines
            (
                {
                    "label": "task12",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": True, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                0,
            ),
            # Filtering by tags and os_version
            (
                {
                    "label": "task13",
                    "machine": None,
                    "platform": None,
                    "tags": "tag1",
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [
                    {
                        "label": "machine1",
                        "reserved": False,
                        "platform": "windows",
                        "arch": "x64",
                        "tags": "tag1,win10",
                    },
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                1,
            ),
            # Filtering by tags and os_version
            (
                {
                    "label": "task14",
                    "machine": None,
                    "platform": None,
                    "tags": "tag1",
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                0,
            ),
            # Filtering by platform and tags
            (
                {
                    "label": "task15",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag2"},
                ],
                1,
            ),
            # Filtering by platform and tags
            (
                {
                    "label": "task16",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": None,
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag2"},
                ],
                0,
            ),
            # Filtering by platform,tags and os_version
            (
                {
                    "label": "task17",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [
                    {
                        "label": "machine1",
                        "reserved": False,
                        "platform": "windows",
                        "arch": "x64",
                        "tags": "tag1,win10",
                    },
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                1,
            ),
            # Filtering by platform,tags and os_version
            (
                {
                    "label": "task18",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [
                    {"label": "machine1", "reserved": False, "platform": "windows", "arch": "x64", "tags": "tag1"},
                    {"label": "machine2", "reserved": False, "platform": "linux", "arch": "x64", "tags": "tag1"},
                ],
                0,
            ),
            # Filtering by platform,tags and os_version
            (
                {
                    "label": "task19",
                    "machine": None,
                    "platform": "windows",
                    "tags": "tag1",
                    "os_version": ["win10"],
                    "include_reserved": False,
                },
                [],
                0,
            ),
        ),
    )
    def test_filter_machines_to_task(self, task, machines, expected_result, db: _Database):
        with db.session.begin():
            for machine in machines:
                machine_name = (
                    str(machine["label"]) + str(machine["platform"]) + str(machine["arch"]) + str(task["label"].replace("task", ""))
                )
                db.add_machine(
                    name=machine_name,
                    label=machine["label"],
                    ip="1.2.3.4",
                    platform=machine["platform"],
                    tags=machine["tags"],
                    interface="int0",
                    snapshot="snap0",
                    resultserver_ip="5.6.7.8",
                    resultserver_port="2043",
                    arch=machine["arch"],
                    reserved=machine["reserved"],
                )
        if task["tags"] is not None:
            task_archs = [tag for tag in task["tags"].split(",") if tag in ("x86", "x64")]
            task_tags = [tag for tag in task["tags"].split(",") if tag not in task_archs]
        else:
            task_archs = None
            task_tags = None
        with db.session.begin():
            created_machines = select(Machine)
            output_machines = db.filter_machines_to_task(
                statement=created_machines,
                label=task["machine"],
                platform=task["platform"],
                tags=task_tags,
                archs=task_archs,
                os_version=task["os_version"],
                include_reserved=task["include_reserved"],
            )
            assert len(db.session.scalars(output_machines).all()) == expected_result

    def test_id_coercion_robustness(self, db: _Database, temp_filename: str):
        with db.session.begin():
            t1 = db.add_path(temp_filename)

        with db.session.begin():
            # Test view_task with string task_id
            task = db.view_task(str(t1))
            assert task is not None
            assert task.id == t1

            # Test view_task with invalid task_id
            assert db.view_task("not-an-int") is None

            # Test view_errors with invalid task_id
            assert db.view_errors("not-an-int") == []

            # Test set_vnc_port with invalid task_id (should not raise exception)
            db.set_vnc_port("not-an-int", 5901)

        with db.session.begin():
            # Test guest_get_status/set_status with string and invalid task_id
            assert db.guest_get_status(str(t1)) is None
            assert db.guest_get_status("not-an-int") is None
            db.guest_set_status("not-an-int", "running")

        with db.session.begin():
            assert db.get_parent_sample_from_task(str(t1)) is None
            assert db.get_parent_sample_from_task("not-an-int") is None

    def test_transaction_strict_mode_rejects_unwrapped_statement(self, db: _Database):
        with pytest.raises(CuckooDatabaseError, match="outside db.transaction"):
            db.session.scalar(select(func.count(Task.id)))
        db.session.remove()

    def test_transaction_warns_once_per_site_when_not_strict(self, db: _Database, caplog, monkeypatch):
        # `db` is the Database() proxy; patch the real instance it forwards to.
        monkeypatch.setattr(lib.cuckoo.core.database._DATABASE, "strict_transactions", False)
        for _ in range(2):
            db.session.scalar(select(func.count(Task.id)))
        warnings = [r for r in caplog.records if "outside db.transaction" in r.getMessage()]
        assert len(warnings) == 1
        # The next explicit transaction adopts and commits the dangling one.
        with db.transaction():
            pass
        assert not db.session().in_transaction()

    def test_transaction_nested_joins_outer(self, db: _Database, temp_filename: str):
        with db.transaction():
            t1 = db.add_path(temp_filename)
            with db.session.begin():
                t2 = db.add_url("http://nested.example.com")
            # Leaving the nested block must not commit or end the outer transaction.
            assert db.session().in_transaction()
        assert not db.session().in_transaction()
        with db.transaction():
            assert db.view_task(t1) is not None
            assert db.view_task(t2) is not None

    def test_transaction_nested_error_rolls_back_outer(self, db: _Database, temp_filename: str):
        with pytest.raises(RuntimeError):
            with db.transaction():
                tid = db.add_path(temp_filename)
                with db.transaction():
                    raise RuntimeError("boom")
        with db.transaction():
            assert db.view_task(tid) is None

    def test_transaction_swallowed_nested_db_error_poisons_outer(self, db: _Database, temp_filename: str):
        """A DB error swallowed between nested and outer blocks must not be committed."""
        with pytest.raises(CuckooDatabaseError, match="nested database operation failed"):
            with db.transaction():
                tid = db.add_path(temp_filename)
                try:
                    with db.transaction():
                        raise OperationalError("UPDATE", {}, Exception("aborted"))
                except OperationalError:
                    pass
        with db.transaction():
            assert db.view_task(tid) is None

    def test_transaction_removes_session_on_operational_error(self, db: _Database, mocker):
        mock_remove = mocker.spy(db.session, "remove")
        with pytest.raises(OperationalError):
            with db.transaction():
                raise OperationalError("SELECT 1", {}, Exception("connection closed"))
        assert mock_remove.call_count == 1

    def test_set_machine_status_requires_caller_transaction(self, db: _Database):
        with db.transaction():
            label = self.add_machine(db, name="test_mach_standalone", label="mach_standalone", ip="1.2.3.99").label
        with db.transaction():
            db.set_machine_status(label, "running")
        with db.transaction():
            assert db.view_machine_by_label(label).status == "running"

    def test_delete_task_inside_outer_transaction(self, db: _Database, temp_filename: str):
        with db.transaction():
            tid = db.add_path(temp_filename)
        with db.transaction():
            assert db.delete_task(tid)
            assert db.session().in_transaction()
        with db.transaction():
            assert db.view_task(tid) is None
            assert db.delete_task(tid) is False

    def test_is_operational_error_helper(self):
        from lib.cuckoo.core.database import is_operational_error

        class FakeBase(Exception):
            pass

        FakeBase.__name__ = "OperationalError"

        class SubError(FakeBase):
            pass

        assert is_operational_error(OperationalError("stmt", {}, Exception("down")))
        assert is_operational_error(SubError("db down"))
        assert not is_operational_error(RuntimeError("other"))

    def test_do_connect_retry_postgresql(self, monkeypatch):
        import time
        from sqlalchemy import create_engine

        delays = []
        monkeypatch.setattr(time, "sleep", lambda s: delays.append(s))

        calls = []

        class FakeDBAPIOperationalError(Exception):
            pass

        FakeDBAPIOperationalError.__name__ = "OperationalError"

        class CannotConnectNow(FakeDBAPIOperationalError):
            pass

        class FakeDialect:
            def connect(self, *args, **kwargs):
                calls.append(1)
                if len(calls) < 3:
                    raise CannotConnectNow("server starting up")
                return "fake_connection"

        engine = create_engine("sqlite:///:memory:")
        listener = _Database._register_postgresql_connect_retry(engine)
        conn = listener(FakeDialect(), None, (), {})
        assert conn == "fake_connection"
        assert len(calls) == 3
        assert delays == [1, 2]

    def test_do_connect_does_not_retry_auth_failure(self, monkeypatch):
        import time

        from sqlalchemy import create_engine

        delays = []
        monkeypatch.setattr(time, "sleep", lambda s: delays.append(s))

        class FakeDBAPIOperationalError(Exception):
            pass

        FakeDBAPIOperationalError.__name__ = "OperationalError"

        class FakeDialect:
            calls = 0

            def connect(self, *args, **kwargs):
                FakeDialect.calls += 1
                raise FakeDBAPIOperationalError('FATAL:  password authentication failed for user "cape"')

        engine = create_engine("sqlite:///:memory:")
        listener = _Database._register_postgresql_connect_retry(engine)
        with pytest.raises(FakeDBAPIOperationalError):
            listener(FakeDialect(), None, (), {})
        assert FakeDialect.calls == 1
        assert delays == []

    def test_get_or_create_does_not_return_rolled_back_instance(self, db: _Database):
        with pytest.raises(RuntimeError):
            with db.transaction():
                tag1 = db._get_or_create(Tag, name="rollback_tag")
                assert tag1 in db.session.new
                raise RuntimeError("abort")
        with db.transaction():
            tag2 = db._get_or_create(Tag, name="rollback_tag")
            assert tag2 is not tag1
        with db.transaction():
            assert db.session.scalar(select(Tag).where(Tag.name == "rollback_tag")) is not None

    def test_guac_session_helpers(self, db: _Database):
        guac = db.create_guac_session("tok-1", 42, "win10_1", "192.168.122.10")
        assert guac.token == "tok-1"
        assert not db.session().in_transaction()

        row = db.get_guac_session("tok-1")
        assert row == {"task_id": 42, "vm_label": "win10_1", "guest_ip": "192.168.122.10"}
        assert not db.session().in_transaction()

        db.create_guac_session("tok-2", 42, "win10_1", "192.168.122.10")
        db.delete_guac_session("tok-1")
        assert db.get_guac_session("tok-1") is None
        assert db.get_guac_session("tok-2") is not None

        with db.transaction():
            db.delete_guac_sessions_for_task(42)
        assert db.get_guac_session("tok-2") is None
        assert not db.session().in_transaction()

    def test_task_route_omitted_and_normalized_to_none(self, db: _Database, temp_filename: str):
        # Unset/empty/False routes must store SQL NULL (None), never '0' or 'false'.
        tid_none = db.add_path(temp_filename, route=None)
        tid_empty = db.add_path(temp_filename, route="")
        tid_spaces = db.add_path(temp_filename, route="   ")
        tid_false = db.add_path(temp_filename, route=False)
        # Explicit route tokens are preserved trimmed so callers can override routing.conf.
        tid_explicit_none = db.add_url("http://example.invalid/a", route="none")
        tid_explicit_drop = db.add_url("http://example.invalid/b", route="drop")
        tid_vpn = db.add_url("http://example.invalid/c", route="  vpn_uk  ")

        for tid in (tid_none, tid_empty, tid_spaces, tid_false):
            assert db.view_task(tid).route is None
        assert db.view_task(tid_explicit_none).route == "none"
        assert db.view_task(tid_explicit_drop).route == "drop"
        assert db.view_task(tid_vpn).route == "vpn_uk"

    def test_set_task_attribute_persists_effective_route(self, db: _Database, temp_filename: str):
        tid = db.add_path(temp_filename, route=None, attributes={"main_task_id": 42, "task_acl": {"owner": 7}})
        assert db.set_task_attribute(tid, "effective_route", "vpn_eu") is True
        assert db.set_task_attribute(999999, "effective_route", "vpn_eu") is False

        loaded = db.view_task(tid)
        assert loaded.route is None
        assert loaded.get_attribute("effective_route") == "vpn_eu"
        assert loaded.get_attribute("main_task_id") == 42
        assert loaded.get_attribute("task_acl") == {"owner": 7}

    def test_drop_and_create_schema_rebuilds_file_sqlite_and_alembic_version(self, tmp_path):
        from lib.cuckoo.core.database import AlembicVersion, SCHEMA_VERSION

        db_dir = tmp_path / "db"
        db_file = db_dir / "cuckoo.db"
        file_db = _Database(dsn=f"sqlite:///{db_file}", schema_check=False)
        try:
            with file_db.transaction():
                t1 = file_db.add_url("https://example.invalid/one")
                t2 = file_db.add_url("https://example.invalid/two")
            assert (t1, t2) == (1, 2)

            file_db.drop()
            file_db.engine.dispose()
            shutil.rmtree(db_dir)
            assert not db_dir.exists()

            assert file_db.create_schema() is None
            assert db_file.is_file()
            with file_db.transaction():
                assert file_db.get_tasks_status_count() == {}
                version = file_db.session.scalar(select(AlembicVersion))
                assert version is not None
                assert version.version_num == SCHEMA_VERSION
                assert file_db.add_url("https://example.invalid/fresh") == 1
        finally:
            file_db.session.remove()
            file_db.engine.dispose()

    def test_reschedule_preserves_user_id_and_attributes(self, db: _Database):
        tid = db.add_url(
            "https://example.invalid/resched",
            user_id=42,
            attributes={"main_task_id": 9001, "custom_flag": True, "vnc_password": "Injected"},
        )
        # Task creation must strip any caller-supplied vnc_password attribute.
        assert db.view_task(tid).get_attribute("vnc_password") is None
        db.set_vnc_password(tid, "OldPwd12")
        assert db.view_task(tid).get_attribute("vnc_password") == "OldPwd12"

        new_tid = db.reschedule(tid)
        assert new_tid is not None and new_tid != tid
        old_task = db.view_task(tid)
        assert old_task.get_attribute("vnc_password") is None
        new_task = db.view_task(new_tid)
        assert new_task.user_id == 42
        assert new_task.attributes.get("main_task_id") == 9001
        assert new_task.attributes.get("custom_flag") is True
        assert "vnc_password" not in (new_task.attributes or {})

    @pytest.mark.parametrize(
        "bad_task_id",
        [
            pytest.param(999999, id="nonexistent-id"),
            pytest.param("not-an-int", id="non-numeric-id"),
            pytest.param(None, id="none-id"),
        ],
    )
    def test_vnc_password_helpers_ignore_invalid_task_ids(self, db: _Database, bad_task_id):
        assert db.set_vnc_password(bad_task_id, "Ab12Cd34") is False
        db.clear_vnc_password(bad_task_id)

    def test_set_and_clear_vnc_password_uses_attributes_not_options(self, db: _Database):
        tid = db.add_url(
            "https://example.invalid/vnc-attrs",
            options="foo=bar",
            attributes={"main_task_id": 77, "custom": "keep"},
        )
        assert db.set_vnc_password(tid, "") is False
        assert db.view_task(tid).get_attribute("vnc_password") is None

        assert db.set_vnc_password(tid, "Xy12Zw34") is True
        loaded = db.view_task(tid)
        assert loaded.options == "foo=bar"
        assert loaded.get_attribute("vnc_password") == "Xy12Zw34"
        assert loaded.get_attribute("main_task_id") == 77
        assert loaded.get_attribute("custom") == "keep"
        # Task.to_dict() must redact vnc_password without mutating the ORM attributes dict.
        serialized = loaded.to_dict()
        assert "vnc_password" not in (serialized["attributes"] or {})
        assert serialized["attributes"]["main_task_id"] == 77
        assert loaded.get_attribute("vnc_password") == "Xy12Zw34"

        db.clear_vnc_password(tid)
        cleared = db.view_task(tid)
        assert cleared.options == "foo=bar"
        assert "vnc_password" not in (cleared.attributes or {})
        assert cleared.get_attribute("main_task_id") == 77
        assert cleared.get_attribute("custom") == "keep"
        assert "vnc_password" not in (cleared.to_dict()["attributes"] or {})

        # Clearing a second time is a safe no-op.
        db.clear_vnc_password(tid)

    @pytest.mark.parametrize(
        "next_status",
        [
            pytest.param("completed", id="completed"),
            pytest.param("failed_analysis", id="failed-analysis"),
            pytest.param("pending", id="pending-retry"),
            pytest.param("recovered", id="recovered"),
        ],
    )
    def test_set_status_scrubs_vnc_password_on_non_running_transition(self, db: _Database, next_status):
        tid = db.add_url("https://example.invalid/vnc-status", attributes={"main_task_id": 88})
        db.set_status(tid, "running")
        db.set_vnc_password(tid, "StAtUs12")
        assert db.view_task(tid).get_attribute("vnc_password") == "StAtUs12"

        db.set_status(tid, next_status)
        loaded = db.view_task(tid)
        assert loaded.get_attribute("vnc_password") is None
        assert loaded.get_attribute("main_task_id") == 88

    def test_set_vnc_port_replaces_existing_vnc_port_option(self, db: _Database):
        tid = db.add_url("https://example.invalid/vnc-port-retry", options="foo=bar")
        db.set_vnc_port(tid, 5901)
        assert db.view_task(tid).options == "foo=bar,vnc_port=5901"
        db.set_vnc_port(tid, 5902)
        assert db.view_task(tid).options == "foo=bar,vnc_port=5902"

        tid_ws = db.add_url("https://example.invalid/vnc-port-ws", options="foo=bar, vnc_port = 5901")
        db.set_vnc_port(tid_ws, 5903)
        assert db.view_task(tid_ws).options == "foo=bar,vnc_port=5903"

    def test_sample_path_by_hash_temp_fallback_uses_transaction(self, db: _Database, tmp_path):
        import hashlib

        sample_file = tmp_path / "temp_sample.bin"
        payload = b"unique-fallback-sample-payload"
        sample_file.write_bytes(payload)
        sha256 = hashlib.sha256(payload).hexdigest()

        tid = db.add_path(str(sample_file))
        assert tid is not None
        # Ensure storage/binaries/<sha256> does not exist so fallback SQL query executes
        found = db.sample_path_by_hash(sha256)
        assert found == [str(sample_file)]

    def test_audit_get_test_session_updates_objectives_without_nested_session_lock(self, db: _Database, monkeypatch):
        from lib.cuckoo.core.data.audit_data import (
            AvailableTest,
            TEST_COMPLETE,
            TEST_RUNNING,
            TestObjectiveInstance,
            TestObjectiveTemplate,
            TestRun,
            TestSession,
        )
        from lib.cuckoo.core.data.task import TASK_REPORTED

        tid = db.add_url("https://example.invalid/audit-run")
        with db.session.begin():
            db.set_status(tid, TASK_REPORTED)
            avail = AvailableTest(
                name="audit_t1",
                package="exe",
                payload_path="/tmp/fake.exe",
                module_path="/tmp/fake_audit_mod",
                task_config={},
            )
            tpl = TestObjectiveTemplate(full_name="audit_t1.obj_a", name="obj_a")
            avail.objective_templates.append(tpl)
            sess = TestSession()
            run = TestRun(session=sess, test_definition=avail, cape_task_id=tid, status=TEST_RUNNING)
            inst = TestObjectiveInstance(run=run, template=tpl, state="untested")
            db.session.add_all([avail, tpl, sess, run, inst])
            db.session.flush()
            session_id = sess.id

        class _FakeValidator:
            def __init__(self, mod_path, storage):
                pass

            def evaluate(self):
                return {"obj_a": {"state": "success", "state_reason": "matched"}}

        import lib.cuckoo.core.data.audits as audits_mod

        monkeypatch.setattr(audits_mod, "TestResultValidator", _FakeValidator)
        loaded = db.get_test_session(session_id)
        assert loaded is not None
        assert len(loaded.runs) == 1
        assert loaded.runs[0].status == TEST_COMPLETE
        assert loaded.runs[0].raw_results == {"obj_a": {"state": "success", "state_reason": "matched"}}
        assert loaded.runs[0].objectives[0].state == "success"

        # Verify changes were actually flushed and committed before expunge_all()
        reloaded = db.get_test_session(session_id)
        assert reloaded.runs[0].status == TEST_COMPLETE
        assert reloaded.runs[0].objectives[0].state == "success"

    def test_machine_and_task_tags_ordered_by_tag_id(self, db: _Database):
        from sqlalchemy import insert

        from lib.cuckoo.core.data.db_common import Tag, machines_tags, tasks_tags

        with db.session.begin():
            t1 = Tag("first_tag")
            t2 = Tag("second_tag")
            db.session.add_all([t1, t2])
            db.session.flush()
            self.add_machine(db, name="ord_m1", label="ord_l1", tags=None)
            m = db.view_machine("ord_m1")
            tid = db.add_url("https://example.invalid/tag-order")
            # Insert join rows in reverse Tag.id order to mirror unordered set flush.
            db.session.execute(insert(machines_tags), [{"machine_id": m.id, "tag_id": t2.id}, {"machine_id": m.id, "tag_id": t1.id}])
            db.session.execute(insert(tasks_tags), [{"task_id": tid, "tag_id": t2.id}, {"task_id": tid, "tag_id": t1.id}])

        db.session.expire_all()
        with db.session.begin():
            m = db.view_machine("ord_m1")
            t = db.view_task(tid)
            assert m.to_dict()["tags"] == ["first_tag", "second_tag"]
            assert t.to_dict()["tags"][:2] == ["first_tag", "second_tag"]

    def test_identify_submission_package_closes_sflock_file(self, db: _Database, tmp_path, monkeypatch):
        from types import SimpleNamespace
        import lib.cuckoo.core.data.tasking as tasking_mod

        sample_path = tmp_path / "sample.bin"
        sample_path.write_bytes(b"MZ\x90\x00")
        closed = []

        def _fake_from_path(_p):
            return SimpleNamespace(close=lambda: closed.append(True))

        monkeypatch.setattr(tasking_mod.SflockFile, "from_path", _fake_from_path)
        monkeypatch.setattr(tasking_mod, "sflock_identify", lambda _sf, check_shellcode=True: "exe")

        pkg, ident, generic_demux = db.identify_submission_package(str(sample_path).encode(), "")
        assert pkg == "exe"
        assert ident == "exe"
        assert generic_demux is False
        assert closed == [True]

        def _boom_ident(_sf, check_shellcode=True):
            raise RuntimeError("ident failed")

        monkeypatch.setattr(tasking_mod, "sflock_identify", _boom_ident)
        pkg2, ident2, _ = db.identify_submission_package(str(sample_path).encode(), "")
        assert pkg2 == "generic"
        assert ident2 == "generic"
        assert closed == [True, True]

        # V1-signed extensionless APK is identified as "apk" (package="") without misclassifying as "jar"
        import zipfile

        signed_apk = tmp_path / "signed_apk_sample"
        with zipfile.ZipFile(signed_apk, "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
            zf.writestr("AndroidManifest.xml", b"<manifest/>")
            zf.writestr("classes.dex", b"dex\n035\x00")
        pkg_apk, ident_apk, generic_apk = db.identify_submission_package(str(signed_apk).encode(), "")
        assert pkg_apk == ""
        assert ident_apk == "apk"
        assert generic_apk is True
        assert closed == [True, True]

        with db.session.begin():
            tids_apk, details_apk = db.demux_sample_and_add_to_db(file_path=str(signed_apk).encode())
        assert tids_apk == []
        assert details_apk == {"errors": [{"signed_apk_sample": "blacklisted package"}]}


