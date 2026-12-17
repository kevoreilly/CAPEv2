"""Oversized reports: MongoDB.run() must store them (chunked or lossy) instead of dropping them."""

import json
from types import SimpleNamespace

import pytest
from bson import BSON
from pymongo.errors import DocumentTooLarge

import lib.cuckoo.common.hooks as hooks_mod
import modules.reporting.mongodb as mongodb_mod
from lib.cuckoo.common.exceptions import CuckooReportError

# Stand-in for MongoDB's 16MB cap, enforced the way pymongo does: client-side DocumentTooLarge.
LIMIT = 20000


@pytest.fixture
def db(monkeypatch):
    stored = {"analysis": [], "analysis_chunks": [], "deletes": []}

    def insert_one(coll, doc):
        if len(BSON.encode(doc)) > LIMIT:
            raise DocumentTooLarge(f"BSON document too large ({len(BSON.encode(doc))} bytes)")
        stored[coll].append(doc)
        return SimpleNamespace(inserted_id=len(stored[coll]))

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", insert_one)
    monkeypatch.setattr(mongodb_mod, "mongo_delete_data", lambda ids: None)
    monkeypatch.setattr(mongodb_mod, "mongo_delete_many", lambda coll, query: stored["deletes"].append((coll, query)))
    monkeypatch.setattr(mongodb_mod, "get_json_document", lambda results, path: results)
    monkeypatch.setattr(mongodb_mod, "insert_calls", lambda report, mongodb: [])
    monkeypatch.setattr(mongodb_mod.MongoDB, "_ensure_schema", classmethod(lambda cls: None))
    monkeypatch.setattr(hooks_mod, "run_report_hooks", lambda *a, **k: None)
    monkeypatch.setitem(mongodb_mod.reporting_conf.mongodb, "dump_iocs", False)
    return stored


def big_report():
    return {"info": {"id": 4242}, "strings": ["A" * 10000] * 3, "network": {"hosts": ["1.2.3.4"]}}


def run(options, report=None):
    reporter = mongodb_mod.MongoDB()
    reporter.options = options
    reporter.run(report or big_report())


def test_chunking_off_fix_large_docs_on_stores_report_without_largest_key(db):
    run({"chunk_large_docs": False, "fix_large_docs": True})
    assert len(db["analysis"]) == 1
    doc = db["analysis"][0]
    assert "strings" not in doc
    assert doc["network"]["hosts"] == ["1.2.3.4"]


def test_both_off_raises_instead_of_storing(db):
    with pytest.raises(CuckooReportError):
        run({"chunk_large_docs": False, "fix_large_docs": False})
    assert db["analysis"] == []


def test_chunking_on_moves_largest_section_to_chunks(db):
    run({"chunk_large_docs": True, "chunk_large_docs_target_bytes": 10000, "chunk_large_docs_min_section_bytes": 1000, "analysis_chunks_bytes": 8000})
    doc = db["analysis"][0]
    assert doc["strings"]["__chunked__"] is True
    assert b"".join(part["data"] for part in db["analysis_chunks"]).count(b"A" * 10000) == 3
    assert doc["network"]["hosts"] == ["1.2.3.4"]


CHUNK_OPTS = {"chunk_large_docs_target_bytes": 10000, "chunk_large_docs_min_section_bytes": 1000, "analysis_chunks_bytes": 8000}


def report_with_unchunkable_bulk():
    # procmemory is not chunkable, so chunking strings alone cannot bring the report under the limit
    report = big_report()
    report["procmemory"] = [{"pid": 1, "strings": "B" * 30000}]
    return report


def test_chunking_runs_out_then_fix_large_docs_trims_the_rest(db):
    run({"chunk_large_docs": True, "fix_large_docs": True, **CHUNK_OPTS}, report_with_unchunkable_bulk())
    doc = db["analysis"][0]
    assert doc["strings"]["__chunked__"] is True
    assert b"".join(part["data"] for part in db["analysis_chunks"]).count(b"A" * 10000) == 3
    assert doc["procmemory"] == [{"pid": 1}]
    assert doc["network"]["hosts"] == ["1.2.3.4"]


def test_chunking_runs_out_without_fix_large_docs_raises_and_drops_chunks(db):
    with pytest.raises(CuckooReportError):
        run({"chunk_large_docs": True, "fix_large_docs": False, **CHUNK_OPTS}, report_with_unchunkable_bulk())
    assert db["analysis"] == []
    assert ("analysis_chunks", {"task_id": 4242}) in db["deletes"]


def test_field_update_chunks_on_client_side_too_large(monkeypatch):
    updates, chunks = [], []

    def update_one(coll, query, update, **kwargs):
        if len(BSON.encode(update)) > LIMIT:
            raise DocumentTooLarge("BSON document too large")
        updates.append(update)

    monkeypatch.setattr(mongodb_mod, "mongo_update_one", update_one)
    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", lambda coll, doc: chunks.append(doc) or SimpleNamespace(inserted_id=len(chunks)))
    monkeypatch.setattr(mongodb_mod, "mongo_delete_many", lambda coll, query: None)

    reporter = mongodb_mod.MongoDB()
    reporter.options = {"chunk_large_docs": False}
    with pytest.raises(DocumentTooLarge):
        reporter._set_analysis_field_with_chunk_fallback(obj_id=1, task_id=4242, field_path="strings", value=["A" * 10000] * 3)
    assert chunks == []

    reporter.options = {"chunk_large_docs": True}
    reporter._set_analysis_field_with_chunk_fallback(obj_id=1, task_id=4242, field_path="strings", value=["A" * 10000] * 3)
    assert updates[0]["$set"]["strings"]["__chunked__"] is True
    assert chunks


def project(doc, projection):
    """MongoDB inclusion projection over nested dicts (no arrays), enough for these tests."""
    out = {}
    for key in projection:
        if key == "_id":
            continue
        src, dst, parts = doc, out, key.split(".")
        for part in parts[:-1]:
            if not isinstance(src.get(part), dict):
                break
            src, dst = src[part], dst.setdefault(part, {})
        else:
            if parts[-1] in src:
                dst[parts[-1]] = src[parts[-1]]
    return out


@pytest.fixture
def results_db(monkeypatch):
    import dev_utils.mongo_hooks  # noqa: F401 - registers the rehydrate hooks
    import dev_utils.mongodb as dm

    raw = json.dumps({"hosts": ["1.2.3.4"], "dns": ["a.example"]}).encode()
    chunks = [{"_id": 10, "seq": 0, "data": raw[:20]}, {"_id": 11, "seq": 1, "data": raw[20:]}]
    pointer = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10, 11], "path": "network"}
    docs = {
        1: {"info": {"id": 1}, "network": pointer},
        2: {"info": {"id": 2}, "network": {"hosts": ["5.6.7.8"], "dns": ["b.example"]}},
    }
    db = SimpleNamespace(
        analysis=SimpleNamespace(
            find_one=lambda query, projection, **kw: project(docs[query["info.id"]], projection),
            find=lambda query, **kw: [project(doc, kw["projection"]) for doc in docs.values()],
        ),
        analysis_chunks=SimpleNamespace(find=lambda query, **kw: [c for c in chunks if c["_id"] in query["_id"]["$in"]]),
    )
    monkeypatch.setattr(dm, "results_db", db)
    return dm


def test_subpath_projection_of_chunked_section_is_rehydrated(results_db):
    doc = results_db.mongo_find_one("analysis", {"info.id": 1}, {"network.hosts": 1, "_id": 0})
    assert doc["network"]["hosts"] == ["1.2.3.4"]


def test_subpath_projection_of_plain_section_is_unchanged(results_db):
    doc = results_db.mongo_find_one("analysis", {"info.id": 2}, {"network.hosts": 1, "_id": 0})
    assert doc == {"network": {"hosts": ["5.6.7.8"]}}


def test_find_rehydrates_chunked_sections_of_every_report(results_db):
    docs = list(results_db.mongo_find("analysis", {}, {"network.hosts": 1, "_id": 0}))
    assert [doc["network"]["hosts"] for doc in docs] == [["1.2.3.4"], ["5.6.7.8"]]


def test_normalize_files_leaves_partial_updates_without_info_alone():
    from dev_utils.mongo_hooks import normalize_files

    update = {"target": {"file": {"sha256": "a" * 64, "name": "sample.exe"}}}
    assert normalize_files(update) == {"target": {"file": {"sha256": "a" * 64, "name": "sample.exe"}}}


def test_exclusion_projection_is_left_alone():
    import dev_utils.mongodb as dm

    assert dm._project_chunk_pointers({"behavior.processes.calls": 0}) == {"behavior.processes.calls": 0}


def test_admin_remove_deletes_calls_of_chunked_processes(monkeypatch):
    import runpy
    import sys

    import pymongo

    import dev_utils.mongodb as dm
    from lib.cuckoo.common.config import Config

    raw = json.dumps([{"calls": ["0" * 24, "1" * 24]}]).encode()
    pointer = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10], "path": "behavior.processes"}
    deleted = {"calls": [], "analysis_chunks": [], "analysis": []}
    db = SimpleNamespace(
        analysis=SimpleNamespace(
            find=lambda query, projection: [{"_id": "2" * 24, "behavior": {"processes": dict(pointer)}}],
            delete_one=lambda query: deleted["analysis"].append(query),
        ),
        analysis_chunks=SimpleNamespace(
            find=lambda query, **kw: [{"_id": 10, "seq": 0, "data": raw}],
            delete_many=lambda query: deleted["analysis_chunks"].append(query),
        ),
        calls=SimpleNamespace(delete_one=lambda query: deleted["calls"].append(query)),
    )
    monkeypatch.setitem(Config("reporting").mongodb, "enabled", True)
    monkeypatch.setitem(Config("reporting").elasticsearchdb, "enabled", False)
    monkeypatch.setattr(pymongo, "MongoClient", lambda *a, **k: {Config("reporting").mongodb.db: db})
    monkeypatch.setattr(dm, "results_db", db)
    monkeypatch.setattr(sys, "argv", ["admin.py", "4242"])

    runpy.run_path("utils/admin.py")
    assert len(deleted["calls"]) == 2
    assert deleted["analysis_chunks"] == [{"task_id": 4242}]
    assert len(deleted["analysis"]) == 1


def test_other_operation_failure_is_logged_not_swallowed(db, monkeypatch, caplog):
    from pymongo.errors import OperationFailure

    stages = []
    monkeypatch.setattr(hooks_mod, "run_report_hooks", lambda report, task=None, stage=None: stages.append(stage))
    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", lambda coll, doc: (_ for _ in ()).throw(OperationFailure("not primary", code=10107)))

    reporter = mongodb_mod.MongoDB()
    reporter.options = {}
    reporter.run({"info": {"id": 4242}})

    assert "Failed to store report in MongoDB for Task 4242" in caplog.text
    assert "post_mongodb" not in stages


POINTER = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10], "path": "network"}


def test_chunked_dict_section_keeps_its_searched_fields():
    network = {"hosts": [{"ip": "1.2.3.4", "asn": "AS1", "raw": "A" * 100}], "domains": [{"domain": "a.example", "ip": "1.2.3.4"}]}
    stored = mongodb_mod.with_search_copy("network", network, POINTER)
    assert stored["__chunked__"] is True
    assert stored["hosts"] == [{"ip": "1.2.3.4", "asn": "AS1"}]
    assert stored["domains"] == [{"domain": "a.example"}]


def test_chunked_list_section_stays_a_list_for_unwind():
    signatures = [{"name": "sig_a", "description": "A", "data": ["x"] * 50}, {"name": "sig_b", "description": "B"}]
    pointer = dict(POINTER, path="signatures")
    stored = mongodb_mod.with_search_copy("signatures", signatures, pointer)
    assert stored == [{"name": "sig_a", "description": "A", **pointer}, {"name": "sig_b", "description": "B"}]


def test_section_without_searched_fields_is_a_plain_pointer():
    assert mongodb_mod.with_search_copy("strings", ["A"] * 10, POINTER) is POINTER


def test_search_copy_over_the_cap_is_left_out(monkeypatch):
    monkeypatch.setattr(mongodb_mod, "SEARCH_COPY_MAX_BYTES", 200)
    network = {"hosts": [{"ip": "1.2.3.4"}], "domains": [{"domain": "d" * 300}]}
    stored = mongodb_mod.with_search_copy("network", network, POINTER)
    assert stored["hosts"] == [{"ip": "1.2.3.4"}]
    assert "domains" not in stored


def test_chunked_report_is_still_searchable(db):
    report = {"info": {"id": 4242}, "network": {"hosts": [{"ip": "1.2.3.4", "asn": "AS1", "raw": "A" * 30000}]}}
    run({"chunk_large_docs": True, **CHUNK_OPTS}, report)
    network = db["analysis"][0]["network"]
    assert network["__chunked__"] is True
    assert network["hosts"] == [{"ip": "1.2.3.4", "asn": "AS1"}]


def test_list_section_pointer_is_rehydrated(monkeypatch):
    import dev_utils.mongo_hooks as mh
    import dev_utils.mongodb as dm

    signatures = [{"name": "sig_a", "data": ["x"]}, {"name": "sig_b"}]
    chunks = [{"_id": 10, "seq": 0, "data": json.dumps(signatures).encode()}]
    monkeypatch.setattr(dm, "results_db", SimpleNamespace(analysis_chunks=SimpleNamespace(find=lambda query, **kw: chunks)))
    pointer = dict(POINTER, path="signatures")
    report = {"info": {"id": 1}, "signatures": mongodb_mod.with_search_copy("signatures", signatures, pointer)}
    assert mh._is_chunk_pointer(report["signatures"])
    assert mh.rehydrate_analysis_chunks(report)["signatures"] == signatures


def test_chunked_target_search_copy_is_not_normalized_as_a_file():
    from dev_utils.mongo_hooks import collect_file_dicts

    target = {"category": "file", "file": {"file_ref": "a" * 64, "name": "sample.exe"}}
    report = {"info": {"id": 1}, "target": mongodb_mod.with_search_copy("target", target, dict(POINTER, path="target"))}
    assert report["target"]["file"] == {"file_ref": "a" * 64, "name": "sample.exe"}
    assert list(collect_file_dicts(report)) == []


def test_search_paths_cover_search_terms_and_hunt():
    import lib.cuckoo.common.web_utils as web_utils

    needed = set()
    for term, paths in web_utils.search_term_map.items():
        if term not in web_utils.files_searches:  # these query the files collection
            needed.update([paths] if isinstance(paths, str) else paths)
    with open("conf/default/hunt.json") as fh:
        needed.update(entry["db_group"].lstrip("$") for entry in json.load(fh).values() if entry.get("db_group"))
    # whole-object terms would copy the entire section; info is never chunked
    needed -= {"suricata.http", "suricata.tls"}
    needed = {path for path in needed if "." in path and not path.startswith("info.")}
    assert needed <= set(mongodb_mod.CHUNK_SEARCH_PATHS)


def test_chunking_list_section_through_run_succeeds(db):
    report = {
        "info": {"id": 4242},
        "signatures": [{"name": "sig_a", "description": "desc", "data": ["X" * 10000] * 3}],
        "network": {"hosts": ["1.2.3.4"]},
    }
    run({"chunk_large_docs": True, **CHUNK_OPTS}, report)
    doc = db["analysis"][0]
    assert isinstance(doc["signatures"], list)
    assert doc["signatures"][0]["__chunked__"] is True
    assert doc["signatures"][0]["name"] == "sig_a"
    assert db["analysis_chunks"]


def test_behavior_processes_objectids_round_trip_through_chunks(db, monkeypatch):
    from bson import ObjectId

    import dev_utils.mongo_hooks as mh
    import dev_utils.mongodb as dm

    call_oid = ObjectId()
    report = {
        "info": {"id": 4242},
        "behavior": {
            "processes": [{"process_id": 100, "process_name": "a.exe", "calls": [call_oid], "blob": "Z" * 30000}],
            "processtree": [],
            "summary": {},
        },
        "network": {},
    }
    monkeypatch.setattr(mongodb_mod, "insert_calls", lambda r, mongodb: r["behavior"]["processes"])
    run({"chunk_large_docs": True, **CHUNK_OPTS}, report)
    stored_doc = db["analysis"][0]
    assert mh._is_chunk_pointer(stored_doc["behavior"]["processes"])

    chunk_docs = [{"_id": idx + 1, **part} for idx, part in enumerate(db["analysis_chunks"])]
    monkeypatch.setattr(
        dm,
        "results_db",
        SimpleNamespace(analysis_chunks=SimpleNamespace(find=lambda q, **kw: [c for c in chunk_docs if c["_id"] in q["_id"]["$in"]])),
    )
    rebuilt = mh.rehydrate_analysis_chunks(stored_doc)
    assert isinstance(rebuilt["behavior"]["processes"][0]["calls"][0], ObjectId)
    assert rebuilt["behavior"]["processes"][0]["calls"][0] == call_oid


def test_project_chunk_pointers_skips_colliding_parent_prefixes():
    import dev_utils.mongodb as dm

    proj = dm._project_chunk_pointers({"network": 1, "network.hosts": 1, "_id": 0})
    assert "network.__chunked__" not in proj
    assert "network.parts" not in proj
    assert proj == {"network": 1, "network.hosts": 1, "_id": 0}


def test_rehydrate_missing_or_corrupt_chunk_returns_none(monkeypatch):
    import dev_utils.mongo_hooks as mh
    import dev_utils.mongodb as dm

    monkeypatch.setattr(dm, "results_db", SimpleNamespace(analysis_chunks=SimpleNamespace(find=lambda q, **kw: [])))
    pointer = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10, 11], "path": "network"}
    assert mh._rehydrate_chunk_pointer(pointer) is None

    monkeypatch.setattr(
        dm,
        "results_db",
        SimpleNamespace(analysis_chunks=SimpleNamespace(find=lambda q, **kw: [{"_id": 10, "seq": 0, "data": b'{"a":1}'}])),
    )
    bad_sha = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10], "path": "network", "sha256": "0" * 64}
    assert mh._rehydrate_chunk_pointer(bad_sha) is None


def test_server_side_10334_triggers_chunking_when_enabled(db, monkeypatch):
    from pymongo.errors import OperationFailure

    real_insert = mongodb_mod.mongo_insert_one
    first = {"done": False}

    def insert_one(coll, doc):
        if coll == "analysis" and not first["done"]:
            first["done"] = True
            raise OperationFailure("BSONObjectTooLarge", code=10334)
        return real_insert(coll, doc)

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", insert_one)
    run({"chunk_large_docs": True, **CHUNK_OPTS})
    assert db["analysis"][0]["strings"]["__chunked__"] is True


def test_chunk_large_docs_defaults_to_false_when_omitted(db):
    with pytest.raises(CuckooReportError):
        run({"fix_large_docs": False})
    assert db["analysis"] == []
    assert db["analysis_chunks"] == []


def test_server_side_10334_chunking_runs_out_falls_back_to_fix_large_docs(db, monkeypatch):
    from pymongo.errors import OperationFailure

    real_insert = mongodb_mod.mongo_insert_one
    first = {"done": False}

    def insert_one(coll, doc):
        if coll == "analysis" and not first["done"]:
            first["done"] = True
            raise OperationFailure("BSONObjectTooLarge", code=10334)
        return real_insert(coll, doc)

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", insert_one)
    report = report_with_unchunkable_bulk()
    report["behavior"] = {"processtree": [{"pid": 1, "blob": "P" * 5000}]}
    run({"chunk_large_docs": True, "fix_large_docs": True, **CHUNK_OPTS}, report)

    doc = db["analysis"][0]
    assert doc["strings"]["__chunked__"] is True
    assert doc["behavior"]["processtree"]["__chunked__"] is True
    assert doc["procmemory"] == [{"pid": 1}]


def test_server_side_10334_chunking_runs_out_without_fix_large_docs_cleans_up_chunks(db, monkeypatch):
    from pymongo.errors import OperationFailure

    real_insert = mongodb_mod.mongo_insert_one
    first = {"done": False}

    def insert_one(coll, doc):
        if coll == "analysis" and not first["done"]:
            first["done"] = True
            raise OperationFailure("BSONObjectTooLarge", code=10334)
        return real_insert(coll, doc)

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", insert_one)
    report = report_with_unchunkable_bulk()
    report["behavior"] = {"processtree": [{"pid": 1, "blob": "P" * 5000}]}
    with pytest.raises(CuckooReportError):
        run({"chunk_large_docs": True, "fix_large_docs": False, **CHUNK_OPTS}, report)

    assert db["analysis"] == []
    assert ("analysis_chunks", {"task_id": 4242}) in db["deletes"]


def test_projected_rehydrate_verifies_sha256_from_chunk_metadata(monkeypatch, caplog):
    import dev_utils.mongo_hooks as mh
    import dev_utils.mongodb as dm

    chunk = {"_id": 10, "seq": 0, "data": b'{"hosts":["1.2.3.4"]}', "sha256": "0" * 64, "path": "network"}
    monkeypatch.setattr(dm, "results_db", SimpleNamespace(analysis_chunks=SimpleNamespace(find=lambda q, **kw: [chunk])))
    # Projected pointer omits sha256 and path (matching _project_chunk_pointers)
    pointer = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10]}
    assert mh._rehydrate_chunk_pointer(pointer) is None
    assert "Chunk SHA256 mismatch for 'network'" in caplog.text


def test_fix_large_docs_failure_cleans_up_chunks_and_skips_post_hooks(db, monkeypatch):
    from pymongo.errors import OperationFailure

    real_insert = mongodb_mod.mongo_insert_one
    stages = []
    calls = {"analysis": 0}

    def insert_one(coll, doc):
        if coll == "analysis":
            calls["analysis"] += 1
            if calls["analysis"] == 1:
                raise OperationFailure("BSONObjectTooLarge", code=10334)
            raise OperationFailure("not primary", code=10107)
        return real_insert(coll, doc)

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", insert_one)
    monkeypatch.setattr(hooks_mod, "run_report_hooks", lambda report, task=None, stage=None: stages.append(stage))

    run({"chunk_large_docs": True, "fix_large_docs": True, **CHUNK_OPTS}, report_with_unchunkable_bulk())

    assert db["analysis"] == []
    assert ("analysis_chunks", {"task_id": 4242}) in db["deletes"]
    assert "post_mongodb" not in stages


def test_fix_large_docs_skips_noop_retries_when_child_under_size_filter(db, monkeypatch):
    # Child size (~15000 bytes) is far below MONGOSIZELIMIT (16MB), so old code looped 16 times
    # retrying identical unmodified documents before size_filter stepped down below 15000.
    calls = []
    real_insert = mongodb_mod.mongo_insert_one

    def counting_insert(coll, doc):
        if coll == "analysis":
            calls.append(len(BSON.encode(doc)))
        return real_insert(coll, doc)

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", counting_insert)
    report = {
        "info": {"id": 4242},
        "behavior": {"summary": "S" * 15000, "processes": ["p"] * 10},
        "network": {"hosts": ["1.2.3.4"], "extra": "N" * 8000},
    }
    run({"chunk_large_docs": False, "fix_large_docs": True}, report)

    assert len(db["analysis"]) == 1
    assert "summary" not in db["analysis"][0]["behavior"]
    # Initial oversized insert + 1 successful insert after deleting behavior.summary (not 16 retries).
    assert len(calls) == 2


def test_chunking_error_restores_report_fields_before_fix_large_docs_fallback(db, monkeypatch):
    # After chunking 'strings' succeeds (mutating report['strings'] into a pointer), a failure
    # during the next section's chunk write must restore report['strings'] before fix_large_docs runs.
    real_insert = mongodb_mod.mongo_insert_one
    seen_paths = set()

    def flaky_insert(coll, doc):
        if coll == "analysis_chunks":
            if doc["path"] != "strings" and "strings" in seen_paths:
                raise RuntimeError("transient chunk write error on second section")
            seen_paths.add(doc["path"])
        return real_insert(coll, doc)

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", flaky_insert)

    report = {
        "info": {"id": 4242},
        "strings": ["A" * 10000] * 3,
        "network": {"hosts": ["1.2.3.4"], "blob": "N" * 12000},
    }
    run({"chunk_large_docs": True, "fix_large_docs": True, **CHUNK_OPTS}, report)

    assert len(db["analysis"]) == 1
    stored = db["analysis"][0]
    # strings was restored (not left as a dangling __chunked__ pointer) and then dropped by fix_large_docs
    assert "strings" not in stored
    assert stored["network"]["hosts"] == ["1.2.3.4"]
    assert "__chunked__" not in stored["network"]


def test_chunking_offloads_behavior_enhanced_and_debug(db):
    report = {
        "info": {"id": 4242},
        "behavior": {
            "processes": [],
            "processtree": [],
            "summary": {},
            "enhanced": [{"event": "file", "data": "E" * 10000}] * 2,
        },
        "debug": {"log": ["L" * 10000] * 2, "errors": []},
        "network": {"hosts": ["1.2.3.4"]},
    }
    run({"chunk_large_docs": True, "fix_large_docs": False, **CHUNK_OPTS}, report)
    doc = db["analysis"][0]
    assert doc["behavior"]["enhanced"]["__chunked__"] is True
    assert doc["debug"]["__chunked__"] is True
    assert doc["network"]["hosts"] == ["1.2.3.4"]
