"""Web writes under a chunked section must rewrite the section, not $set inside its pointer."""

import json
from types import SimpleNamespace

import pytest
from bson import ObjectId

import analysis.views as views
import dev_utils.mongodb as dm

DOC_ID = "0" * 24
TARGET = {"category": "file", "file": {"file_ref": "a" * 64, "name": "sample.exe"}}


@pytest.fixture
def mongo(monkeypatch):
    stored = {}
    writes = {"updates": [], "deletes": []}

    def find_one(coll, query, projection, **kwargs):
        # MongoDB returns the requested pointer fields of a chunked target, and nothing for a plain one
        target = stored["target"]
        requested = {k.split(".", 1)[1] for k in projection if k.startswith("target.")}
        return {"target": {k: target[k] for k in requested if k in target}}

    raw = json.dumps(TARGET).encode()
    # views binds these only when mongodb is enabled in reporting.conf
    monkeypatch.setattr(views, "ObjectId", ObjectId, raising=False)
    monkeypatch.setattr(views, "mongo_find_one", find_one, raising=False)
    monkeypatch.setattr(views, "mongo_update_one", lambda coll, query, update, **kw: writes["updates"].append(update), raising=False)
    monkeypatch.setattr(views, "mongo_delete_many", lambda coll, query: writes["deletes"].append(query), raising=False)
    monkeypatch.setattr(dm, "results_db", SimpleNamespace(analysis_chunks=SimpleNamespace(find=lambda q, **kw: [{"_id": 10, "data": raw}])))
    return stored, writes


def test_update_under_chunked_target_rewrites_whole_target(mongo):
    stored, writes = mongo
    stored["target"] = {"__chunked__": True, "collection": "analysis_chunks", "parts": [10], "path": "target"}

    views._safe_update_analysis_field(doc_id=DOC_ID, task_id=4242, field_path="target.file.wildfire", value="malware")

    new_target = writes["updates"][0]["$set"]["target"]
    assert new_target["file"] == {"file_ref": "a" * 64, "name": "sample.exe", "wildfire": "malware"}
    assert new_target["category"] == "file"
    assert writes["deletes"] == [{"task_id": 4242, "path": "target"}]


def test_update_under_plain_target_is_unchanged(mongo):
    stored, writes = mongo
    stored["target"] = dict(TARGET)

    views._safe_update_analysis_field(doc_id=DOC_ID, task_id=4242, field_path="target.file.wildfire", value="malware")

    assert writes["updates"] == [{"$set": {"target.file.wildfire": "malware"}}]


def test_top_level_update_skips_the_lookup(mongo, monkeypatch):
    _, writes = mongo
    monkeypatch.setattr(views, "mongo_find_one", lambda *a, **k: pytest.fail("no lookup needed for a root field"), raising=False)
    monkeypatch.setitem(views.reporting_cfg.mongodb, "chunk_large_docs", False)

    views._safe_update_analysis_field(doc_id=DOC_ID, task_id=4242, field_path="CAPE", value={"payloads": []})

    assert writes["updates"] == [{"$set": {"CAPE": {"payloads": []}}}]
    assert writes["deletes"] == []


def test_web_chunk_large_docs_defaults_to_false_when_missing(mongo, monkeypatch):
    from pymongo.errors import DocumentTooLarge

    monkeypatch.setattr(
        views,
        "mongo_update_one",
        lambda *a, **k: (_ for _ in ()).throw(DocumentTooLarge("too large")),
        raising=False,
    )
    monkeypatch.delitem(views.reporting_cfg.mongodb, "chunk_large_docs", raising=False)
    with pytest.raises(DocumentTooLarge):
        views._safe_update_analysis_field(doc_id=DOC_ID, task_id=4242, field_path="CAPE", value={"payloads": []})


def test_update_under_chunked_target_verifies_pointer_sha256(mongo):
    stored, writes = mongo
    stored["target"] = {
        "__chunked__": True,
        "collection": "analysis_chunks",
        "parts": [10],
        "path": "target",
        "sha256": "0" * 64,
    }

    with pytest.raises(RuntimeError, match="Failed to rehydrate chunked section 'target'"):
        views._safe_update_analysis_field(doc_id=DOC_ID, task_id=4242, field_path="target.file.wildfire", value="malware")
    assert writes["updates"] == []
