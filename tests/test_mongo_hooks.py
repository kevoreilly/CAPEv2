import pytest

from dev_utils import mongo_hooks


@pytest.fixture
def files_collection(monkeypatch):
    docs = {}

    def fake_find(collection, query, projection=None):
        assert collection == mongo_hooks.FILES_COLL
        return [dict(docs[k], _id=k) for k in query["_id"]["$in"] if k in docs]

    monkeypatch.setattr(mongo_hooks, "mongo_find", fake_find)
    return docs


def test_denormalize_restores_normalized_fields(files_collection):
    files_collection["aa"] = {"sha256": "aa", "size": 10, "type": "data", "yara": []}
    report = {"target": {"file": {"file_ref": "aa", "name": "sample.bin"}}}
    mongo_hooks.denormalize_files(report)
    assert report["target"]["file"] == {"name": "sample.bin", "sha256": "aa", "size": 10, "type": "data", "yara": []}


def test_denormalize_keeps_the_tasks_own_results(files_collection):
    # the submission preview stored its shellcode check (no payload extraction) in the shared document;
    # this task's processing extracted the payload, and its own result must be what the report shows
    preview = {"verdict": "shellcode", "frameworks": [{"name": "Donut"}]}
    task = dict(preview, extracted=[{"sha256": "bb", "framework": "Donut"}])
    files_collection["aa"] = {"sha256": "aa", "size": 10, "static_shellcode_check": preview, "die": ["preview only"]}
    report = {"target": {"file": {"file_ref": "aa", "static_shellcode_check": task}}}
    mongo_hooks.denormalize_files(report)
    file_info = report["target"]["file"]
    assert file_info["static_shellcode_check"]["extracted"] == [{"sha256": "bb", "framework": "Donut"}]
    assert file_info["size"] == 10 and file_info["die"] == ["preview only"]  # fields only the shared document has still come back
    assert "file_ref" not in file_info


def test_normalize_files_trims_non_strings_oversized_fields_on_retry(monkeypatch):
    from pymongo.errors import OperationFailure

    attempts = []

    def fake_bulk_write(collection, requests, ordered=False):
        assert collection == mongo_hooks.FILES_COLL
        sizes = [mongo_hooks._request_bson_size(r) for r in requests]
        attempts.append(sizes)
        if any(s > 20000 for s in sizes):
            raise OperationFailure("BSONObj size: 22222160 is invalid. Size must be between 0 and 16793600(16MB)")

    monkeypatch.setattr(mongo_hooks, "mongo_bulk_write", fake_bulk_write)
    monkeypatch.setattr(mongo_hooks, "_MAX_FILE_REQUEST_BYTES", 20000)

    report = {
        "info": {"id": 99},
        "target": {
            "file": {
                "sha256": "a" * 64,
                "size": 1234,
                "type": "PE32",
                "strings": ["short"] * 50,
                "pe": {"exports": ["E" * 1000] * 30},
                "data": "D" * 10000,
            }
        },
    }
    mongo_hooks.normalize_files(report)
    assert len(attempts) == 2
    assert attempts[0][0] > 20000
    assert attempts[1][0] <= 20000
    assert report["target"]["file"]["file_ref"] == "a" * 64


def test_sanitize_oversized_file_request_strips_yara_strings_and_pe_subfields_before_dropping():
    from pymongo import UpdateOne

    req = UpdateOne(
        {"_id": "b" * 64},
        {
            "$set": {
                "_id": "b" * 64,
                "sha256": "b" * 64,
                "md5": "c" * 32,
                "cape_yara": [
                    {
                        "name": "ExampleFamily",
                        "meta": {"description": "Test"},
                        "strings": ["{ 48 8D " + f"{i:04X}" + " }" for i in range(800)],
                        "addresses": {"a": 1234},
                    }
                ],
                "pe": {
                    "imphash": "d" * 32,
                    "sections": ["S" * 5000] * 5,
                },
            },
            "$addToSet": {"_task_ids": 1},
        },
        upsert=True,
    )
    assert mongo_hooks._sanitize_oversized_file_request(req, max_bytes=10000) is True
    assert mongo_hooks._request_bson_size(req) <= 10000
    set_doc = req._doc["$set"]
    assert set_doc["sha256"] == "b" * 64
    assert set_doc["md5"] == "c" * 32
    # YARA hit name, meta, and addresses are preserved while bloated match strings are stripped
    assert set_doc["cape_yara"][0]["name"] == "ExampleFamily"
    assert set_doc["cape_yara"][0]["addresses"] == {"a": 1234}
    assert len(set_doc["cape_yara"][0]["strings"]) <= 20
    # PE imphash is preserved while oversized pe.sections is trimmed
    assert set_doc["pe"]["imphash"] == "d" * 32
    assert "sections" not in set_doc["pe"]
