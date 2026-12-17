import hashlib
import itertools
import logging
from contextlib import suppress

from pymongo import UpdateOne, errors
from pymongo.errors import InvalidDocument, BulkWriteError
import bson
from bson import json_util

from dev_utils.mongodb import (
    mongo_bulk_write,
    mongo_delete_data,
    mongo_delete_data_range,
    mongo_delete_many,
    mongo_find,
    mongo_find_one,
    mongo_hook,
    mongo_insert_one,
    mongo_update_many,
    mongo_update_one,
)

log = logging.getLogger(__name__)

FILES_COLL = "files"
FILE_KEY = "sha256"
TASK_IDS_KEY = "_task_ids"
FILE_REF_KEY = "file_ref"
ANALYSIS_CHUNKS_COLL = "analysis_chunks"


def normalize_file(file_dict, task_id):
    """Pull out the detonation-independent attributes of the given file and
    return an UpdateOne object usable by bulk_write to upsert a
    document into the FILES_COLL collection with its _id set to the FILE_KEY of
    the file. The given file_dict is updated in place to remove those
    attributes and add a FILE_REF_KEY key containing the FILE_KEY that can be
    used as a lookup in the FILES_COLL collection.
    If the file has already been "normalized," then it is not modified and
    None is returned.
    """
    if FILE_REF_KEY in file_dict:
        # This has already been normalized.
        return
    key = file_dict.get(FILE_KEY, None)
    if not key:
        return
    static_fields = (
        # hashes
        "crc32",
        "md5",
        "sha1",
        "sha256",
        "sha512",
        "sha3_384",
        "ssdeep",
        "tlsh",
        "rh_hash",
        # other metadata & static analysis fields
        "size",
        "pe",
        "ep_bytes",
        "entrypoint",
        "data",
        "strings",
        "type",
        "yara",
        "cape_yara",
        "yara_hash",
        "options_hash",
        "clamav",
    )
    new_dict = {}
    for fld in static_fields:
        with suppress(KeyError):
            new_dict[fld] = file_dict.pop(fld)

    new_dict["_id"] = key
    file_dict[FILE_REF_KEY] = key

    return UpdateOne({"_id": key}, {"$set": new_dict, "$addToSet": {TASK_IDS_KEY: task_id}}, upsert=True, hint=[("_id", 1)])


_TRIMMABLE_STATIC_FIELDS = ("data", "strings", "pe", "yara", "cape_yara", "clamav")
_MAX_FILE_REQUEST_BYTES = 15 * 1024 * 1024
_DATA_PREVIEW_MAX_LEN = 65536


def _request_bson_size(req):
    return len(bson.encode({"q": getattr(req, "_filter", {}), "u": getattr(req, "_doc", {})}))


def _strip_yara_strings(yara_hits, keep):
    """Trim matched 'strings' lists inside yara/cape_yara hits while keeping rule name, meta, and addresses."""
    changed = False
    if not isinstance(yara_hits, list):
        return False
    for hit in yara_hits:
        if isinstance(hit, dict) and isinstance(hit.get("strings"), list) and len(hit["strings"]) > keep:
            hit["strings"] = hit["strings"][:keep] if keep > 0 else []
            changed = True
    return changed


def _sanitize_oversized_file_request(req, max_bytes=None):
    """Progressively strip bulky sub-fields on an oversized UpdateOne so it fits under MongoDB's 16MB BSON cap."""
    if max_bytes is None:
        max_bytes = _MAX_FILE_REQUEST_BYTES
    doc = getattr(req, "_doc", None)
    if not isinstance(doc, dict) or "$set" not in doc or not isinstance(doc["$set"], dict):
        return False

    if _request_bson_size(req) <= max_bytes:
        return False

    set_doc = doc["$set"]
    modified = False

    # 1. Strip verbose YARA match strings first (preserves rule names, meta, and offsets).
    for yara_key in ("cape_yara", "yara"):
        if yara_key in set_doc and _request_bson_size(req) > max_bytes:
            if _strip_yara_strings(set_doc[yara_key], keep=20):
                log.warning("Truncating oversized '%s' match strings for retry.", yara_key)
                modified = True
            if _request_bson_size(req) > max_bytes and _strip_yara_strings(set_doc[yara_key], keep=0):
                log.warning("Clearing '%s' match strings for retry.", yara_key)
                modified = True

    # 2. Truncate / clear extracted strings list.
    if "strings" in set_doc and _request_bson_size(req) > max_bytes:
        strings_val = set_doc["strings"]
        if isinstance(strings_val, list) and len(strings_val) > 1000:
            log.warning("Truncating oversized strings field for retry.")
            set_doc["strings"] = strings_val[:1000]
            modified = True
        if _request_bson_size(req) > max_bytes and set_doc.get("strings"):
            log.warning("Clearing strings field for retry.")
            set_doc["strings"] = []
            modified = True

    # 3. Truncate file text preview ('data').
    if "data" in set_doc and _request_bson_size(req) > max_bytes:
        data_val = set_doc["data"]
        if isinstance(data_val, (str, bytes)) and len(data_val) > _DATA_PREVIEW_MAX_LEN:
            log.warning("Truncating oversized data preview for retry.")
            set_doc["data"] = data_val[:_DATA_PREVIEW_MAX_LEN]
            modified = True

    # 4. Trim bulky sub-fields inside 'pe' before dropping whole top-level fields.
    if isinstance(set_doc.get("pe"), dict) and _request_bson_size(req) > max_bytes:
        pe_doc = set_doc["pe"]
        while _request_bson_size(req) > max_bytes:
            pe_candidates = [
                (len(bson.encode({k: v})), k)
                for k, v in pe_doc.items()
                if k not in ("imphash", "timestamp", "peid_signatures") and v not in (None, [], {}, "")
            ]
            if not pe_candidates:
                break
            size, largest_pe_key = max(pe_candidates)
            log.warning("Dropping oversized pe.%s (%d bytes) from files upsert for retry.", largest_pe_key, size)
            pe_doc.pop(largest_pe_key, None)
            modified = True

    # 5. Last resort: drop largest remaining non-hash static field.
    while _request_bson_size(req) > max_bytes:
        candidates = []
        for fld in _TRIMMABLE_STATIC_FIELDS:
            val = set_doc.get(fld)
            if val is not None and val != [] and val != {} and val != "":
                candidates.append((len(bson.encode({fld: val})), fld))
        if not candidates:
            break
        size, largest_fld = max(candidates)
        log.warning("Dropping oversized field '%s' (%d bytes) from files upsert for retry.", largest_fld, size)
        set_doc.pop(largest_fld, None)
        modified = True

    return modified


@mongo_hook((mongo_insert_one, mongo_update_one), "analysis")
def normalize_files(report):
    """Take the detonation-independent file data from various parts of
    the report and extract them out to a separate collection, keeping a
    reference to it (along with the detonation-dependent fields) in the
    report.
    """
    task_id = report.get("info", {}).get("id")
    if not task_id:
        # Partial updates (e.g. {"target": ...} rewritten under a chunked section) carry no
        # info.id; leave their file dicts as they are.
        return report

    requests = []
    for file_dict in collect_file_dicts(report):
        request = normalize_file(file_dict, task_id)
        if request:
            requests.append(request)

    try:
        if requests:
            mongo_bulk_write(FILES_COLL, requests, ordered=False)
    except (errors.OperationFailure, InvalidDocument, BulkWriteError) as exc:
        log.warning("Mongo hook 'normalize_files' failed: %s. Attempting to sanitize oversized requests and retry.", exc)
        for req in requests:
            try:
                _sanitize_oversized_file_request(req)
            except Exception as e:
                log.error("Failed to sanitize request during retry: %s", e)

        # Retry the bulk write
        try:
            mongo_bulk_write(FILES_COLL, requests, ordered=False)
        except Exception as retry_exc:
            log.error("Retry of 'normalize_files' failed: %s", retry_exc)

    return report


def _is_chunk_pointer(node):
    """A chunked section is a pointer dict, or for a list section a list whose first item carries the pointer."""
    if isinstance(node, list) and node:
        node = node[0]
    return isinstance(node, dict) and node.get("__chunked__") is True and node.get("collection") == ANALYSIS_CHUNKS_COLL


def _rehydrate_chunk_pointer(pointer):
    if isinstance(pointer, list):
        pointer = pointer[0]
    part_ids = pointer.get("parts") or []
    if not part_ids:
        return None
    docs = list(
        mongo_find(
            ANALYSIS_CHUNKS_COLL,
            {"_id": {"$in": part_ids}},
            {"_id": 1, "seq": 1, "data": 1, "sha256": 1, "path": 1},
            sort=[("seq", 1)],
        )
    )
    by_id = {d["_id"]: d for d in docs}
    section_path = pointer.get("path") or next((d.get("path") for d in docs if d.get("path")), "<unknown>")
    missing = [_id for _id in part_ids if _id not in by_id]
    if missing:
        log.error(
            "Missing %d/%d chunk parts for '%s'; skipping rehydration",
            len(missing),
            len(part_ids),
            section_path,
        )
        return None
    payload = b"".join(bytes(by_id[_id]["data"]) for _id in part_ids)
    expected_sha256 = pointer.get("sha256") or next((d.get("sha256") for d in docs if d.get("sha256")), None)
    if expected_sha256 and hashlib.sha256(payload).hexdigest() != expected_sha256:
        log.error("Chunk SHA256 mismatch for '%s'; skipping rehydration", section_path)
        return None
    try:
        return json_util.loads(payload.decode("utf-8"))
    except Exception as exc:
        log.error("Failed to decode chunked section '%s': %s", section_path, exc)
        return None


def _rehydrate_inplace(node):
    if isinstance(node, dict):
        for key, value in list(node.items()):
            if _is_chunk_pointer(value):
                node[key] = _rehydrate_chunk_pointer(value)
            else:
                _rehydrate_inplace(value)
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            if _is_chunk_pointer(value):
                node[idx] = _rehydrate_chunk_pointer(value)
            else:
                _rehydrate_inplace(value)


# Registered before the denormalize hooks so they see the rebuilt sections.
@mongo_hook(mongo_find_one, "analysis")
def rehydrate_analysis_chunks(report):
    _rehydrate_inplace(report)
    return report


@mongo_hook(mongo_find, "analysis")
def rehydrate_analysis_chunks_many(reports):
    # A generator, so denormalize_files_from_reports keeps streaming the cursor in batches.
    for report in reports:
        _rehydrate_inplace(report)
        yield report


@mongo_hook(mongo_find, "analysis")
def denormalize_files_from_reports(reports):
    """Pull the file info from the FILES_COLL collection in to associated parts of
    the reports.
    """
    def denormalize_generator(reports_iterable):
        # Optimization: Ensure we have an iterator to avoid infinite loops on lists
        reports_iter = iter(reports_iterable)
        batch_size = 50
        while True:
            # Grab a batch of reports from the cursor
            reports_batch = list(itertools.islice(reports_iter, batch_size))
            if not reports_batch:
                break

            file_dicts = [
                file_dict
                for file_dict in itertools.chain.from_iterable(collect_file_dicts(report) for report in reports_batch)
                if FILE_REF_KEY in file_dict
            ]

            if file_dicts:
                file_refs = {file_dict[FILE_REF_KEY] for file_dict in file_dicts}
                file_docs = {}
                file_ref_batch_size = 50
                file_ref_iter = iter(file_refs)
                while batch := tuple(itertools.islice(file_ref_iter, file_ref_batch_size)):
                    # Reduce the size of the $in clause when there are large numbers of file refs by
                    # making multiple requests, passing batches of refs in.
                    for file_doc in mongo_find(FILES_COLL, {"_id": {"$in": batch}}, {TASK_IDS_KEY: 0}):
                        file_doc.pop("static_preview_malware_conf", None)
                        file_doc.pop("static_preview_enriched", None)
                        file_docs[file_doc.pop("_id")] = file_doc

                for file_dict in file_dicts:
                    if file_dict[FILE_REF_KEY] not in file_docs:
                        log.warning("Failed to find %s in %s collection.", FILES_COLL, file_dict[FILE_REF_KEY])
                        continue
                    file_doc = file_docs[file_dict.pop(FILE_REF_KEY)]
                    # The task's own results win: the shared document also carries fields written by the
                    # submission preview (e.g. static_shellcode_check run without payload extraction),
                    # which must not replace what this task's processing produced for the same file.
                    for key, value in file_doc.items():
                        file_dict.setdefault(key, value)

            yield from reports_batch

    return denormalize_generator(reports)


@mongo_hook(mongo_find_one, "analysis")
def denormalize_files(report):
    """Pull the file info from the FILES_COLL collection in to associated parts of
    the report.
    """
    # Consume the generator so the report is denormalized in-place
    list(denormalize_files_from_reports([report]))
    return report


@mongo_hook(mongo_delete_data, "analysis")
def remove_task_references_from_files(task_ids):
    """Remove the given task_ids from the TASK_IDS_KEY field on "files"
    documents that were referenced by those tasks that are being deleted.
    """
    mongo_update_many(
        FILES_COLL,
        {TASK_IDS_KEY: {"$in": task_ids}},
        {"$pullAll": {TASK_IDS_KEY: task_ids}},
    )


@mongo_hook(mongo_delete_data_range, "analysis")
def remove_task_references_from_files_range(*, range_start: int = 0, range_end: int = 0):
    """Remove the given task_ids from the TASK_IDS_KEY field on "files"
    documents that were referenced by those tasks that are being deleted.
    """
    range_query = {}
    if range_start > 0:
        range_query["$gte"] = range_start
    if range_end > 0:
        range_query["$lt"] = range_end
    if range_query:
        mongo_update_many(
            FILES_COLL,
            {TASK_IDS_KEY: {"$elemMatch": range_query}},
            {"$pull": {TASK_IDS_KEY: range_query}},
        )


def delete_unused_file_docs():
    """Delete entries in the FILES_COLL collection that are no longer
    referenced by any analysis tasks. This should typically be invoked
    via utils/cleaners.py in a cron job.
    """
    # Using exact empty array match is much faster than $size: 0
    return mongo_delete_many(FILES_COLL, {TASK_IDS_KEY: []})


NORMALIZED_FILE_FIELDS = ("target.file", "dropped", "CAPE.payloads", "procdump", "procmemory")


def collect_file_dicts(report) -> itertools.chain:
    """Return an iterable containing all of the candidates for files
    from various parts of the report to be normalized.
    """
    # ToDo extend to self extract
    file_dicts = []
    target = report.get("target", {})
    target_file = target.get("file", None)
    # a chunked target only holds the search copy of target.file, not the file itself
    if target_file and not _is_chunk_pointer(target_file) and not _is_chunk_pointer(target):
        file_dicts.append([target_file])

    dropped = report.get("dropped", None)
    if dropped and not _is_chunk_pointer(dropped):
        file_dicts.append(dropped)

    cape = report.get("CAPE", {})
    if cape and not _is_chunk_pointer(cape):
        payloads = cape.get("payloads", None)
        if payloads and not _is_chunk_pointer(payloads):
            file_dicts.append(payloads)

    procdump = report.get("procdump", None)
    if procdump and not _is_chunk_pointer(procdump):
        file_dicts.append(procdump)

    suricata = report.get("suricata", {})
    if suricata and not _is_chunk_pointer(suricata):
        files = suricata.get("files", [])
        if files and not _is_chunk_pointer(files):
            file_dicts.append(list(filter(None, [file_info.get("file_info", []) for file_info in files])))

    return itertools.chain.from_iterable(file_dicts)
