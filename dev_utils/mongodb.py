import collections
from contextlib import suppress
import functools
import logging
import os
import time
from typing import Callable, Sequence

from lib.cuckoo.common.config import Config
from lib.cuckoo.common.hooks import apply_mongo_filter

log = logging.getLogger(__name__)
logging.getLogger("pymongo").setLevel(logging.ERROR)
repconf = Config("reporting")

mdb = repconf.mongodb.get("db", "cuckoo")
query_timeout = int(repconf.mongodb.get("query_timeout", 20000))
regex_timeout = int(repconf.mongodb.get("regex_timeout", 10000))


def is_regex_query(query):
    if isinstance(query, dict):
        for k, v in query.items():
            if k == "$regex":
                return True
            if is_regex_query(v):
                return True
    elif isinstance(query, list):
        for v in query:
            if is_regex_query(v):
                return True
    return False


def _truthy(val, default=False):
    """Coerce a conf value (bool or 'yes'/'no'/'on'/'off'/...) to bool."""
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


_client = None
_results_db = None


def _reset_mongodb_after_fork():
    """Discard an inherited parent MongoClient in a forked child without
    closing the parent's sockets or emitting ResourceWarning on GC."""
    global _client, _results_db
    if _client is not None:
        with suppress(Exception):
            _client._opened = False
        _client = None
    _results_db = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_mongodb_after_fork)


def close_mongodb():
    """Close the module-level MongoClient and stop PyMongo background executors
    so no monitor threads or sockets leak across fork()."""
    global _client, _results_db
    client, _client, _results_db = _client, None, None
    if client is not None:
        with suppress(Exception):
            client.close()
    with suppress(Exception):
        from pymongo.periodic_executor import _shutdown_executors

        _shutdown_executors()


def _get_mongodb():
    global _client, _results_db
    if _client is None:
        _client = connect_to_mongo()
        if _client is not None:
            _results_db = _client[mdb]

    if _results_db is None:
        raise ConnectionFailure("MongoDB connection is not established. Check your configuration and ensure MongoDB is running.")

    return _results_db


if repconf.mongodb.enabled:
    from pymongo import MongoClient, version_tuple
    from pymongo.errors import AutoReconnect, ConnectionFailure, OperationFailure, ServerSelectionTimeoutError

    if version_tuple[0] < 4:
        log.warning("You using old version of PyMongo, upgrade: uv sync --locked --no-install-project --inexact")

    def connect_to_mongo() -> MongoClient:
        try:
            host = repconf.mongodb.get("host", "127.0.0.1")
            port = repconf.mongodb.get("port", 27017)
            tls_options = {}
            if repconf.mongodb.get("tls") is not None:
                tls_options["tls"] = _truthy(repconf.mongodb.get("tls"))
            client = MongoClient(
                host=host,
                port=port,
                username=repconf.mongodb.get("username"),
                password=repconf.mongodb.get("password"),
                authSource=repconf.mongodb.get("authsource", "cuckoo"),
                # Leave TLS inference to PyMongo unless explicitly configured:
                # CA files and MongoDB URI/SRV options can already enable TLS.
                tlsCAFile=repconf.mongodb.get("tlscafile", None),
                retryWrites=_truthy(repconf.mongodb.get("retrywrites", True), True),
                connect=True, # Force connection now to catch issues
                serverSelectionTimeoutMS=5000,
                socketTimeoutMS=30000,
                **tls_options,
            )
            # Ping the server to ensure it's alive
            client.admin.command('ping')
            log.info("Successfully connected to MongoDB at %s:%s", host, port)
            return client
        except (ConnectionFailure, ServerSelectionTimeoutError) as e:
            log.error("Cannot connect to MongoDB: %s", e)
        except Exception as e:
            log.warning("Unable to connect to MongoDB database: %s, %s", mdb, e)

    # code.interact(local=dict(locals(), **globals()))
    # q = results_db.analysis.find({"info.id": 26}, {"memory": 1})
    # https://pymongo.readthedocs.io/en/stable/changelog.html

    get_mongodb = _get_mongodb

    # For legacy code that expects results_db to be an object
    class LegacyDB:
        @property
        def analysis(self): return get_mongodb().analysis
        @property
        def calls(self): return get_mongodb().calls
        @property
        def files(self): return get_mongodb().files
        def __getattr__(self, name): return getattr(get_mongodb(), name)

    results_db = LegacyDB()
else:
    class ConnectionFailure(Exception):
        pass

    class AutoReconnect(Exception):
        pass

    class OperationFailure(Exception):
        pass

    class DisabledDB:
        def __getattr__(self, name):
            raise ConnectionFailure("MongoDB is disabled in reporting.conf")

    results_db = DisabledDB()

    def connect_to_mongo():
        return None

    def get_mongodb():
        if repconf.mongodb.enabled:
            return _get_mongodb()

        class DummyMongo:
            @property
            def client(self):
                class DummyClient:
                    @property
                    def admin(self):
                        class DummyAdmin:
                            def command(self, *args, **kwargs):
                                raise OperationFailure("MongoDB is disabled in reporting.conf")
                        return DummyAdmin()
                return DummyClient()
        return DummyMongo()

    class LegacyDB:
        def __getattr__(self, name):
            if repconf.mongodb.enabled:
                return getattr(get_mongodb(), name)
            raise AttributeError("MongoDB is disabled")

    results_db = LegacyDB()

MAX_AUTO_RECONNECT_ATTEMPTS = 5


def graceful_auto_reconnect(mongo_op_func: Callable):
    """Gracefully handle a reconnection event."""

    @functools.wraps(mongo_op_func)
    def wrapper(*args, **kwargs):
        for attempt in range(MAX_AUTO_RECONNECT_ATTEMPTS):
            try:
                return mongo_op_func(*args, **kwargs)
            except AutoReconnect as e:
                wait_t = 0.5 * pow(2, attempt)  # exponential back off
                logging.warning("PyMongo auto-reconnecting...%s. Waiting %.1f seconds", e, wait_t)
                time.sleep(wait_t)

    return wrapper


hooks = collections.defaultdict(lambda: collections.defaultdict(list))


def mongo_hook(mongo_funcs, collection):
    if not hasattr(mongo_funcs, "__iter__"):
        mongo_funcs = [mongo_funcs]
    for mongo_func in mongo_funcs:
        assert mongo_func in (
            mongo_insert_one,
            mongo_update_one,
            mongo_find,
            mongo_find_one,
            mongo_delete_data,
            mongo_delete_data_range,
        ), f"{mongo_func} can not have hooks applied"

    def decorator(f):
        @functools.wraps(f)
        def inner(*args, **kwargs):
            return f(*args, **kwargs)

        for mongo_func in mongo_funcs:
            hooks[mongo_func][collection].append(inner)
        return inner

    return decorator


@graceful_auto_reconnect
def mongo_bulk_write(collection: str, requests, **kwargs):
    return getattr(results_db, collection).bulk_write(requests, **kwargs)


@graceful_auto_reconnect
def mongo_create_index(collection: str, index, background: bool = True, name: str = False):
    if name:
        getattr(results_db, collection).create_index(index, background=background, name=name)
    else:
        getattr(results_db, collection).create_index(index, background=background)


@graceful_auto_reconnect
def mongo_insert_one(collection: str, doc):
    for hook in hooks[mongo_insert_one][collection]:
        doc = hook(doc)
    return getattr(results_db, collection).insert_one(doc)


@graceful_auto_reconnect
def mongo_insert_many(collection: str, docs):
    return getattr(results_db, collection).insert_many(docs)


def _project_chunk_pointers(projection):
    """A chunked analysis section is stored as a pointer, so projecting a sub-path of it
    ("network.hosts") returns nothing. Also project the pointer fields under every parent
    path, so the rehydrate hook can rebuild the section; on unchunked data they match nothing.
    """
    if not isinstance(projection, dict) or not projection or any(v not in (1, True) for k, v in projection.items() if k != "_id"):
        return projection
    projected_keys = {k for k, v in projection.items() if k != "_id" and v in (1, True)}
    extra = {}
    for key in projected_keys:
        parts = key.split(".")
        for i in range(1, len(parts)):
            prefix = ".".join(parts[:i])
            # Skip if this prefix (or any of its ancestors) is already projected whole,
            # otherwise MongoDB rejects the projection with a Path collision error.
            if any(".".join(parts[:j]) in projected_keys for j in range(1, i + 1)):
                continue
            for field in ("__chunked__", "collection", "parts"):
                extra[f"{prefix}.{field}"] = 1
    return {**projection, **extra}


@graceful_auto_reconnect
def mongo_find(collection: str, query, projection=False, sort=None, limit=None, max_time_ms=None, no_hooks=False):
    if not no_hooks and isinstance(query, dict):
        query = apply_mongo_filter(collection, query)
    if not no_hooks and collection == "analysis":
        projection = _project_chunk_pointers(projection)

    if sort is None:
        sort = [("_id", -1)]

    if max_time_ms is None:
        max_time_ms = regex_timeout if is_regex_query(query) else query_timeout

    find_by = functools.partial(getattr(results_db, collection).find, query, sort=sort, max_time_ms=max_time_ms)
    if projection:
        find_by = functools.partial(find_by, projection=projection)
    if limit:
        find_by = functools.partial(find_by, limit=limit)

    result = find_by()
    if result and not no_hooks:
        for hook in hooks[mongo_find][collection]:
            result = hook(result)
    return result


@graceful_auto_reconnect
def mongo_find_one(collection: str, query, projection=False, sort=None, max_time_ms=None, no_hooks=False):
    if not no_hooks and isinstance(query, dict):
        query = apply_mongo_filter(collection, query)
    if not no_hooks and collection == "analysis":
        projection = _project_chunk_pointers(projection)

    if sort is None:
        sort = [("_id", -1)]

    if max_time_ms is None:
        max_time_ms = regex_timeout if is_regex_query(query) else query_timeout

    kwargs = {"sort": sort, "max_time_ms": max_time_ms}

    if projection:
        result = getattr(results_db, collection).find_one(query, projection, **kwargs)
    else:
        result = getattr(results_db, collection).find_one(query, **kwargs)

    if result and not no_hooks:
        for hook in hooks[mongo_find_one][collection]:
            result = hook(result)

    return result


def _id_hint(query):
    """``[("_id", 1)]`` when the filter is keyed on ``_id``, otherwise no hint.

    The hint used to be unconditional. For a filter on ``info.id`` or ``info.job_id``
    that forces a full scan of the ``_id`` index and stops the planner using
    ``info_id_desc``, which ``check_webgui_mongo`` creates precisely for those queries.
    """
    if not isinstance(query, dict):
        return None
    keys = set(query)
    if keys == {"_id"}:
        return [("_id", 1)]
    # An $and wrapping an _id equality is still an _id lookup.
    if keys == {"$and"} and isinstance(query["$and"], list):
        clause_keys = set()
        for clause in query["$and"]:
            if not isinstance(clause, dict):
                return None
            clause_keys |= set(clause)
        if "_id" in clause_keys:
            return [("_id", 1)]
    return None


@graceful_auto_reconnect
def mongo_delete_one(collection: str, query):
    return getattr(results_db, collection).delete_one(query, hint=_id_hint(query))


@graceful_auto_reconnect
def mongo_delete_many(collection: str, query):
    return getattr(results_db, collection).delete_many(query)


@graceful_auto_reconnect
def mongo_update_many(collection: str, query, update):
    return getattr(results_db, collection).update_many(query, update)


@graceful_auto_reconnect
def mongo_update_one(collection: str, query, update, bypass_document_validation: bool = False, upsert: bool = False):
    if isinstance(update, dict) and update.get("$set"):
        for hook in hooks[mongo_update_one][collection]:
            update["$set"] = hook(update["$set"])
    hint = _id_hint(query) if not upsert else None
    return getattr(results_db, collection).update_one(
        query, update, bypass_document_validation=bypass_document_validation, upsert=upsert, hint=hint
    )


@graceful_auto_reconnect
def mongo_aggregate(collection: str, query, max_time_ms=None):
    if max_time_ms is None:
        max_time_ms = regex_timeout if is_regex_query(query) else query_timeout
    return getattr(results_db, collection).aggregate(query, maxTimeMS=max_time_ms)


@graceful_auto_reconnect
def mongo_collection_names() -> list:
    return results_db.list_collection_names()


@graceful_auto_reconnect
def mongo_find_one_and_update(collection, query, update, projection=None):
    if projection is None:
        projection = {"_id": 1}
    return getattr(results_db, collection).find_one_and_update(query, update, projection)


@graceful_auto_reconnect
def mongo_drop_database(database: str):
    get_mongodb().client.drop_database(database)


def mongo_delete_data(task_ids: int | Sequence[int]) -> None:
    """Delete the specified task or tasks."""
    try:
        if isinstance(task_ids, int):
            task_ids = [task_ids]

        if task_ids:
            mongo_delete_calls(task_ids=task_ids)
            mongo_delete_many("analysis_chunks", {"task_id": {"$in": task_ids}})
            mongo_delete_many("analysis", {"info.id": {"$in": task_ids}})
            for hook in hooks[mongo_delete_data]["analysis"]:
                hook(task_ids)
    except Exception as e:
        log.exception(e)


def mongo_delete_data_range(*, range_start: int = 0, range_end: int = 0) -> None:
    """Delete tasks in a specific range."""
    INFO_ID = "info.id"
    try:
        info_id_query = {}
        if range_start > 0:
            info_id_query["$gte"] = range_start
        if range_end > 0:
            info_id_query["$lt"] = range_end
        if info_id_query:
            mongo_delete_calls_by_task_id_in_range(range_start=range_start, range_end=range_end)
            mongo_delete_many("analysis_chunks", {"task_id": info_id_query})
            mongo_delete_many("analysis", {INFO_ID: info_id_query})
            for hook in hooks[mongo_delete_data_range]["analysis"]:
                hook(range_start=range_start, range_end=range_end)
    except Exception as e:
        log.exception(e)


def mongo_delete_calls(task_ids: Sequence[int] | None) -> None:
    """Delete calls by querying the calls collection by the task_id field.

    Note, the task_id field was added to the calls collection in 9999881.
    Objects added to the collection prior to this will be deleted.
    """
    if not task_ids:
        return
    log.debug("attempting to delete calls for %d tasks", len(task_ids))
    mongo_delete_many("calls", {"task_id": {"$in": task_ids}})


def mongo_delete_calls_by_task_id_in_range(*, range_start: int = 0, range_end: int = 0) -> None:
    """Delete calls by querying the calls collection by the task_id field.

    Note, the task_id field was added to the calls collection in 9999881.
    Objects added to the collection prior to this will be persist. Use
    mongo_delete_calls for backwards compatibility.
    """
    task_id_query: dict[str, int] = {}
    if range_start > 0:
        task_id_query["$gte"] = range_start
    if range_end > 0:
        task_id_query["$lt"] = range_end
    if task_id_query:
        mongo_delete_many("calls", {"task_id": task_id_query})


def mongo_is_cluster():
    # This is only useful at the moment for clean to prevent destruction of cluster database
    try:
        get_mongodb().client.admin.command("listShards")
        return True
    except OperationFailure:
        return False


# Mongodb hooks are registered by importing this module.
# Import it down here because mongo_hooks import this module.
if repconf.mongodb.enabled:
    from . import mongo_hooks  # noqa: F401
