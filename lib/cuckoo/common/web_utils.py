import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import choice
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

import magic
import requests
import urllib3
from django.http import HttpResponse
from requests.adapters import HTTPAdapter
from sqlalchemy import select

from dev_utils.mongo_hooks import FILE_REF_KEY, FILES_COLL, NORMALIZED_FILE_FIELDS
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.hooks import apply_es_filter, apply_mongo_filter, apply_route_filter
from lib.cuckoo.common.integrations.parse_pe import HAVE_PEFILE, IsPEImage, pefile
from lib.cuckoo.common.objects import File
from lib.cuckoo.common.path_utils import (
    magic_from_buffer,
    magic_from_file,
    path_exists,
    path_get_filename,
    path_get_size,
    path_is_file,
    path_mkdir,
    path_write_file,
)
from lib.cuckoo.common.utils import (
    SampleHashReader,
    generate_fake_name,
    get_cape_external_dir,
    get_ip_address,
    get_options,
    get_running_commit as get_running_commit,
    get_user_filename,
    sanitize_filename,
    store_temp_file,
    validate_referrer,
    validate_ttp,
)
from lib.cuckoo.core.data.task import (
    ALL_DB_STATUSES,
    TASK_COMPLETED,
    TASK_DISTRIBUTED,
    TASK_FAILED_ANALYSIS,
    TASK_FAILED_PROCESSING,
    TASK_FAILED_REPORTING,
    TASK_PENDING,
    TASK_RECOVERED,
    TASK_REPORTED,
    TASK_RUNNING,
    Task,
    )
from lib.cuckoo.core.data.samples import Sample
from lib.cuckoo.core.database import Database
from lib.cuckoo.core.rooter import _load_socks5_operational, vpns
from lib.downloaders import Downloaders

_current_dir = os.path.abspath(os.path.dirname(__file__))
CUCKOO_ROOT = os.path.normpath(os.path.join(_current_dir, "..", "..", ".."))
sys.path.append(CUCKOO_ROOT)

cfg = Config("cuckoo")
web_cfg = Config("web")
repconf = Config("reporting")
dist_conf = Config("distributed")
routing_conf = Config("routing")
machinery = Config(cfg.cuckoo.machinery)
disable_x64 = cfg.cuckoo.get("disable_x64", False)
apiconf = Config("api")

db = Database()
downloader_services = Downloaders()

linux_enabled = web_cfg.linux.get("enabled", False)
rateblock = web_cfg.ratelimit.get("enabled", False)
rps = web_cfg.ratelimit.get("rps", "1/rps")
rpm = web_cfg.ratelimit.get("rpm", "5/rpm")


DYNAMIC_PLATFORM_DETERMINATION = web_cfg.general.dynamic_platform_determination

HAVE_DIST = False
# Distributed CAPE
if dist_conf.distributed.enabled:
    try:
        # Tags
        from lib.cuckoo.common.dist_db import Machine, Node, create_session
        from lib.cuckoo.common.dist_db import Task as DTask

        HAVE_DIST = True
        dist_session = create_session(dist_conf.distributed.db)
    except Exception as e:
        print(e)


if repconf.mongodb.enabled:
    from dev_utils.mongodb import mongo_aggregate, mongo_find, mongo_find_one

es_as_db = False
essearch = False
if repconf.elasticsearchdb.enabled:
    from dev_utils.elasticsearchdb import elastic_handler, get_analysis_index

    essearch = repconf.elasticsearchdb.searchonly
    if not essearch:
        es_as_db = True

    es = elastic_handler

hashes = {
    32: hashlib.md5,
    40: hashlib.sha1,
    64: hashlib.sha256,
    128: hashlib.sha512,
}

user_agents = [
    "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko",
    "Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; rv:11.0) like Gecko",
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
]

log = logging.getLogger(__name__)

db = Database()

if cfg.cuckoo.machinery == "multi":
    for mmachinery in Config("multi").multi.get("machinery").split(","):
        try:
            iface = getattr(Config(mmachinery), mmachinery).interface
            break
        except Exception as e:
            log.error(e)
else:
    iface = getattr(machinery, cfg.cuckoo.machinery).interface

try:
    iface_ip = get_ip_address(iface)
except Exception as e:
    print(e)
    iface_ip = "127.0.0.1"


# https://django-ratelimit.readthedocs.io/en/stable/rates.html#callables
def my_rate_seconds(group, request):
    # RateLimits not enabled
    """
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')

    if x_forwarded_for:
        ip = x_forwarded_for.split(',', 1)[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    print(request.user.username, ip)
    """

    if not rateblock or request.user.is_authenticated:
        return "99999999999999/s"
    return rps


def my_rate_minutes(group, request):
    # RateLimits not enabled
    """
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')

    if x_forwarded_for:
        ip = x_forwarded_for.split(',', 1)[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    print(request.user.username, ip)
    """
    if not rateblock or request.user.is_authenticated:
        return "99999999999999/m"
    return rpm


_all_nodes_exits: Optional[Dict[str, List[str]]] = None
_load_vms_exits_lock = threading.Lock()


def load_vms_exits(force: bool = False):
    """
    Load the VM exits information.

    This function loads the VM exit nodes information and stores it in the global
    variable `_all_nodes_exits`. If the information is already loaded and the
    `force` parameter is not set to True, it returns the cached information.
    Otherwise, it reloads the information.

    Args:
        force (bool): If set to True, forces the reloading of the VM exits
                    information even if it is already loaded. Default is False.

    Returns:
        dict: A dictionary where the keys are exit node names and the values are
            lists of node names associated with each exit node.
    """
    global _all_nodes_exits
    with _load_vms_exits_lock:
        if _all_nodes_exits is None or force:
            _all_nodes_exits = {}
            if HAVE_DIST and dist_conf.distributed.enabled:
                try:
                    with dist_session() as dist_db, dist_db.begin():
                        for node in dist_db.scalars(select(Node)).all():
                            if hasattr(node, "exitnodes"):
                                for exit in node.exitnodes:
                                    _all_nodes_exits.setdefault(exit.name, []).append(node.name)
                except Exception as e:
                    log.error("Failed to load exit nodes from the distributed DB: %s", e)

        cached_exits = dict(_all_nodes_exits)

    allowed_exits = set(apply_route_filter(list(cached_exits.keys()), "exit"))
    return {k: v for k, v in cached_exits.items() if k in allowed_exits}


_all_vms_tags: Optional[List[str]] = None
_load_vms_tags_lock = threading.Lock()


def load_vms_tags(force: bool = False):
    """
    Load and return the tags associated with all virtual machines (VMs).

    This function retrieves tags from both a distributed database (if enabled)
    and a local database, combines them, and returns a sorted list of unique tags.
    The result is cached globally and can be forced to refresh by setting the
    `force` parameter to True.

    Args:
        force (bool): If True, forces the function to reload the tags from the
                    databases even if they are already cached. Default is False.

    Returns:
        list: A sorted list of unique tags associated with all VMs.
    """
    global _all_vms_tags
    with _load_vms_tags_lock:
        if _all_vms_tags is None or force:
            all_tags = []
            if HAVE_DIST and dist_conf.distributed.enabled:
                try:
                    with dist_session() as dist_db, dist_db.begin():
                        for vm in dist_db.scalars(select(Machine)).all():
                            all_tags += vm.tags or []
                    all_tags = sorted(filter(None, all_tags))
                except Exception as e:
                    log.error("Failed to load VM tags from the distributed DB: %s", e)

            main_db = Database()
            with main_db.transaction():
                for machine in main_db.list_machines(include_reserved=True):
                    all_tags += [tag.name for tag in machine.tags if tag not in all_tags]

            if all_tags:
                _all_vms_tags = list(sorted(set(all_tags)))
        cached_tags = list(_all_vms_tags or [])
    from lib.cuckoo.common.hooks import apply_tag_filter

    return apply_tag_filter(cached_tags)


def top_asn(date_since: datetime = False, results_limit: int = 20) -> dict:
    """
    Retrieves the top Autonomous System Numbers (ASNs) based on the number of occurrences in the database.

    This function queries a MongoDB collection to aggregate and count the occurrences of ASNs in the network hosts.
    The results are cached for 10 minutes to improve performance.

    Args:
        date_since (datetime, optional): A datetime object to filter results starting from this date. Defaults to False.
        results_limit (int, optional): The maximum number of ASNs to return. Defaults to 20.

    Returns:
        dict: A dictionary containing the top ASNs and their counts. Returns False if the MongoDB is not enabled or if the "top_asn" configuration is disabled.
    """
    if web_cfg.general.get("top_asn", False) is False:
        return False

    t = int(time.time())

    # caches results for 10 minutes
    if hasattr(top_asn, "cache"):
        ct, data = top_asn.cache
        if t - ct < 600:
            return data

    """function that gets detection: count
    Original: https://gist.github.com/clarkenheim/fa0f9e5400412b6a0f9d
    New: https://stackoverflow.com/a/21509359/1294762
    """

    aggregation_command = [
        {"$match": {"network.hosts.asn": {"$gt": ""}}},
        {"$project": {"_id": 0, "network.hosts.asn": 1}},
        {"$unwind": "$network.hosts"},
        {"$match": {"network.hosts.asn": {"$gt": ""}}},
        {"$group": {"_id": "$network.hosts.asn", "total": {"$sum": 1}}},
        {"$sort": {"total": -1}},
        {"$addFields": {"asn": "$_id"}},
        {"$project": {"_id": 0}},
        {"$limit": results_limit},
    ]

    if date_since:
        aggregation_command[0]["$match"].setdefault("info.started", {"$gte": date_since.isoformat()})

    try:
        if repconf.mongodb.enabled:
            data = list(mongo_aggregate("analysis", aggregation_command))
        else:
            data = False
    except Exception as e:
        log.warning("top_asn aggregation failed or timed out: %s", e)
        data = []

    # save to cache
    top_asn.cache = (t, data)

    return data


def top_detections(date_since: datetime = False, results_limit: int = 20) -> dict:
    """
    Retrieves the top detections from the database, either from MongoDB or Elasticsearch,
    and caches the results for 10 minutes.

    Args:
        date_since (datetime, optional): The starting date to filter detections. Defaults to False.
        results_limit (int, optional): The maximum number of results to return. Defaults to 20.

    Returns:
        dict: A dictionary containing the top detections with their counts, or False if the feature is disabled.
    """
    if web_cfg.general.get("top_detections", False) is False:
        return False

    t = int(time.time())

    # caches results for 10 minutes
    if hasattr(top_detections, "cache"):
        ct, data = top_detections.cache
        if t - ct < 600:
            return data

    """function that gets detection: count
    Original: https://gist.github.com/clarkenheim/fa0f9e5400412b6a0f9d
    New: https://stackoverflow.com/a/21509359/1294762
    """

    aggregation_command = [
        {"$match": {"detections.family": {"$gt": ""}}},
        {"$project": {"_id": 0, "detections.family": 1}},
        {"$unwind": "$detections"},
        {"$match": {"detections.family": {"$gt": ""}}},
        {"$group": {"_id": "$detections.family", "total": {"$sum": 1}}},
        {"$sort": {"total": -1}},
        {"$addFields": {"family": "$_id"}},
        {"$project": {"_id": 0}},
        {"$limit": results_limit},
    ]

    if date_since:
        aggregation_command[0]["$match"].setdefault("info.started", {"$gte": date_since.isoformat()})

    try:
        if repconf.mongodb.enabled:
            data = list(mongo_aggregate("analysis", aggregation_command))
        elif repconf.elasticsearchdb.enabled:
            # ToDo update to new format
            q = {
                "query": {"bool": {"must": [{"exists": {"field": "detections.family"}}]}},
                "size": 0,
                "aggs": {"family": {"terms": {"field": "detections.family.keyword", "size": results_limit}}},
            }

            if date_since:
                q["query"]["bool"]["must"].append({"range": {"info.started": {"gte": date_since.isoformat()}}})

            res = es.search(index=get_analysis_index(), body=apply_es_filter(q))
            data = [{"total": r["doc_count"], "family": r["key"]} for r in res["aggregations"]["family"]["buckets"]]
        else:
            data = False
    except Exception as e:
        log.warning("top_detections aggregation failed or timed out: %s", e)
        data = []

    # save to cache
    top_detections.cache = (t, data)

    return data


# ToDo extend this to directly extract per day
def get_stats_per_category(category: str, date_since: datetime) -> List[Dict[str, int]]:
    """
    Retrieves statistical data for a given category from the MongoDB collection "analysis"
    starting from a specified date.

    Args:
        category (str): The category to retrieve statistics for.
        date_since (datetime): The starting date to filter the data.

    Returns:
        list: A list of dictionaries containing the aggregated statistics per category.
            Each dictionary contains the following keys:
            - name (str): The name of the category.
            - successful (int): The count of successful extractions.
            - runs (int): The total number of runs.
            - total (float): The total time in minutes, rounded to 2 decimal places.
            - average (float): The average time per run in minutes, rounded to 2 decimal places.
    """
    aggregation_command = [
        {
            "$match": {
                "info.started": {
                    "$gte": date_since.isoformat(),
                },
                f"{category}": {"$exists": True},
            }
        },
        {"$unwind": f"${category}"},
        {
            "$group": {
                "_id": f"${category}.name",
                "total_time": {"$sum": {"$cond": [{"$eq": [f"${category}.time", 0]}, 0, {"$divide": [f"${category}.time", 60]}]}},
                "successful": {"$sum": {"$cond": [{"$eq": [f"${category}.extracted", 0]}, 0, 1]}},
                "runs": {"$sum": 1},
            }
        },
        {"$addFields": {"name": "$_id"}},
        {"$project": {"_id": 0}},
        {"$sort": {"total_time": -1}},
        {
            "$project": {
                "name": 1,
                "successful": 1,
                "runs": 1,
                # "average": 1,
                "total": {"$round": ["$total_time", 2]},
                "average": {"$round": [{"$divide": ["$total_time", "$runs"]}, 2]},
            }
        },
        {"$limit": 20},
    ]
    try:
        return list(mongo_aggregate("analysis", aggregation_command))
    except Exception as e:
        log.warning("get_stats_per_category(%s) aggregation failed or timed out: %s", category, e)
        return []


def statistics(s_days: int) -> dict:
    """
    Generate statistics for the given number of days.

    Args:
        s_days (int): The number of days to generate statistics for.

    Returns:
        dict: A dictionary containing various statistics including:
            - signatures: Statistics related to signatures.
            - processing: Statistics related to processing.
            - reporting: Statistics related to reporting.
            - top_samples: Top samples per day seen more than once.
            - detections: Top detections.
            - custom_statistics: Custom statistics.
            - total: Total number of tasks completed.
            - average: Average number of tasks completed per day.
            - tasks: Detailed task statistics per day.
            - distributed_tasks: Statistics related to distributed tasks (if applicable).
            - asns: Top Autonomous System Numbers (ASNs).
    """
    date_since = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=s_days)
    date_till = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)

    details = {
        "signatures": {},
        "processing": {},
        "reporting": {},
        "top_samples": {},
        "detections": {},
        "custom_statistics": {},
    }

    if repconf.mongodb.enabled:
        data = True

    elif repconf.elasticsearchdb.enabled:
        # ToDo need proper query upgrade as in mongo
        data = False
        """
        q = {
            "query": {
                "bool": {
                    "must": [{"exists": {"field": "statistics"}}, {"range": {"info.started": {"gte": date_since.isoformat()}}}]
                }
            }
        }
        data = [d["_source"] for d in es.search(index=get_analysis_index(), body=q, _source=["statistics"])["hits"]["hits"]]
        """
    else:
        data = None

    if not data:
        return details

    for module_name in ("statistics.signatures", "statistics.processing", "statistics.reporting", "custom_statistics"):
        module_data = get_stats_per_category(module_name, date_since)
        for entry in module_data or []:
            name = entry["name"]
            details[module_name.split(".")[-1]].setdefault(name, entry)

    top_samples = {}
    with db.transaction():
        added_tasks = db.session.scalars(
            select(Task.added_on).join(Sample, Task.sample_id == Sample.id).where(Task.added_on.between(date_since, date_till))
        ).all()
        tasks = db.session.execute(
            select(Task.completed_on, Task.status, Sample.sha256)
            .join(Sample, Task.sample_id == Sample.id)
            .where(Task.completed_on.between(date_since, date_till))
        ).all()
    details["total"] = len(tasks)
    details["average"] = f"{round(details['total'] / s_days, 2):.2f}"
    details["tasks"] = {}
    for task in tasks or []:
        day = task.completed_on.strftime("%Y-%m-%d")
        if day not in details["tasks"]:
            details["tasks"].setdefault(day, {})
            details["tasks"][day].setdefault("failed", 0)
            details["tasks"][day].setdefault("reported", 0)
            details["tasks"][day].setdefault("added", 0)
        if day not in top_samples:
            top_samples.setdefault(day, {})
        if task.sha256 not in top_samples[day]:
            top_samples[day].setdefault(task.sha256, 0)
        top_samples[day][task.sha256] += 1
        # details["tasks"][day]["added"] += 1
        if task.status in ("failed_analysis", "failed_reporting", "failed_processing"):
            details["tasks"][day]["failed"] += 1
        elif task.status == "reported":
            details["tasks"][day]["reported"] += 1

    for added_on in added_tasks or []:
        day = added_on.strftime("%Y-%m-%d")
        if day not in details["tasks"]:
            continue
        details["tasks"][day]["added"] += 1

    details["tasks"] = OrderedDict(
        sorted(details["tasks"].items(), key=lambda x: datetime.strptime(x[0], "%Y-%m-%d"), reverse=True)
    )

    if HAVE_DIST and dist_conf.distributed.enabled:
        details["distributed_tasks"] = {}
        with dist_session() as dist_db, dist_db.begin():
            dist_tasks = dist_db.execute(select(DTask.clock, DTask.node_id).where(DTask.clock.between(date_since, date_till))).all()
            # load node names
            id2name = dict(dist_db.execute(select(Node.id, Node.name)).all())

        for task in dist_tasks or []:
            day = task.clock.strftime("%Y-%m-%d")
            if day not in details["distributed_tasks"]:
                details["distributed_tasks"].setdefault(day, {})
            if id2name.get(task.node_id) not in details["distributed_tasks"][day]:
                details["distributed_tasks"][day].setdefault(id2name[task.node_id], 0)
            details["distributed_tasks"][day][id2name[task.node_id]] += 1

        details["distributed_tasks"] = OrderedDict(sorted(details["distributed_tasks"].items(), key=lambda x: x[0], reverse=True))

    # Get top15 of samples per day and seen more than once
    for day in top_samples:
        if day not in details["top_samples"]:
            details["top_samples"].setdefault(day, {})
        for sha256 in OrderedDict(sorted(top_samples[day].items(), key=lambda x: x[1], reverse=True)[:15]):
            if top_samples[day][sha256] > 1:
                details["top_samples"][day][sha256] = top_samples[day][sha256]

        details["top_samples"][day] = OrderedDict(sorted(details["top_samples"][day].items(), key=lambda x: x[1], reverse=True))
    details["top_samples"] = OrderedDict(
        sorted(details["top_samples"].items(), key=lambda x: datetime.strptime(x[0], "%Y-%m-%d"), reverse=True)
    )

    details["detections"] = top_detections(date_since=date_since)
    details["asns"] = top_asn(date_since=date_since)

    return details


# Same jsonize function from api.py except we can now return Django
# HttpResponse objects as well. (Shortcut to return errors)
def jsonize(data: dict, response: bool = False):
    """Converts data dict to JSON.
    @param data: data dict
    @return: JSON formatted data or HttpResponse object with json data
    """
    if response:
        jdata = json.dumps(data, sort_keys=False, indent=4)
        return HttpResponse(jdata, content_type="application/json; charset=UTF-8")
    return json.dumps(data, sort_keys=False, indent=4)


def get_hash_list(hashes: str) -> list:
    """
    Parses a string of hashes separated by commas or spaces and returns a list of cleaned hash values.
    Args:
        hashes (str): A string containing hash values separated by commas or spaces.
    Returns:
        list: A list of cleaned hash values. If a hash value is a URL ending with a slash,  the hash is extracted from the URL.
    """
    hashlist = []
    if "," in hashes:
        hashlist = list(filter(None, hashes.replace(" ", "").strip().split(",")))
    else:
        hashlist = hashes.split()
    for i in range(len(hashlist)):
        if hashlist[i].startswith("http") and hashlist[i].endswith("/"):
            hash = hashlist[i].split("/")[-2]
            if len(hash) in (32, 40, 64):
                hashlist[i] = hash
    return hashlist


def download_from_3rdparty(samples: str, opt_filename: str, details: dict) -> dict:
    """
    Processes a list of samples by downloading or retrieving their content from local storage,
    and updates the details dictionary with the file path, hash, and other relevant information.

    Args:
        samples (list): A list of sample hashes to process.
        prefix (str): A prefix indicating the source of the samples (e.g., "vt" for VirusTotal, "bazaar" for MalwareBazaar).
        opt_filename (str): An optional filename to use for the downloaded files. If not provided, the hash will be used as the filename.
        details (dict): A dictionary to store details about the processed samples, including path, hash, content, errors, etc.
        settings (object): An object containing configuration settings, including the temporary path.

    Returns:
        dict: The updated details dictionary with information about the processed samples, including any errors encountered.
    """
    folder = get_cape_external_dir(tmppath=cfg.cuckoo.get("tmppath"))
    for h in get_hash_list(samples):
        safe_h = sanitize_filename(path_get_filename(h))
        if not safe_h or safe_h in (".", ".."):
            details["errors"].append({h: "Invalid hash"})
            continue

        if opt_filename:
            safe_name = sanitize_filename(path_get_filename(opt_filename))
            if not safe_name or safe_name in (".", ".."):
                safe_name = safe_h
        else:
            safe_name = safe_h

        base_dir = tempfile.mkdtemp(prefix="third_party", dir=folder)
        filename = f"{base_dir}/{safe_name}"

        if os.path.dirname(os.path.realpath(filename)) != os.path.realpath(base_dir):
            with suppress(OSError):
                os.rmdir(base_dir)
            details["errors"].append({h: "Invalid filename"})
            continue

        content = False
        details["path"] = filename
        details["fhash"] = h
        # clean old content
        if "content" in details:
            del details["content"]
        paths = db.sample_path_by_hash(h)
        if paths:
            details["content"] = get_file_content(paths)
            details["service"] = "Local"

        if not details.get("content", False):
            content, service = downloader_services.download(h, details.get("apikey"))
            if not content:
                with suppress(OSError):
                    os.rmdir(base_dir)
                details["errors"].append({h: "Can't download sample from external services"})
                continue
            details["service"] = service

        if content:
            details["content"] = content

        errors = {}
        if not details.get("content", False):
            status, tasks_details = download_file(**details)
        else:
            status, tasks_details = download_file(**details)
        if status == "error":
            details["errors"].append({h: tasks_details})
        else:
            details["task_ids"] = tasks_details.get("task_ids", [])
            errors = tasks_details.get("errors")
            if errors:
                details["errors"].extend(errors)

    return details


def get_file_content(paths: list) -> bytes:
    """
    Retrieves the content of the first existing file from a list of file paths.

    Args:
        paths (str or list of str): A single file path or a list of file paths to check.

    Returns:
        bytes or bool: The content of the first existing file as bytes, or False if no file exists.
    """
    content = False
    if not isinstance(paths, list):
        paths = [paths]
    for path in paths:
        path = path.decode() if isinstance(path, bytes) else path
        p = Path(path)
        if p.exists():
            return p.read_bytes()
    return content


def fix_section_permission(path: str):
    """
    Adjusts the permissions of the .rdata section in a PE file to include write permissions.

    This function checks if the 'pefile' module is available and if the given file is a PE image.
    If the .rdata section of the PE file has read-only permissions, it modifies the section
    characteristics to include write permissions.

    Args:
        path (str): The file path to the PE file.
    """
    if not HAVE_PEFILE:
        log.info("[-] Missed dependency pefile")
        return
    try:
        if not IsPEImage:
            return
        pe = pefile.PE(path, fast_load=True)
        if not pe:
            return
        for pe_section in pe.sections:
            if pe_section.Name.rstrip("\0") == ".rdata" and hex(pe_section.Characteristics)[:3] == "0x4":
                pe_section.Characteristics += pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_WRITE"]
                pe.write(filename=path)
        pe.close()
    except Exception as e:
        log.info(e)


def get_magic_type(data: bytes) -> str:
    """
    Determine the MIME type of the given data using the `magic` library.

    This function attempts to identify the MIME type of the provided data. If the data
    represents a file path and the file exists, it uses `magic.from_file` to determine
    the MIME type. Otherwise, it uses `magic.from_buffer` to determine the MIME type
    from the data buffer.

    Args:
        data (bytes): The data to analyze, which can be a file path or a data buffer.

    Returns:
        str: The MIME type of the data if successfully determined.
        bool: False if an error occurs during MIME type determination.
    """
    try:
        if path_exists(data):
            res = magic_from_file(data, magic_module=magic)
        else:
            res = magic_from_buffer(data, magic_module=magic)
        if res is not None:
            return res
    except Exception as e:
        print(e, "get_magic_type")

    return False


def download_file(**kwargs):
    """
    Downloads a file based on the provided arguments and handles various conditions and errors.

    Keyword Arguments:
    errors (list): List to store error messages.
    content (bytes): Content of the file to be downloaded.
    request (object): Request object containing details of the request.
    task_id (list): List to store task IDs.
    url (str): URL to download the file from.
    params (dict): Parameters to be sent in the request.
    headers (dict): Headers to be sent in the request.
    service (str): Name of the service to download the file from.
    path (str): Path to save the downloaded file.
    fhash (str): Expected hash of the file to verify integrity.
    options (str): Additional options for the download.
    only_extraction (bool): Flag to indicate if only extraction is needed.
    user_id (int): ID of the user requesting the download.
    source_url (str): Source URL of the file.

    Returns:
    tuple: A tuple containing the status ("ok" or "error") and a dictionary with task IDs and errors.
    """
    """
    Example of kwargs
    {
        "errors": [],
        "content": content,
        "request": request,
        "task_id": [],
        "url": False,
        "params": {},
        "headers": {},
        "service": "tasks_create_file_API",
        "path": tmp_path,
        "fhash": False,
        "options": options,
        "only_extraction": False,
    }
    """

    (
        static,
        package,
        timeout,
        priority,
        _,
        machine,
        platform,
        tags,
        custom,
        memory,
        clock,
        enforce_timeout,
        unique,
        referrer,
        tlp,
        tags_tasks,
        route,
        cape,
    ) = parse_request_arguments(kwargs["request"])
    onesuccess = False

    # in case if user didn't specify routing, and we have enabled random route
    if not route:
        socks5s = _load_socks5_operational()

        socks5s_random = ""
        vpn_random = ""

        # Only routes the submitter may use (route filter hooks; identity without them).
        socks5_names = apply_route_filter(list(socks5s.keys()), "socks5") if socks5s else []
        vpn_names = apply_route_filter(list(vpns.keys()), "vpn") if vpns else []

        if routing_conf.socks5.random_socks5 and socks5_names:
            socks5s_random = choice(socks5_names)

        if routing_conf.vpn.random_vpn and vpn_names:
            vpn_random = choice(vpn_names)

        if vpn_random and socks5s_random:
            route = choice((vpn_random, socks5s_random))
        elif vpn_random:
            route = vpn_random
        elif socks5s_random:
            route = socks5s_random

    if tags:
        all_vms_tags = load_vms_tags()
        if not all([tag.strip() in all_vms_tags for tag in tags.split(",")]):
            return "error", {
                "error": f"Check Tags help, you have introduced incorrect tag(s). Your tags: {tags} - Supported tags: {','.join(all_vms_tags)}"
            }
        elif all([tag in tags for tag in ("x64", "x86")]):
            return "error", {"error": "Check Tags help, you have introduced x86 and x64 tags for the same task, choose only 1"}

    if not kwargs.get("content", False) and kwargs.get("url", False):
        try:
            r = requests.get(kwargs["url"], params=kwargs.get("params", {}), headers=kwargs.get("headers", {}), verify=False)
        except requests.exceptions.RequestException as e:
            logging.error(e)
            return "error", {"error": f"Provided hash not found on {kwargs['service']}"}

        if (
            r.status_code == 200
            and r.content != b"Hash Not Present"
            and b"The request requires higher privileges than provided by the access token" not in r.content
        ):
            kwargs["content"] = r.content
        elif r.status_code == 403:
            return "error", {
                "error": f"API key provided is not a valid {kwargs['service']} key or is not authorized for {kwargs['service']} downloads"
            }

        elif r.status_code == 404:
            return "error", {"error": f"Server returns 404 from {kwargs['service']}"}
        else:
            return "error", {"error": f"Was impossible to download from {kwargs['service']}"}

    raw_path = kwargs.get("path", "")
    path = raw_path if isinstance(raw_path, str) else raw_path.decode()
    path_on_disk = bool(path and path_exists(path) and path_is_file(path) and path_get_size(path) > 0)

    if not kwargs.get("content") and not path_on_disk:
        return "error", {"error": f"Error downloading file from {kwargs['service']}"}
    try:
        if kwargs.get("fhash", False):
            hash_algo = hashes[len(kwargs["fhash"])]
            if kwargs.get("content"):
                retrieved_hash = hash_algo(kwargs["content"]).hexdigest()
            else:
                hasher = hash_algo()
                with open(path, "rb") as fh:
                    while chunk := fh.read(1024 * 1024):
                        hasher.update(chunk)
                retrieved_hash = hasher.hexdigest()
            if retrieved_hash != kwargs["fhash"].lower():
                return "error", {"error": f"Hashes mismatch, original hash: {kwargs['fhash']} - retrieved hash: {retrieved_hash}"}

        if not path_exists(path):
            _ = path_write_file(path, kwargs["content"])
    except Exception as e:
        print(e, sys.exc_info())
        return "error", {"error": f"Error writing {kwargs['service']} storing/download file to temporary path"}

    # Distribute task based on route support by worker
    all_nodes_exits = load_vms_exits()
    if route and route not in ("none", "None") and all_nodes_exits:
        parsed_options = get_options(kwargs["options"])
        node = parsed_options.get("node")

        if node and node not in all_nodes_exits.get(route):
            return "error", {"error": f"Specified worker {node} doesn't support this route: {route}"}
        elif route not in all_nodes_exits:
            return "error", {"error": "Specified route doesn't exist on any worker"}

        if not node:
            # get nodes that supports this exit
            tmp_workers = [node for node, exitnodes in all_nodes_exits.items() if route in exitnodes]
            if tmp_workers:
                if kwargs["options"]:
                    kwargs["options"] += f",node={choice(tmp_workers)}"
                else:
                    kwargs["options"] = f"node={choice(tmp_workers)}"

        # Remove workers prefixes
        if route.startswith(("socks5:", "vpn:", "socks:")):
            route = route.replace("socks5:", "", 1).replace("vpn:", "", 1).replace("socks:", "", 1)

    onesuccess = True
    magic_type = get_magic_type(kwargs["path"])
    if disable_x64 and kwargs["path"] and magic_type and ("x86-64" in magic_type or "PE32+" in magic_type):
        if len(kwargs["request"].FILES) == 1:
            return "error", {"error": "Sorry no x64 support yet"}

    if not kwargs.get("task_machines", []):
        kwargs["task_machines"] = [None]

    generic_demux = False
    if DYNAMIC_PLATFORM_DETERMINATION:
        check_shellcode = "check_shellcode=0" not in kwargs["options"]
        path_bytes = kwargs["path"] if isinstance(kwargs["path"], bytes) else kwargs["path"].encode()
        _, _, generic_demux = db.identify_submission_package(
            path_bytes,
            package,
            check_shellcode=check_shellcode,
        )

        # file= intentionally submits the container to the guest-side package.
        if "file=" in kwargs["options"]:
            generic_demux = False

        platform = "" if generic_demux else File(kwargs["path"]).get_platform()
    if platform == "linux" and not linux_enabled and "Python" not in magic_type:
        return "error", {"error": "Linux binaries analysis isn't enabled"}

    if machine.lower() == "all":
        if generic_demux:
            # Preserve the user's intent until demux determines the platform.
            kwargs["task_machines"] = ["all"]
        else:
            kwargs["task_machines"] = [
                vm.label for vm in db.list_machines(platform=platform)
            ]
    elif machine:
        machine_details = db.view_machine(machine)
        if platform and hasattr(machine_details, "platform") and not machine_details.platform == platform:
            return "error", {"error": f"Wrong platform, {machine_details.platform} VM selected for {platform} sample"}
        else:
            kwargs["task_machines"] = [machine]
    else:
        kwargs["task_machines"] = ["first"]

    # Try to extract before submit to VM
    if not static and "dist_extract" in kwargs["options"]:
        static = True

    warnings = []
    for machine in kwargs.get("task_machines", []):
        if machine == "first":
            machine = None

        # Keep this as demux_sample_and_add_to_db in DB
        demux_kwargs = {
            "file_path": kwargs["path"],
            "package": package,
            "timeout": timeout,
            "options": kwargs["options"],
            "priority": priority,
            "machine": machine,
            "custom": custom,
            "platform": platform,
            "tags": tags,
            "memory": memory,
            "enforce_timeout": enforce_timeout,
            "clock": clock,
            "static": static,
            "tlp": tlp,
            "tags_tasks": tags_tasks,
            "route": route,
            "cape": cape,
            "user_id": kwargs.get("user_id"),
            "source_url": kwargs.get("source_url", False),
            "attributes": kwargs.get("attributes"),
        }
        if kwargs.get("precomputed_hashes"):
            demux_kwargs["precomputed_hashes"] = kwargs["precomputed_hashes"]
        task_ids_new, extra_details = db.demux_sample_and_add_to_db(**demux_kwargs)

        try:
            save_script_to_storage(task_ids_new, kwargs)
        except Exception as e:
            log.error("Error saving scripts to storage: %s", e)
            warnings.append({"script": f"{e}"})

        if isinstance(kwargs.get("task_ids", False), list):
            kwargs["task_ids"].extend(task_ids_new)
        else:
            kwargs["task_ids"] = []
            kwargs["task_ids"].extend(task_ids_new)

    if not onesuccess:
        return "error", {"error": f"Provided hash not found on {kwargs['service']}"}

    errors = extra_details.get("errors", []) + warnings
    return "ok", {"task_ids": kwargs["task_ids"], "errors": errors}


def save_script_to_storage(task_ids: list, kwargs):
    """
    Save pre_script and during_script contents to a temporary storage.

    Parameters:
    task_ids (list): List of task IDs for which the scripts need to be saved.
    kwargs (dict): Dictionary containing script names and contents. Expected keys are:
        - "pre_script_name" (str): Name of the pre-script file.
        - "pre_script_content" (bytes): Content of the pre-script file.
        - "during_script_name" (str): Name of the during-script file.
        - "during_script_content" (bytes): Content of the during-script file.

    Raises:
    ValueError: If the file extension of the script is not one of ".py", ".ps1", or ".exe".

    Parameters: task_ids, kwargs
    Retrieve pre_script and during_script contents and save it to a temp storage
    """
    for task_id in task_ids:
        # Temp Folder for storing scripts
        script_temp_path = os.path.join("/tmp/cuckoo-tmp", str(task_id))
        if "pre_script_name" in kwargs and "pre_script_content" in kwargs:
            file_ext = os.path.splitext(kwargs["pre_script_name"])[-1]
            if file_ext not in (".py", ".ps1", ".exe"):
                raise ValueError(f"Unknown file_extention of {file_ext} to run for pre_script")

            path_mkdir(script_temp_path, exist_ok=True)
            log.info("Writing pre_script to temp folder %s", script_temp_path)
            _ = Path(os.path.join(script_temp_path, f"pre_script{file_ext}")).write_bytes(kwargs["pre_script_content"])
        if "during_script_name" in kwargs and "during_script_content" in kwargs:
            file_ext = os.path.splitext(kwargs["during_script_name"])[-1]
            if file_ext not in (".py", ".ps1", ".exe"):
                raise ValueError(f"Unknown file_extention of {file_ext} to run for during_script")

            path_mkdir(script_temp_path, exist_ok=True)
            log.info("Writing during_script to temp folder %s", script_temp_path)
            _ = Path(os.path.join(script_temp_path, f"during_script{file_ext}")).write_bytes(kwargs["during_script_content"])


_DLNEXEC_ALLOWED_SCHEMES = frozenset({"http", "https"})
_DLNEXEC_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
    }
)
_DLNEXEC_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal")
_DLNEXEC_ALLOWED_HEADERS = {
    "accept": "Accept",
    "accept-encoding": "Accept-Encoding",
    "accept-language": "Accept-Language",
    "origin": "Origin",
    "referer": "Referer",
    "user-agent": "User-Agent",
}
_DLNEXEC_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DLNEXEC_MAX_REDIRECTS = 5
_DLNEXEC_TIMEOUT = (10, 30)
_DLNEXEC_DEFAULT_MAX_BYTES = 30 * 1024 * 1024


class _PinnedHTTPConnection(urllib3.connection.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP to prevent DNS rebinding."""

    _pinned_ip: str | None = None

    def _new_conn(self) -> socket.socket:
        target = self._pinned_ip or self._dns_host
        try:
            sock = urllib3.util.connection.create_connection(
                (target, self.port),
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except socket.gaierror as e:
            raise urllib3.exceptions.NameResolutionError(self.host, self, e) from e
        except TimeoutError as e:
            raise urllib3.exceptions.ConnectTimeoutError(
                self,
                f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
            ) from e
        except OSError as e:
            raise urllib3.exceptions.NewConnectionError(
                self,
                f"Failed to establish a new connection: {e}",
            ) from e
        sys.audit("http.client.connect", self, self.host, self.port)
        return sock


class _PinnedIPHTTPAdapter(HTTPAdapter):
    """Requests HTTPAdapter binding outbound connections to a pre-validated IP address."""

    def __init__(self, pinned_ip: str, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        pinned_ip = self._pinned_ip

        class _BoundHTTPConnection(_PinnedHTTPConnection):
            _pinned_ip = pinned_ip

        class _BoundHTTPSConnection(_BoundHTTPConnection, urllib3.connection.HTTPSConnection):
            pass

        class _BoundHTTPPool(urllib3.HTTPConnectionPool):
            ConnectionCls = _BoundHTTPConnection

        class _BoundHTTPSPool(urllib3.HTTPSConnectionPool):
            ConnectionCls = _BoundHTTPSConnection

        self.poolmanager.pool_classes_by_scheme = {
            "http": _BoundHTTPPool,
            "https": _BoundHTTPSPool,
        }


def _is_public_ip(addr: str) -> bool:
    """Return True only if addr is a globally routable unicast IP address."""
    if not addr or "%" in addr:
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None and not _is_public_ip(str(ip.sixtofour)):
            return False
        elif ip.teredo is not None and not all(_is_public_ip(str(t)) for t in ip.teredo):
            return False

    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _validate_dlnexec_url(url: str, resolve_dns: bool = True) -> tuple[str, str | None]:
    """Validate a dlnexec URL against SSRF targets and optionally resolve/pin a public IP.

    Args:
        url: The candidate URL to fetch.
        resolve_dns: When True (direct egress), resolve DNS and verify all A/AAAA records
            are globally routable, returning the first validated IP for connection pinning.
            When False (proxied egress via socks5h), still enforce scheme, hostname, and
            IP-literal checks without issuing a local DNS query.

    Returns:
        Tuple of (validated_url, pinned_ip_or_none).

    Raises:
        ValueError: If the URL, scheme, hostname, port, or resolved IP is disallowed.
    """
    if not isinstance(url, str) or not url or any(ch in url for ch in ("\r", "\n", "\x00", "\t", " ")):
        raise ValueError("Invalid or malformed URL")

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _DLNEXEC_ALLOWED_SCHEMES:
        raise ValueError(f"Disallowed URL scheme: {scheme!r}")

    if not parsed.hostname:
        raise ValueError("URL is missing a hostname")

    try:
        port = parsed.port
    except ValueError as e:
        raise ValueError("URL has an invalid port") from e
    if port is None:
        port = 443 if scheme == "https" else 80

    hostname = parsed.hostname.rstrip(".").lower()
    if not hostname or "%" in hostname:
        raise ValueError("URL has an invalid hostname")

    if hostname in _DLNEXEC_BLOCKED_HOSTNAMES or hostname.endswith(_DLNEXEC_BLOCKED_SUFFIXES):
        raise ValueError(f"Disallowed target hostname: {hostname}")

    # Check standard IPv4/IPv6 literals and legacy/obfuscated IPv4 forms (decimal, hex, octal, shorthand).
    literal_ip: str | None = None
    try:
        ipaddress.ip_address(hostname)
        literal_ip = hostname
    except ValueError:
        try:
            packed = socket.inet_aton(hostname)
            literal_ip = socket.inet_ntoa(packed)
        except OSError:
            literal_ip = None

    if literal_ip is not None:
        if not _is_public_ip(literal_ip):
            raise ValueError(f"Disallowed non-public IP address: {literal_ip}")
        return url, (literal_ip if resolve_dns else None)

    if not resolve_dns:
        return url, None

    try:
        addrinfos = socket.getaddrinfo(hostname, port, 0, socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError(f"Failed to resolve hostname: {hostname}") from e

    resolved_ips: list[str] = []
    for info in addrinfos:
        ip_str = info[4][0]
        if not _is_public_ip(ip_str):
            raise ValueError(f"Hostname {hostname} resolved to disallowed IP: {ip_str}")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"No IP addresses resolved for hostname: {hostname}")

    return url, resolved_ips[0]


def _parse_dlnexec_headers(options: str) -> dict[str, str]:
    """Parse safe custom HTTP headers from dlnexec options using an explicit allowlist."""
    headers = {"User-Agent": choice(user_agents)}
    if not options:
        return headers

    for raw_option in options.split(","):
        option = raw_option.strip()
        if not option.startswith("dne_") or "=" not in option:
            continue
        key, value = option.split("=", 1)
        header_name = key.removeprefix("dne_").strip()
        header_value = value.strip()
        if not header_name or any(ch in header_name or ch in header_value for ch in ("\r", "\n", "\x00")):
            log.warning("Ignoring malformed dlnexec header option: %r", header_name)
            continue
        canonical_name = _DLNEXEC_ALLOWED_HEADERS.get(header_name.lower())
        if not canonical_name:
            log.warning("Ignoring disallowed dlnexec header: %s", header_name)
            continue
        headers[canonical_name] = header_value

    return headers


def url_defang(url: str):
    """
    Defangs a given URL by replacing common defanged components with their original counterparts.

    This function performs the following replacements:
    - "[.]" with "."
    - "[." with "."
    - ".]" with "."
    - "hxxp" with "http"
    - "hxtp" with "http"

    Additionally, if the URL does not specify a scheme, it prepends "http://" to the URL.

    Args:
        url (str): The defanged URL to be processed.

    Returns:
        str: The refanged URL.
    """
    url = url.strip()
    url = url.replace("[.]", ".").replace("[.", ".").replace(".]", ".")
    url = re.sub(r"^(?:hxxp|hxtp)(s?)://", r"http\1://", url, flags=re.IGNORECASE)
    if "://" not in url:
        url = f"http://{url}"
    return url


def _download_file(route: str, url: str, options: str):
    """
    Downloads a file from the specified URL using 3rd party proxy settings and custom headers.

    Args:
        route (str): The route to determine proxy settings. If "tor", uses Tor network.
                    If in socks5s, uses the specified SOCKS5 proxy settings.
        url (str): The URL of the file to download.
        options (str): Comma-separated string of options to customize headers.
                    Options starting with "dne_" will be added to headers if allowlisted.

    Returns:
        bytes: The content of the downloaded file if the request is successful.
        bool: False if the request fails, is blocked by SSRF checks, or an exception occurs.
    """
    socks5s = _load_socks5_operational()
    proxies = {}
    headers = _parse_dlnexec_headers(options)

    if route:
        if route == "tor":
            proxies = {
                "http": "socks5h://127.0.0.1:9050",
                "https": "socks5h://127.0.0.1:9050",
            }

        elif route in socks5s:
            proxies = {
                "http": f"socks5h://{socks5s[route]['host']}:{socks5s[route]['port']}",
                "https": f"socks5h://{socks5s[route]['host']}:{socks5s[route]['port']}",
            }

    try:
        max_bytes = int(web_cfg.general.get("max_sample_size") or _DLNEXEC_DEFAULT_MAX_BYTES)
    except (TypeError, ValueError, AttributeError):
        max_bytes = _DLNEXEC_DEFAULT_MAX_BYTES
    if max_bytes <= 0:
        max_bytes = _DLNEXEC_DEFAULT_MAX_BYTES

    try:
        current_url = url_defang(url)
        for _ in range(_DLNEXEC_MAX_REDIRECTS + 1):
            validated_url, pinned_ip = _validate_dlnexec_url(current_url, resolve_dns=not bool(proxies))
            with requests.Session() as session:
                session.trust_env = False
                if pinned_ip is not None:
                    adapter = _PinnedIPHTTPAdapter(pinned_ip)
                    session.mount("http://", adapter)
                    session.mount("https://", adapter)

                with session.get(
                    validated_url,
                    headers=headers,
                    proxies=proxies,
                    timeout=_DLNEXEC_TIMEOUT,
                    allow_redirects=False,
                    stream=True,
                ) as resp:
                    if resp.status_code in _DLNEXEC_REDIRECT_STATUSES and "location" in resp.headers:
                        current_url = urljoin(validated_url, resp.headers["location"])
                        continue

                    if resp.status_code != 200:
                        return False

                    content_length = resp.headers.get("Content-Length")
                    if content_length is not None:
                        with suppress(ValueError):
                            if int(content_length) > max_bytes:
                                log.warning(
                                    "Blocked dlnexec download exceeding max size (%s > %d): %s",
                                    content_length,
                                    max_bytes,
                                    validated_url,
                                )
                                return False

                    buf = bytearray()
                    for chunk in resp.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            log.warning("Aborted dlnexec download exceeding max size (%d bytes): %s", max_bytes, validated_url)
                            return False
                    return bytes(buf)

        log.warning("Aborted dlnexec download after exceeding %d redirects: %s", _DLNEXEC_MAX_REDIRECTS, url)
    except Exception as e:
        log.error("dlnexec download failed for %s: %s", url, e)

    return False


def category_all_files(task_id: str, category: str, base_path: str):
    """
    Retrieve all file paths for a given task and category.

    Args:
        task_id (str): The ID of the task to retrieve files for.
        category (str): The category of files to retrieve. Special handling for "CAPE" category.
        base_path (str): The base path to prepend to the file paths.

    Returns:
        list: A list of file paths corresponding to the given task and category.

    Notes:
        - If the category is "CAPE", it will be internally mapped to "CAPE.payloads".
        - The function currently supports MongoDB as the database backend.
        - Elasticsearch support is mentioned but not implemented.
    """
    analysis = False
    query_category = category
    if category == "CAPE":
        category = "CAPE.payloads"
    if repconf.mongodb.enabled:
        analysis = mongo_find_one(
            "analysis", {"info.id": int(task_id)}, {f"{category}.{FILE_REF_KEY}": 1, "_id": 0}, sort=[("_id", -1)]
        )
    # if es_as_db:
    #    # ToDo missed category
    #    analysis = es.search(index=get_analysis_index(), query=get_query_by_info_id(task_id))["hits"]["hits"][0]["_source"]

    if analysis:
        if query_category == "CAPE":
            return [os.path.join(base_path, block["sha256"]) for block in analysis.get(query_category, {}).get("payloads", [])]
        else:
            return [os.path.join(base_path, block["sha256"]) for block in analysis.get(category, [])]


def validate_task(tid, status=TASK_REPORTED):
    task = db.view_task(tid, details=True)
    task_id = tid
    if not task:
        return {"error": True, "error_value": "Task does not exist"}

    if task.status == TASK_RECOVERED and task.custom:
        m = re.match(r"^Recovery_(?P<taskid>\d+)$", task.custom)
        if m:
            task_id = int(m.group("taskid"))
            task = db.view_task(task_id, details=True)
            if not task:
                return {"error": True, "error_value": "Task does not exist"}

    if status and status not in ALL_DB_STATUSES:
        return {"error": True, "error_value": "Specified wrong task status"}
    elif status == task.status:
        if tid != task_id:
            return {"error": False, "rtid": task_id, "tlp": task.tlp}
        return {"error": False, "tlp": task.tlp}
    elif task.status in {TASK_FAILED_ANALYSIS, TASK_FAILED_PROCESSING, TASK_FAILED_REPORTING}:
        return {"error": True, "error_value": "Task failed"}
    elif task.status != TASK_REPORTED:
        return {"error": True, "error_value": "Task is still being analyzed"}

    return {"error": False, "tlp": task.tlp}


def validate_task_by_path(tid):
    analysis_path = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(tid))
    # verify path with
    # if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
    #    return render(request, "error.html", {"error": f"File not found {os.path.basename(srcdir)}"})

    return path_exists(analysis_path)


perform_search_filters = {
    "info": 1,
    "virustotal_summary": 1,
    "detections.family": 1,
    "malfamily_tag": 1,
    "malscore": 1,
    "network.pcap_sha256": 1,
    "mlist_cnt": 1,
    "f_mlist_cnt": 1,
    "target.file.clamav": 1,
    "target.file.sha256": 1,
    "suri_tls_cnt": 1,
    "suri_alert_cnt": 1,
    "suri_http_cnt": 1,
    "suri_file_cnt": 1,
    "trid": 1,
    "_id": 0,
}

hash_searches = {
    "ssdeep": "ssdeep",
    "crc32": "crc32",
    "md5": "md5",
    "sha1": "sha1",
    "sha3": "sha3_384",
    "sha256": "_id",
    "sha512": "sha512",
}

files_searches = {
    **hash_searches,
    "clamav": "clamav",
    "yaraname": "yara.name",
    "capeyara": "cape_yara.name",
    "imphash": "pe.imphash",
    "iconhash": "pe.icon_hash",
    "iconfuzzy": "pe.icon_fuzzy",
    "dhash": "pe.icon_dhash",
}

search_term_map = {
    "id": "info.id",
    "ids": "info.id",
    "options": "info.options",
    "tags_tasks": "info.id",
    "user_tasks": "info.user_id",
    "submitter": "info.user_id",
    "package": "info.package",
    "ttp": "ttps.ttp",
    "malscore": "malscore",
    "name": "target.file.name",
    "type": "target.file.type",
    "file": "behavior.summary.files",
    "command": "behavior.summary.executed_commands",
    "configs": "CAPE.configs",
    "resolvedapi": "behavior.summary.resolved_apis",
    "key": "behavior.summary.keys",
    "mutex": "behavior.summary.mutexes",
    "domain": "network.domains.domain",
    "ip": "network.hosts.ip",
    "asn": "network.hosts.asn",
    "asn_name": "network.hosts.asn_name",
    "signature": "signatures.description",
    "signame": "signatures.name",
    "detections": "detections.family",
    "url": "target.url",
    "surihttp": "suricata.http",
    "suritls": "suricata.tls",
    "surisid": "suricata.alerts.sid",
    "surialert": "suricata.alerts.signature",
    "surimsg": "suricata.alerts.signature",
    "suriurl": "suricata.http.uri",
    "suriua": "suricata.http.ua",
    "surireferrer": "suricata.http.referrer",
    "surihost": "suricata.http.hostname",
    "suritlssubject": "suricata.tls.subject",
    "suritlsissuerdn": "suricata.tls.issuer",
    "suritlsfingerprint": "suricata.tls.fingerprint",
    "procmemyara": ("procmemory.yara.name", "procmemory.cape_yara.name"),
    "procdumpyara": ("procdump.yara.name", "procdump.cape_yara.name"),
    "virustotal": "virustotal.results.sig",
    "machinename": "info.machine.name",
    "machinelabel": "info.machine.label",
    "comment": "info.comments.Data",
    "custom": "info.custom",
    # initial binary
    "target_sha256": f"target.file.{FILE_REF_KEY}",
    "tlp": "info.tlp",
    "ja3_hash": "suricata.tls.ja3.hash",
    "ja3_string": "suricata.tls.ja3.string",
    "dport": ("network.tcp.dport", "network.udp.dport", "network.smtp_ex.dport"),
    "sport": ("network.tcp.sport", "network.udp.sport", "network.smtp_ex.sport"),
    "port": (
        "network.tcp.dport",
        "network.udp.dport",
        "network.smtp_ex.dport",
        "network.tcp.sport",
        "network.udp.sport",
        "network.smtp_ex.sport",
    ),
    # ToDo update schema
    # File_extra_info
    "extracted_tool": (
        "info.parent_sample.selfextract",
        "target.file.selfextract",
        "dropped.selfextract",
        "procdump.selfextract",
        "CAPE.payloads.selfextract",
    ),
}

search_term_map_repetetive_blocks = {
    "ssdeep": "ssdeep",
    "clamav": "clamav",
    "yaraname": "yara.name",
    "capeyara": "cape_yara.name",
    "capetype": "cape_type",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha3": "sha3_384",
    "sha512": "sha512",
    "crc32": "crc32",
    "die": "die",
    "trid": "trid",
    "magika": "magika.label",
    "imphash": "pe.imphash",
    "iconhash": "pe.icon_hash",
    "iconfuzzy": "pe.icon_fuzzy",
    "dhash": "pe.icon_dhash",
}

# ToDo review extracted_files key still the same
search_term_map_base_naming = (
    ("info.parent_sample",) + NORMALIZED_FILE_FIELDS + tuple(f"{category}.extracted_files" for category in NORMALIZED_FILE_FIELDS)
)

for key, value in search_term_map_repetetive_blocks.items():
    search_term_map.update({key: [f"{path}.{value}" for path in search_term_map_base_naming]})

# search terms that will be forwarded to mongodb in a lowered normalized form
normalized_lower_terms = (
    "target_sha256",
    "md5",
    "sha1",
    "sha3",
    "sha256",
    "sha512",
    "ip",
    "domain",
    "ja3_hash",
    "dhash",
    "iconhash",
    "imphash",
    "package",
)

normalized_int_terms = (
    "sport",
    "dport",
    "port",
)


def _build_es_user_filter(privs: bool, user_id: int):
    user_filter = None
    if not privs:
        if force_bool(web_cfg.general.get("public_searches", True)):
            if not force_bool(web_cfg.tlp.get("public_red", False)):
                shoulds = [{"bool": {"must_not": [{"terms": {"info.tlp": ["red", "Red", "RED"]}}]}}]
                if user_id:
                    shoulds.append({"term": {"info.user_id": user_id}})
                else:
                    shoulds.append({"bool": {"must_not": {"exists": {"field": "info.user_id"}}}})
                user_filter = {
                    "bool": {
                        "should": shoulds,
                        "minimum_should_match": 1
                    }
                }
        else:
            if user_id:
                user_filter = {"term": {"info.user_id": user_id}}
            else:
                user_filter = {"bool": {"must_not": {"exists": {"field": "info.user_id"}}}}
    return user_filter


def _user_id_by_username(username: str) -> int:
    """Return the Django user id for username, or 0 when there is no such user."""
    username = username.strip() if isinstance(username, str) else ""
    if not username:
        return 0
    try:
        from django.contrib.auth import get_user_model

        return get_user_model().objects.filter(username=username).values_list("id", flat=True).first() or 0
    except Exception:
        return 0


def perform_search(
    term: str, value: str, search_limit: int = 0, user_id: int = 0, privs: bool = False, web: bool = True, projection: dict = None
):
    """
    Perform a search based on the provided term and value.

    Args:
        term (str): The search term to use.
        value (str): The value to search for.
        search_limit (int, optional): The maximum number of search results to return. Defaults to 0.
        user_id (int, optional): The user ID to filter tasks by. Defaults to 0.
        privs (bool, optional): Indicates if the user has privileges. Defaults to False.
        web (bool, optional): Indicates if the search is performed via the web interface. Defaults to True.
        projection (dict, optional): Fields to include or exclude in the search results. Defaults to None.

    Returns:
        list: A list of search results matching the criteria.
    """
    if repconf.mongodb.enabled and repconf.elasticsearchdb.enabled and essearch and not term:
        multi_match_search = {"query": {"multi_match": {"query": value, "fields": ["*"]}}}
        if not privs:
            user_filter = _build_es_user_filter(privs, user_id)
            if user_filter:
                multi_match_search = {"query": {"bool": {"must": [{"multi_match": {"query": value, "fields": ["*"]}}], "filter": [user_filter]}}}
        multi_match_search = apply_es_filter(multi_match_search)
        numhits = es.search(index=get_analysis_index(), body=multi_match_search, size=0)["hits"]["total"]
        return [
            d["_source"]
            for d in es.search(index=get_analysis_index(), body=multi_match_search, sort="task_id:desc", size=numhits)["hits"][
                "hits"
            ]
        ]

    query_val = False
    search_limit = web_cfg.general.get("search_limit", 50) if web else 0
    if term in normalized_lower_terms:
        query_val = value.lower()
    elif term in normalized_int_terms:
        query_val = int(value)
    elif term in ("surisid", "id"):
        with suppress(Exception):
            query_val = int(value)
    elif term == "submitter":
        # Task owner by username: staff may search anyone, other users only themselves.
        owner_id = _user_id_by_username(value)
        if not owner_id or (not privs and owner_id != user_id):
            return []
        # The Elasticsearch branch matches on value, so it needs the id too.
        query_val = value = owner_id
    elif term in ("ids", "options", "tags_tasks", "user_tasks"):
        try:
            ids = []
            if term == "ids":
                if isinstance(value, str):
                    ids = [int(v.strip()) for v in value.split(",") if v.strip().isdigit()]
                elif isinstance(value, list):
                    ids = [int(v) for v in value]
            elif term == "tags_tasks":
                ids = [int(v.id) for v in db.list_tasks(tags_tasks_like=value, limit=search_limit)]
            elif term == "user_tasks":
                if user_id:
                    # ToDo allow to admin search by user tasks
                    ids = [int(v.id) for v in db.list_tasks(user_id=user_id, limit=search_limit)]
            else:
                ids = [int(v.id) for v in db.list_tasks(options_like=value, limit=search_limit)]
            if ids:
                if len(ids) > 1:
                    term = "ids"
                    query_val = {"$in": ids}
                else:
                    term = "id"
                    query_val = int(ids[0])
            else:
                return []
        except Exception as e:
            print(term, value, e)
            return []
    elif term == "configs":
        # check if family name is string only maybe?
        query_val = {"$exists": True}
    elif term == "extracted_tool":
        query_val = {"$exists": True}
    elif term == "ttp":
        if validate_ttp(value):
            query_val = value.upper()
        else:
            raise ValueError("Invalid TTP enterred")
    elif term == "malscore":
        query_val = {"$gte": float(value)}
    else:
        regex_chars = r"[\^\$\|\?\*\(\)\[\]\{\}]" if term == "ssdeep" else r"[\^\$\|\?\*\+\(\)\[\]\{\}]"
        if re.search(regex_chars, value):
            if len(value) > 256:
                raise ValueError("Regex too long")
            query_val = {"$regex": value, "$options": "i"}
        else:
            query_val = value

    if term not in search_term_map:
        return None

    if not search_limit:
        search_limit = web_cfg.general.get("search_limit", 50)

    retval = []
    mongo_search_query = None
    if repconf.mongodb.enabled and query_val:
        if not projection:
            projection = perform_search_filters
        if "target.file.sha256" in projection:
            projection = dict(**projection)
            projection[f"target.file.{FILE_REF_KEY}"] = 1

        if term in files_searches:
            # The file details are uniq, and we store 1 to many. So where hash type is uniq, IDs are list
            if term in hash_searches and isinstance(query_val, str):
                split_by = "," if "," in query_val else " "
                query_filter_list = {"$in": [val.strip() for val in query_val.split(split_by) if val.strip()]}
                match_query = {files_searches[term]: query_filter_list}
            else:
                match_query = {files_searches[term]: query_val}
            analysis_scope = apply_mongo_filter("analysis", {})
            privs_match = None
            if not privs:
                if force_bool(web_cfg.general.get("public_searches", True)):
                    if not force_bool(web_cfg.tlp.get("public_red", False)):
                        privs_match = {"$or": [{"info.tlp": {"$nin": ["red", "Red", "RED"]}}, {"info.user_id": user_id}]}
                else:
                    privs_match = {"info.user_id": user_id}

            limit_after_lookup = bool(analysis_scope or privs_match is not None)
            pipeline = [
                # Stages 1-4: Find, unwind, group, sort IDs
                {"$match": match_query},
                {"$unwind": "$_task_ids"},
                {"$group": {"_id": "$_task_ids"}},
                {"$sort": {"_id": -1}},
            ]
            if not limit_after_lookup:
                pipeline.append({"$limit": search_limit})
            pipeline.extend(
                [
                    # Join with the analysis collection using MongoDB 4.4+ compatible localField/foreignField
                    {
                        "$lookup": {
                            "from": "analysis",
                            "localField": "_id",
                            "foreignField": "info.id",
                            "as": "task_doc",
                        }
                    },
                    {"$unwind": "$task_doc"},
                    # Stage 8: Make the task doc the new root (type check to prevent $replaceRoot crashes)
                    {"$match": {"task_doc": {"$type": "object"}}},
                    {"$replaceRoot": {"newRoot": "$task_doc"}},
                ]
            )
            if analysis_scope:
                pipeline.append({"$match": analysis_scope})
            if privs_match is not None:
                pipeline.append({"$match": privs_match})
            if limit_after_lookup:
                # Limit after scoping/privilege filtering, or a viewer's own older analyses fall outside the window.
                pipeline.append({"$limit": search_limit})

            # Stage 9: Add your custom projection
            pipeline.append({"$project": projection})

            retval = list(mongo_aggregate(FILES_COLL, pipeline))
            if not retval:
                return []
        elif term == "configs":
            mongo_search_query = {f"CAPE.configs.{value}": query_val}
        elif term == "extracted_tool":
            mongo_search_query = {"$or": [{f"{search_term}.{value}": query_val} for search_term in search_term_map[term]]}
        elif isinstance(search_term_map[term], str):
            mongo_search_query = {search_term_map[term]: query_val}
        elif isinstance(search_term_map[term], (list, tuple)):
            mongo_search_query = {"$or": [{search_term: query_val} for search_term in search_term_map[term]]}
        else:
            print(f"Unknown search {term}:{value}")
            return []

        if not retval and mongo_search_query:
            if not privs:
                if force_bool(web_cfg.general.get("public_searches", True)):
                    if not force_bool(web_cfg.tlp.get("public_red", False)):
                        mongo_search_query = {
                            "$and": [
                                mongo_search_query,
                                {"$or": [{"info.tlp": {"$nin": ["red", "Red", "RED"]}}, {"info.user_id": user_id}]}
                            ]
                        }
                else:
                    mongo_search_query["info.user_id"] = user_id

            retval = list(mongo_find("analysis", mongo_search_query, projection, limit=search_limit))

        for doc in retval:
            target_file = doc.get("target", {}).get("file", {})
            if FILE_REF_KEY in target_file and "sha256" not in target_file:
                target_file["sha256"] = target_file.pop(FILE_REF_KEY)
        return retval

    if es_as_db:
        _source_fields = list((projection or perform_search_filters).keys())[:-1]

        user_filter = _build_es_user_filter(privs, user_id)

        if term == "configs":
            q = {"query": {"exists": {"field": f"CAPE.configs.{value}"}}}
            if user_filter:
                q = {"query": {"bool": {"must": [q["query"]], "filter": [user_filter]}}}
            return [d["_source"] for d in es.search(index=get_analysis_index(), body=apply_es_filter(q), _source=_source_fields)["hits"]["hits"]]
        elif term == "extracted_tool":
            queries = [{"exists": {"field": f"{search_term}.{value}"}} for search_term in search_term_map[term]]
            q = {"query": {"bool": {"should": queries, "minimum_should_match": 1}}}
            if user_filter:
                q["query"]["bool"]["filter"] = [user_filter]
            return [d["_source"] for d in es.search(index=get_analysis_index(), body=apply_es_filter(q), _source=_source_fields)["hits"]["hits"]]
        elif isinstance(search_term_map[term], str):
            q = {"query": {"match": {search_term_map[term]: value}}}
            if user_filter:
                q = {"query": {"bool": {"must": [q["query"]], "filter": [user_filter]}}}
            return [d["_source"] for d in es.search(index=get_analysis_index(), body=apply_es_filter(q), _source=_source_fields)["hits"]["hits"]]
        else:
            queries = [{"match": {search_term: value}} for search_term in search_term_map[term]]
            q = {"query": {"bool": {"should": queries, "minimum_should_match": 1}}}
            if user_filter:
                q["query"]["bool"]["filter"] = [user_filter]
            return [d["_source"] for d in es.search(index=get_analysis_index(), body=apply_es_filter(q), _source=_source_fields)["hits"]["hits"]]


def force_int(value):
    try:
        return int(value)
    except Exception:
        return 0


def force_bool(value):
    """
    Converts a given value to a boolean.

    Args:
        value: The value to be converted. It can be of any type.

    Returns:
        bool: The boolean representation of the input value. Returns True if the value is one of
            ("true", "yes", "on", "1") (case insensitive). Returns False if the value is one of
            ("false", "no", "off", "0") (case insensitive), or if the value is None or empty.

    Logs:
        A warning is logged if the value cannot be converted from string to bool.
    """
    if isinstance(value, bool):
        return value

    if not value:
        return False

    if value.lower() in ("false", "no", "off", "0"):
        return False
    elif value.lower() in ("true", "yes", "on", "1"):
        return True
    else:
        log.warning("Value of %s cannot be converted from string to bool", value)
        return False


def parse_request_arguments(request, keyword="POST"):
    """
    Parses request arguments from a Django or API request object.

    Args:
        request (HttpRequest): The request object containing the arguments.
        keyword (str, optional): The attribute of the request object to extract arguments from. Defaults to "POST".

    Returns:
        tuple: A tuple containing the following parsed arguments:
            - static (str): Static argument.
            - package (str): Package argument.
            - timeout (int): Timeout argument.
            - priority (int): Priority argument.
            - options (str): Options argument.
            - machine (str): Machine argument.
            - platform (str): Platform argument.
            - tags (str): Tags argument.
            - custom (str): Custom argument.
            - memory (bool): Memory argument.
            - clock (str): Clock argument.
            - enforce_timeout (bool): Enforce timeout argument.
            - unique (bool): Unique argument.
            - referrer (str): Referrer argument.
            - tlp (str): TLP argument.
            - tags_tasks (str): Tags tasks argument.
            - route (str): Route argument.
            - cape (str): CAPE argument.
    """
    # Django uses request.POST and API uses request.data
    static = getattr(request, keyword).get("static", "")
    referrer = validate_referrer(getattr(request, keyword).get("referrer"))
    package = getattr(request, keyword).get("package", "")
    timeout = force_int(getattr(request, keyword).get("timeout"))
    priority = force_int(getattr(request, keyword).get("priority"))
    options = getattr(request, keyword).get("options", "")
    machine = getattr(request, keyword).get("machine", "")
    platform = getattr(request, keyword).get("platform", "")
    tags_tasks = getattr(request, keyword).get("tags_tasks")
    tags = getattr(request, keyword).get("tags")
    custom = getattr(request, keyword).get("custom", "")
    memory = force_bool(getattr(request, keyword).get("memory", False))
    clock = getattr(request, keyword).get("clock", "")
    if not clock:
        clock = datetime.fromtimestamp(0, timezone.utc).replace(tzinfo=None)
    elif "1970" in clock:
        clock = datetime.now().strftime("%m-%d-%Y %H:%M:%S")
    enforce_timeout = force_bool(getattr(request, keyword).get("enforce_timeout", False))
    unique = force_bool(getattr(request, keyword).get("unique", False))
    tlp = getattr(request, keyword).get("tlp")
    lin_options = getattr(request, keyword).get("lin_options", "")
    route = getattr(request, keyword).get("route", "")
    cape = getattr(request, keyword).get("cape", "")

    if referrer:
        if options:
            options += ","
        options += f"referrer={referrer}"

    # Linux options
    if lin_options:
        options = lin_options

    return (
        static,
        package,
        timeout,
        priority,
        options,
        machine,
        platform,
        tags,
        custom,
        memory,
        clock,
        enforce_timeout,
        unique,
        referrer,
        tlp,
        tags_tasks,
        route,
        cape,
    )


def process_new_task_files(request, samples: list, details: dict, opt_filename: str, unique: bool = False) -> tuple:
    """
    Processes new task files by validating and storing them.

    Args:
        request: The HTTP request object containing user information.
        samples (list): A list of sample files to be processed.
        details (dict): A dictionary to store error messages and other details.
        opt_filename (str): An optional filename to use for the stored files.
        unique (bool, optional): A flag to enforce unique file submission. Defaults to False.

    Returns:
        tuple: A tuple containing a list of processed files and the updated details dictionary.

    The function performs the following steps:
        1. Checks if each sample file is empty and logs an error if so.
        2. Validates the size of each sample file against the configured maximum size.
        3. Streams the data from each sample file to temporary storage while computing downstream SQL Sample hashes.
        4. Sanitizes the filename or uses the optional filename provided.
        5. Checks for duplicate file submissions if the unique flag is set.
        6. Appends the processed file reference (None for streamed content, path, and SHA-256 hash) to the list of files.

    Errors encountered during processing are appended to the details dictionary.
    """
    list_of_files = []
    for sample in samples:
        with sample:
            # Error if there was only one submitted sample, and it's empty.
            # But if there are multiple and one was empty, just ignore it.
            if not sample.size:
                details["errors"].append({sample.name: "You uploaded an empty file."})
                continue

            size = sample.size
            if size > web_cfg.general.max_sample_size and not (
                web_cfg.general.allow_ignore_size and "ignore_size_check" in details["options"]
            ):
                if not web_cfg.general.enable_trim:
                    details["errors"].append(
                        {
                            sample.name: f"Uploaded file exceeds the maximum allowed size in conf/web.conf. Sample size is: {size / float(1 << 20):,.0f} Allowed size is: {web_cfg.general.max_sample_size / float(1 << 20):,.0f}"
                        }
                    )
                    continue

            if opt_filename:
                filename = opt_filename
            else:
                filename = sanitize_filename(sample.name)

            # Moving sample from django temporary file to CAPE temporary storage for persistence, if configured by user.
            try:
                with suppress(OSError, AttributeError):
                    sample.seek(0)
                reader = SampleHashReader(sample)
                path = store_temp_file(reader, filename)
                if reader.bytes_read > 0:
                    sample_hashes = reader.digests()
                    sha256 = sample_hashes["sha256"]
                    path_key = path.decode("utf-8", "replace") if isinstance(path, bytes) else path
                    details.setdefault("precomputed_hashes", {})[path_key] = sample_hashes
                else:
                    sha256 = File(path).calc_sha256()
            except OSError:
                details["errors"].append(
                    {filename: "Temp folder from cuckoo.conf, disk is out of space. Clean some space before continue."}
                )
                continue

            if (
                not request.user.is_staff
                and (web_cfg.uniq_submission.enabled or unique)
                and db.check_file_uniq(sha256, hours=web_cfg.uniq_submission.hours)
            ):
                details["errors"].append(
                    {filename: "Duplicated file, disable unique option on submit or in conf/web.conf to force submission"}
                )
                continue

            list_of_files.append((None, path, sha256))

    return list_of_files, details


def process_new_dlnexec_task(url: str, route: str, options: str, custom: str):
    """
    Processes a new download and execute task by downloading a file from a given URL,
    sanitizing the URL, and storing the file temporarily.

    Args:
        url (str): The URL of the file to download. The URL may use obfuscation techniques
                such as "hxxp" instead of "http" and "[.]" instead of ".".
        route (str): The route or path where the file should be downloaded.
        options (dict): Additional options for downloading the file.
        custom (str): Custom parameters or settings for the task.

    Returns:
        tuple: A tuple containing:
            - path (str): The temporary file path where the downloaded file is stored.
            - response (bytes): The content of the downloaded file.
            - str: An empty string (reserved for future use or additional information).

        If the download fails, returns (False, False, False).
    """
    url = url.replace("hxxps://", "https://").replace("hxxp://", "http://").replace("[.]", ".")
    response = _download_file(route, url, options)
    if not response:
        return False, False, False

    name = os.path.basename(url)
    if "." not in name:
        name = get_user_filename(options, custom) or generate_fake_name()

    path = store_temp_file(response, name)

    return path, response, ""


def init_static_analysis_storage(task, sha256: str = "") -> bool:
    """Ensure storage/analyses/<task_id>/ and binary symlink exist so utils/process.py can finalize a stopped task."""
    import shutil

    from lib.cuckoo.common import constants as cuckoo_constants

    root_dir = getattr(cuckoo_constants, "CUCKOO_ROOT", CUCKOO_ROOT)
    task_id = getattr(task, "id", None)
    if task_id is None:
        return False

    storage_dir = os.path.join(root_dir, "storage", "analyses", str(task_id))
    path_mkdir(storage_dir, exist_ok=True)
    for subdir in ("logs", "files", "aux"):
        with suppress(Exception):
            path_mkdir(os.path.join(storage_dir, subdir), exist_ok=True)

    category = getattr(task, "category", "") or ""
    if category == "url":
        return True

    target = getattr(task, "target", "") or ""
    if not sha256:
        sample = getattr(task, "sample", None)
        if sample is not None:
            sha256 = getattr(sample, "sha256", "") or ""
        if not sha256 and target and path_exists(target):
            with suppress(Exception):
                sha256 = File(target).calc_sha256()

    binaries_dir = os.path.join(root_dir, "storage", "binaries")
    path_mkdir(binaries_dir, exist_ok=True)
    binary_store_path = os.path.join(binaries_dir, sha256) if sha256 else ""

    if binary_store_path and not path_exists(binary_store_path) and target and path_exists(target):
        with suppress(OSError, shutil.Error):
            shutil.copy(target, binary_store_path)

    source_path = binary_store_path if (binary_store_path and path_exists(binary_store_path)) else target
    if source_path and path_exists(source_path):
        dest_binary = os.path.join(storage_dir, "binary")
        if not os.path.lexists(dest_binary):
            try:
                if hasattr(os, "symlink"):
                    os.symlink(source_path, dest_binary)
                else:
                    shutil.copy(source_path, dest_binary)
            except OSError:
                with suppress(OSError, shutil.Error):
                    shutil.copy(source_path, dest_binary)

        if category == "pcap":
            dest_pcap = os.path.join(storage_dir, "dump.pcap")
            if not os.path.lexists(dest_pcap):
                with suppress(OSError, shutil.Error):
                    if hasattr(os, "symlink"):
                        os.symlink(source_path, dest_pcap)
                    else:
                        shutil.copy(source_path, dest_pcap)

    return True


def stop_analysis_task(task_id: int, mode: str = "stop") -> dict:
    """Stop an in-progress or pending analysis task so it transitions to post-processing/reporting.

    Args:
        task_id: Task ID to stop.
        mode: ``"stop"`` (immediate host-side stop for pending/running/distributed tasks)
              or ``"finish"`` (graceful in-guest finish via agent HTTP, falling back to host stop).
    """
    from urllib.parse import urljoin

    from lib.cuckoo.core.data.db_common import _utcnow_naive
    from lib.cuckoo.core.data.guests import Guest

    try:
        tid = int(task_id)
    except (TypeError, ValueError):
        return {"error": True, "error_value": "Invalid task ID"}

    task_status = None
    guest_name = None
    sample_sha256 = ""
    pending_snapshot = None

    with db.session.begin():
        stmt = select(Task).where(Task.id == tid).with_for_update()
        task = db.session.scalar(stmt)
        if not task:
            return {"error": True, "error_value": "Task does not exist"}

        task_status = task.status
        if getattr(task, "sample", None):
            sample_sha256 = getattr(task.sample, "sha256", "") or ""
        elif task.sample_id:
            sample_obj = db.session.get(Sample, task.sample_id)
            if sample_obj:
                sample_sha256 = sample_obj.sha256 or ""

        if task_status == TASK_PENDING:
            if not task.started_on:
                task.started_on = _utcnow_naive()
            pending_snapshot = type(
                "TaskSnapshot",
                (),
                {
                    "id": task.id,
                    "target": task.target,
                    "category": task.category,
                    "sample": type("S", (), {"sha256": sample_sha256})() if sample_sha256 else None,
                },
            )()
            init_static_analysis_storage(pending_snapshot, sha256=sample_sha256)
            db.set_task_status(task, TASK_COMPLETED)
            return {"error": False, "data": "completed"}

        if task_status == TASK_RUNNING:
            guest = db.session.scalar(select(Guest).where(Guest.task_id == tid))
            if guest is not None:
                guest_name = guest.name
                if mode == "stop":
                    guest.status = "stopping"

    if task_status == TASK_RUNNING:
        if mode == "finish" and guest_name:
            machine = db.view_machine(guest_name)
            if machine and getattr(machine, "status", None) == "running" and getattr(machine, "ip", None):
                try:
                    guest_env = requests.get(f"http://{machine.ip}:8000/environ", timeout=5).json()
                    complete_folder = hashlib.md5(f"cape-{tid}".encode()).hexdigest()
                    dest_folder = ""
                    if machine.platform == "windows":
                        dest_folder = f"{guest_env['environ']['TMP']}\\{complete_folder}"
                    elif machine.platform == "linux":
                        dest_folder = f"{guest_env['environ'].get('TMP', '/tmp')}/{complete_folder}"
                    elif machine.platform == "android":
                        dest_folder = f"{guest_env['environ'].get('TMPDIR', '/data/local/tmp')}/{complete_folder}"
                    if dest_folder:
                        r = requests.post(f"http://{machine.ip}:8000/mkdir", data={"dirpath": dest_folder}, timeout=5)
                        return {"error": r.status_code != 200, "data": r.text}
                except Exception as exc:
                    logging.getLogger(__name__).warning("In-guest finish for task %s failed (%s); falling back to host stop", tid, exc)
                    db.guest_set_status(tid, "stopping")
                    return {"error": False, "data": "stopping"}
            db.guest_set_status(tid, "stopping")
            return {"error": False, "data": "stopping"}

        if guest_name is None:
            db.guest_set_status(tid, "stopping")
        return {"error": False, "data": "stopping"}

    if task_status == TASK_DISTRIBUTED and HAVE_DIST and dist_conf.distributed.enabled:
        worker_url = None
        worker_apikey = None
        worker_task_id = None
        completed_locally = False
        try:
            with dist_session() as dist_db, dist_db.begin():
                dtask = dist_db.scalar(
                    select(DTask).where(DTask.main_task_id == tid, DTask.finished.is_(False)).with_for_update()
                )
                if dtask is not None:
                    if dtask.node_id and dtask.task_id:
                        node = dist_db.get(Node, dtask.node_id)
                        if node and node.url:
                            worker_url = node.url
                            worker_apikey = node.apikey
                            worker_task_id = dtask.task_id
                    else:
                        dtask.finished = True
                        dtask.retrieved = True
                        dtask.notificated = True
                        completed_locally = True
        except Exception as exc:
            logging.getLogger(__name__).warning("Distributed stop lookup failed for task %s: %s", tid, exc)

        if completed_locally:
            with db.session.begin():
                t = db.session.get(Task, tid)
                if t:
                    if not t.started_on:
                        t.started_on = _utcnow_naive()
                    init_static_analysis_storage(t, sha256=sample_sha256)
                    db.set_task_status(t, TASK_COMPLETED)
            return {"error": False, "data": "completed"}

        if worker_url and worker_task_id:
            try:
                headers = {"Authorization": f"Token {worker_apikey}"} if worker_apikey else {}
                r = requests.post(
                    urljoin(worker_url, f"tasks/status/{worker_task_id}/"),
                    headers=headers,
                    json={"status": "stop"},
                    verify=False,
                    timeout=10,
                )
                return {"error": r.status_code != 200, "data": "stopping"}
            except Exception as exc:
                return {"error": True, "error_value": f"Failed to stop distributed worker task: {exc}"}

    if task_status in (TASK_COMPLETED, TASK_REPORTED):
        return {"error": False, "data": task_status}

    return {"error": True, "error_value": f"Task cannot be stopped in state '{task_status}'"}
