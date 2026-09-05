# encoding: utf-8
import hashlib
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import zipfile
from contextlib import suppress
from datetime import datetime, timedelta
from io import BytesIO
from urllib.parse import quote, urljoin
from wsgiref.util import FileWrapper

import pyzipper
import requests

try:
    import yara_x

    HAVE_YARA_X = True
except ImportError:
    HAVE_YARA_X = False
    yara_x = None

try:
    import yara

    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False
    yara = None
from bson.objectid import ObjectId
from django.conf import settings
from sqlalchemy import select
from django.contrib.auth.decorators import login_required
from django.http import StreamingHttpResponse
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_safe
from rest_framework.authentication import SessionAuthentication
from rest_framework.decorators import api_view, authentication_classes
try:
    from apikey.authentication import ApiKeyAuthentication
except ImportError:
    ApiKeyAuthentication = None
from rest_framework.response import Response

sys.path.append(settings.CUCKOO_PATH)

from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import ANALYSIS_BASE_PATH, CUCKOO_ROOT, CUCKOO_VERSION
from lib.cuckoo.common.hooks import apply_route_filter, apply_sql_task_filter
from lib.cuckoo.common.exceptions import CuckooDemuxError
from lib.cuckoo.common.path_utils import path_delete, path_exists
from lib.cuckoo.common.saztopcap import saz_to_pcap
from lib.cuckoo.common.utils import (
    SampleHashReader,
    convert_to_printable,
    create_zip,
    delete_folder,
    get_cape_external_dir,
    get_options,
    get_user_filename,
    path_get_filename,
    sanitize_filename,
    store_temp_file,
)
from lib.cuckoo.common.web_utils import (
    apiconf,
    download_file,
    download_from_3rdparty,
    force_int,
    parse_request_arguments,
    perform_search,
    process_new_dlnexec_task,
    process_new_task_files,
    search_term_map,
    statistics,
    stop_analysis_task,
    validate_task,
)

from lib.cuckoo.core.database import Database, _Database
from lib.cuckoo.core.data.task import (
    TASK_RECOVERED,
    TASK_RUNNING,
    Task,
)
from lib.cuckoo.core.rooter import _load_socks5_operational, vpns

# from mcp.filters import lean_search_filters
lean_search_filters = {}
try:
    import psutil

    HAVE_PSUTIL = True
except ImportError:
    HAVE_PSUTIL = False
    print("Missed psutil dependency: uv pip install -U psutil")

log = logging.getLogger(__name__)

try:
    zippwd = settings.ZIP_PWD
except AttributeError:
    zippwd = b"infected"

try:
    import re2 as re
except ImportError:
    import re

HAVE_PLYARA = False
with suppress(ImportError):
    import plyara
    import plyara.utils
    HAVE_PLYARA = True

# FORMAT = '%(asctime)-15s %(clientip)s %(user)-8s %(message)s'

# Config variables
repconf = Config("reporting")
web_conf = Config("web")
routing_conf = Config("routing")
reporting_conf = Config("reporting")
dist_conf = Config("distributed")

zlib_compresion = False
if repconf.compression.enabled:
    from zlib import decompress

    zlib_compresion = True

USE_SEVENZIP = False
SEVENZIP_PATH = reporting_conf.compression.sevenzippath.strip() or "/usr/bin/7z"
if reporting_conf.compression.compressiontool.strip() == "7zip":
    USE_SEVENZIP = True


if repconf.mongodb.enabled:
    from dev_utils.mongodb import (
        mongo_delete_data,
        mongo_find,
        mongo_find_one,
        mongo_find_one_and_update,
    )

es_as_db = False
if repconf.elasticsearchdb.enabled and not repconf.elasticsearchdb.searchonly:
    from dev_utils.elasticsearchdb import (
        elastic_handler,
        get_analysis_index,
        get_query_by_info_id,
    )

    es_as_db = True
    es = elastic_handler


DIST_ENABLED = False
if dist_conf.distributed.enabled:
    from lib.cuckoo.common.dist_db import Node, create_session
    from lib.cuckoo.common.dist_db import Task as DTask

    dist_session = create_session(
        dist_conf.distributed.db,
        echo=False,
    )
    DIST_ENABLED = True

db: _Database = Database()

ALLOWED_YARA_CATEGORIES = ("binaries", "urls", "memory", "CAPE", "macro", "monitor")

# Conditional decorator for web authentication
class conditional_login_required:
    def __init__(self, dec, condition):
        self.decorator = dec
        self.condition = condition

    def __call__(self, func):
        if not self.condition:
            return func
        return self.decorator(func)


def createProcessTreeNode(process):
    """Creates a single ProcessTreeNode corresponding to a single node in the tree observed cuckoo.
    @param process: process from cuckoo dict.
    """
    process_node_dict = {
        "pid": process["pid"],
        "name": process["name"],
        "spawned_processes": [createProcessTreeNode(child_process) for child_process in process["children"]],
    }
    return process_node_dict


@require_safe
@conditional_login_required(login_required, settings.WEB_AUTHENTICATION)
def index(request):
    conf = apiconf.get_config()
    parsed = {}
    # Parse out the config for the API
    for section in conf:
        if section not in parsed:
            parsed[section] = {}
        for option in conf[section]:
            if option == "__name__":
                pass
            else:
                cfgvalue = conf[section][option]
                if cfgvalue == "yes":
                    newvalue = True
                elif cfgvalue == "no":
                    newvalue = False
                else:
                    newvalue = cfgvalue
                if option not in parsed[section]:
                    parsed[section][option] = newvalue

    # Fill in any blanks to normalize the API config Dict
    for key in parsed:
        if key == "api":
            pass
        else:
            if "rps" not in list(parsed[key].keys()):
                parsed[key]["rps"] = "None"
            if "rpm" not in list(parsed[key].keys()):
                parsed[key]["rpm"] = "None"
            # Set rates to None if the API is disabled
            if not parsed[key]["enabled"]:
                parsed[key]["rps"] = "None"
                parsed[key]["rpm"] = "None"

    return render(request, "apiv2/index.html", {"title": "API", "config": parsed})


@csrf_exempt
@api_view(["POST"])
def tasks_create_static(request):
    resp = {}
    # Check if this API function is enabled
    if not apiconf.staticextraction.get("enabled"):
        return Response({"error": True, "error_value": "File Create API is Disabled"})
    # Check if files are actually provided
    if request.FILES.getlist("file") == []:
        return Response({"error": True, "error_value": "No file was submitted"})

    options = request.data.get("options", "")
    priority = force_int(request.data.get("priority"))
    attributes = request.data.get("attributes")

    resp["error"] = []
    files = request.FILES.getlist("file")
    extra_details = {}
    task_ids = []
    for sample in files:
        with sample:
            with suppress(OSError, AttributeError):
                sample.seek(0)
            reader = SampleHashReader(sample)
            tmp_path = store_temp_file(reader, sanitize_filename(sample.name))
            precomputed_hashes = None
            if reader.bytes_read > 0:
                path_key = tmp_path.decode("utf-8", "replace") if isinstance(tmp_path, bytes) else tmp_path
                precomputed_hashes = {path_key: reader.digests()}
            try:
                task_id, extra_details = db.demux_sample_and_add_to_db(
                    tmp_path,
                    options=options,
                    priority=priority,
                    static=1,
                    only_extraction=True,
                    user_id=request.user.id or 0,
                    attributes=attributes,
                    precomputed_hashes=precomputed_hashes,
                )
                task_ids.extend(task_id)
                if extra_details.get("erros"):
                    resp["errors"].extend(extra_details["errors"])
            except CuckooDemuxError as e:
                resp = {"error": True, "error_value": e}
                return Response(resp)

    resp["data"] = {}
    resp["data"]["task_ids"] = task_ids
    if extra_details and "config" in extra_details:
        resp["data"]["config"] = extra_details["config"]
    if extra_details.get("errors"):
        resp["errors"].extend(extra_details["errors"])

    callback = apiconf.filecreate.get("status")
    if task_ids:
        if len(task_ids) == 1:
            resp["data"]["message"] = "Task ID(s) {0} has been submitted".format(task_ids[0])
            if callback:
                resp["url"] = ["{0}/submit/status/{1}/".format(apiconf.api.get("url"), task_ids[0])]
        else:
            resp["data"] = {}
            resp["data"]["message"] = "Task IDs {0} have been submitted".format(", ".join(str(x) for x in task_ids))
            if callback:
                resp["url"] = []
                for tid in task_ids:
                    resp["url"].append("{0}/submit/status/{1}".format(apiconf.api.get("url"), tid))
            else:
                resp = {"error": True, "error_value": "Error adding task to database"}

    return Response(resp)


@csrf_exempt
@api_view(["POST"])
def tasks_create_file(request):
    resp = {}
    if request.method == "POST":
        # Check if this API function is enabled
        if not apiconf.filecreate.get("enabled"):
            resp = {"error": True, "error_value": "File Create API is Disabled"}
            return Response(resp)
        # Check if files are actually provided
        if request.FILES.getlist("file") == []:
            resp = {"error": True, "error_value": "No file was submitted"}
            return Response(resp)
        resp["error"] = []
        # Parse potential POST options (see submission/views.py)
        pcap = request.data.get("pcap", "")
        attributes = request.data.get("attributes")

        (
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
        ) = parse_request_arguments(request, keyword="data")

        details = {
            "errors": [],
            "request": request,
            "task_ids": [],
            "url": False,
            "params": {},
            "headers": {},
            "service": "tasks_create_file_API",
            "fhash": False,
            "options": options,
            "only_extraction": False,
            "user_id": request.user.id or 0,
            "attributes": attributes,
        }

        task_machines = []
        vm_list = [vm.label for vm in db.list_machines()]
        explicit_vm_list = [
            vm.label for vm in db.list_machines(include_reserved=True)
        ]

        if machine.lower() == "all":
            if not apiconf.filecreate.get("allmachines"):
                resp = {"error": True, "error_value": "Machine=all is disabled using the API"}
                return Response(resp)
            for entry in vm_list:
                task_machines.append(entry)
        else:
            # Check if VM is in our machines table
            if machine == "" or machine in explicit_vm_list:
                task_machines.append(machine)
            else:
                resp = {
                    "error": True,
                    "error_value": f"Machine '{machine}' does not exist. Available: {', '.join(explicit_vm_list)}",
                }
                return Response(resp)

        files = []
        # Check if we are allowing multiple file submissions
        multifile = apiconf.filecreate.get("multifile")
        if multifile:
            files = request.FILES.getlist("file")
        else:
            files = [request.FILES.getlist("file")[0]]

        opt_filename = get_user_filename(options, custom)
        list_of_tasks, details = process_new_task_files(request, files, details, opt_filename, unique)

        for content, tmp_path, _ in list_of_tasks:
            if pcap:
                if tmp_path.lower().endswith(b".saz"):
                    saz = saz_to_pcap(tmp_path)
                    if saz:
                        try:
                            parent_dir = os.path.dirname(tmp_path)
                            path_delete(tmp_path)
                            with suppress(OSError):
                                os.rmdir(parent_dir)
                        except Exception as e:
                            print(e, "removing pcap")
                        tmp_path = saz
                    else:
                        details["error"].append({os.path.basename(tmp_path): "Failed to convert SAZ to PCAP"})
                        continue
                path_key = tmp_path.decode("utf-8", "replace") if isinstance(tmp_path, bytes) else tmp_path
                task_id = db.add_pcap(
                    file_path=tmp_path,
                    user_id=details["user_id"],
                    attributes=attributes,
                    file_hashes=details.get("precomputed_hashes", {}).get(path_key),
                )
                details["task_ids"].append(task_id)
                continue
            if static:
                task_id = db.add_static(
                    file_path=tmp_path,
                    priority=priority,
                    user_id=request.user.id or 0,
                    attributes=attributes,
                    precomputed_hashes=details.get("precomputed_hashes"),
                )
                details["task_ids"].append(task_id)
                continue
            if tmp_path:
                details["path"] = tmp_path
                details["content"] = content

                status, tasks_details = download_file(**details)
                if status == "error":
                    details["errors"].append({os.path.basename(tmp_path).decode(): tasks_details})
                else:
                    details["task_ids"] = tasks_details.get("task_ids")
                    if tasks_details.get("errors"):
                        details["errors"].extend(tasks_details["errors"])

        if details["task_ids"]:
            tasks_count = len(details["task_ids"])
        else:
            tasks_count = 0
        if tasks_count > 0:
            resp["data"] = {}
            resp["errors"] = details["errors"]
            resp["data"]["task_ids"] = details.get("task_ids", [])
            callback = apiconf.filecreate.get("status")
            if len(details["task_ids"]) == 1:
                resp["data"]["message"] = "Task ID {0} has been submitted".format(str(details.get("task_ids", [])[0]))
                if callback:
                    resp["url"] = ["{0}/submit/status/{1}/".format(apiconf.api.get("url"), details.get("task_ids", [])[0])]
            else:
                resp["data"]["message"] = "Task IDs {0} have been submitted".format(
                    ", ".join(str(x) for x in details.get("task_ids", []))
                )
                if callback:
                    resp["url"] = []
                    for tid in details.get("task_ids", []):
                        resp["url"].append("{0}/submit/status/{1}".format(apiconf.api.get("url"), tid))
        else:
            resp = {"error": True, "error_value": "Error adding task to database", "errors": details["errors"]}

    return Response(resp)


@csrf_exempt
@api_view(["POST"])
def tasks_create_url(request):
    if not apiconf.urlcreate.get("enabled"):
        resp = {"error": True, "error_value": "URL Create API is Disabled"}
        return Response(resp)

    resp = {}
    if request.method == "POST":
        resp["error"] = []

        url = request.data.get("url")
        attributes = request.data.get("attributes")
        (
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
        ) = parse_request_arguments(request, keyword="data")

        task_ids = []
        task_machines = []
        vm_list = [vm.label for vm in db.list_machines()]
        explicit_vm_list = [
            vm.label for vm in db.list_machines(include_reserved=True)
        ]

        if not url:
            resp = {"error": True, "error_value": "URL value is empty"}
            return Response(resp)

        if machine.lower() == "all":
            if not apiconf.filecreate.get("allmachines"):
                resp = {"error": True, "error_value": "Machine=all is disabled using the API"}
                return Response(resp)
            for entry in vm_list:
                task_machines.append(entry)
        else:
            # Check if VM is in our machines table
            if machine == "" or machine in explicit_vm_list:
                task_machines.append(machine)
            # Error if its not
            else:
                resp = {
                    "error": True,
                    "error_value": "Machine '{0}' does not exist. Available: {1}".format(machine, ", ".join(explicit_vm_list)),
                }
                return Response(resp)

        if referrer:
            if options:
                options += ","
            options += "referrer=%s" % (referrer)

        for entry in task_machines:
            task_id = db.add_url(
                url=url,
                package=package,
                timeout=timeout,
                priority=priority,
                options=options,
                machine=entry,
                platform=platform,
                tags=tags,
                custom=custom,
                memory=memory,
                enforce_timeout=enforce_timeout,
                clock=clock,
                route=route,
                cape=cape,
                tlp=tlp,
                tags_tasks=tags_tasks,
                user_id=request.user.id or 0,
                attributes=attributes,
            )
            if task_id:
                task_ids.append(task_id)

        if len(task_ids):
            resp["data"] = {}
            resp["data"]["task_ids"] = task_ids
            resp["data"]["message"] = "Task ID {0} has been submitted".format(str(task_ids[0]))
            if apiconf.urlcreate.get("status"):
                resp["url"] = ["{0}/submit/status/{1}".format(apiconf.api.get("url"), task_ids[0])]
        else:
            resp = {"error": True, "error_value": "Error adding task to database"}
    else:
        resp = {"error": True, "error_value": "Method not allowed"}

    return Response(resp)


@csrf_exempt
@api_view(["POST"])
def tasks_create_dlnexec(request):
    resp = {}
    if request.method == "POST":
        if not apiconf.dlnexeccreate.get("enabled"):
            resp = {"error": True, "error_value": "DL&Exec Create API is Disabled"}
            return Response(resp)

        resp["error"] = []
        url = request.data.get("dlnexec")
        if not url:
            resp = {"error": True, "error_value": "URL value is empty"}
            return Response(resp)
        attributes = request.data.get("attributes")

        (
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
        ) = parse_request_arguments(request, keyword="data")

        details = {}
        task_machines = []
        vm_list = [vm.label for vm in db.list_machines()]
        explicit_vm_list = [
            vm.label for vm in db.list_machines(include_reserved=True)
        ]

        if machine.lower() == "all":
            if not apiconf.dlnexeccreate.get("allmachines"):
                resp = {"error": True, "error_value": "Machine=all is disabled using the API"}
                return Response(resp)
            for entry in vm_list:
                task_machines.append(entry)
        else:
            # Check if VM is in our machines table
            if machine == "" or machine in explicit_vm_list:
                task_machines.append(machine)
            # Error if its not
            else:
                resp = {
                    "error": True,
                    "error_value": "Machine '{0}' does not exist. Available: {1}".format(
                        machine,
                        ", ".join(explicit_vm_list),
                    ),
                }
                return Response(resp)

        path, content, _ = process_new_dlnexec_task(url, route, options, custom)
        if not path:
            return Response({"error": "Was impossible to retrieve url"})

        details = {
            "errors": [],
            "content": content,
            "request": request,
            "task_ids": [],
            "url": False,
            "params": {},
            "headers": {},
            "service": "tasks_create_dlnexec_API",
            "path": path,
            "fhash": False,
            "options": options,
            "only_extraction": False,
            "user_id": request.user.id or 0,
            "attributes": attributes,
        }

        status, tasks_details = download_file(**details)
        if status == "error":
            details["errors"].append({os.path.basename(path).decode(): tasks_details})
        else:
            details["task_ids"] = tasks_details.get("task_ids")
            if tasks_details.get("errors"):
                details["errors"].extend(tasks_details["errors"])

        if details["task_ids"]:
            tasks_count = len(details["task_ids"])
        else:
            tasks_count = 0
        if tasks_count > 0:
            resp["data"] = {}
            resp["errors"] = details["errors"]
            resp["data"]["task_ids"] = details.get("task_ids")
            if len(details.get("task_ids")) == 1:
                resp["data"]["message"] = "Task ID {0} has been submitted".format(str(details.get("task_ids", [])[0]))
            else:
                resp["data"]["message"] = "Task IDs {0} have been submitted".format(
                    ", ".join(str(x) for x in details.get("task_ids", []))
                )
        else:
            resp = {"error": True, "error_value": "Error adding task to database", "errors": details["errors"]}
    else:
        resp = {"error": True, "error_value": "Method not allowed"}

    return Response(resp)


# Return Sample information.
@csrf_exempt
@api_view(["GET"])
def files_view(request, md5=None, sha1=None, sha256=None, sample_id=None):
    if not apiconf.fileview.get("enabled"):
        resp = {"error": True, "error_value": "File View API is Disabled"}
        return Response(resp)

    resp = {}
    if md5 or sha1 or sha256 or sample_id:
        resp["error"] = []
        """
        for key, value in (("md5", md5), ("sha1", sha1), ("sha256", sha256), ("id", sample_id)):
            if value:
                if not apiconf.fileview.get(key):
                    resp = {"error": True, "error_value": f"File View by {key.upper()} is Disabled"}
                    return Response(resp)
        """
        if md5:
            if not apiconf.fileview.get("md5"):
                resp = {"error": True, "error_value": "File View by MD5 is Disabled"}
                return Response(resp)

            sample = db.find_sample(md5=md5)
        elif sha1:
            if not apiconf.fileview.get("sha1"):
                resp = {"error": True, "error_value": "File View by SHA1 is Disabled"}
                return Response(resp)

            sample = db.find_sample(sha1=sha1)
        elif sha256:
            if not apiconf.fileview.get("sha256"):
                resp = {"error": True, "error_value": "File View by SHA256 is Disabled"}
                return Response(resp)

            sample = db.find_sample(sha256=sha256)
        elif sample_id:
            if not apiconf.fileview.get("id"):
                resp = {"error": True, "error_value": "File View by ID is Disabled"}
                return Response(resp)

            sample = db.view_sample(sample_id)
        if sample:
            resp["data"] = sample.to_dict()
        else:
            resp = {"error": True, "error_value": "Sample not found in database"}

    return Response(resp)


# Return Task ID's and data that match a hash.
@csrf_exempt
@api_view(["GET"])
def tasks_search(request, md5=None, sha1=None, sha256=None):
    resp = {}

    if not apiconf.tasksearch.get("enabled"):
        resp = {"error": True, "error_value": "Task Search API is Disabled"}
        return Response(resp)

    if md5 or sha1 or sha256:
        resp["error"] = []
        if md5:
            if not apiconf.tasksearch.get("md5"):
                resp = {"error": True, "error_value": "Task Search by MD5 is Disabled"}
                return Response(resp)

            sample = db.find_sample(md5=md5)
        elif sha1:
            if not apiconf.tasksearch.get("sha1"):
                resp = {"error": True, "error_value": "Task Search by SHA1 is Disabled"}
                return Response(resp)

            sample = db.find_sample(sha1=sha1)
        elif sha256:
            if not apiconf.tasksearch.get("sha256"):
                resp = {"error": True, "error_value": "Task Search by SHA256 is Disabled"}
                return Response(resp)

            sample = db.find_sample(sha256=sha256)
        if sample:
            samples = db.find_sample(parent=sample.id)
            if samples:
                sids = [tmp_sample.to_dict()["id"] for tmp_sample in samples]
            else:
                sids = [sample.to_dict()["id"]]
            resp["data"] = []
            for sid in sids:
                tasks = db.list_tasks(sample_id=sid, include_hashes=True)
                for task in tasks:
                    buf = task.to_dict()
                    # Remove path information, just grab the file name
                    buf["target"] = buf["target"].rsplit("/", 1)[-1]
                    if task.sample:
                        buf["sample"] = task.sample.to_dict()
                    resp["data"].append(buf)
        else:
            resp = {"data": [], "error": False}

    return Response(resp)


# ToDo requires proper review and rewrite
# Return Task ID's and data that match a hash.
@csrf_exempt
@api_view(["POST"])
def ext_tasks_search(request):
    resp = {}

    if not apiconf.extendedtasksearch.get("enabled"):
        resp = {"error": True, "error_value": "Extended Task Search API is Disabled"}
        return Response(resp)

    return_data = []
    term = request.data.get("option", "")
    value = request.data.get("argument", "")
    search_limit = request.data.get("search_limit", 50)

    if term and value:
        records = False
        if term not in search_term_map and term not in ("malscore", "ttp"):
            resp = {"error": True, "error_value": "Invalid Option. '%s' is not a valid option." % term}
            return Response(resp)

        if term == "tags_tasks":
            value = [int(v.id) for v in db.list_tasks(tags_tasks_like=value, limit=int(search_limit))]
            term = "ids"
        elif term == "options":
            value = [int(v.id) for v in db.list_tasks(options_like=value, limit=search_limit)]
            term = "ids"
        elif term == "ids":
            if all([v.strip().isdigit() for v in value.split(",")]):
                value = [int(v.strip()) for v in filter(None, value.split(","))]
            else:
                return Response({"error": True, "error_value": "Not all values are integers"})
            tmp_value = []
            for task in db.list_tasks(task_ids=value) or []:
                if task.status == "reported":
                    tmp_value.append(task.id)
                else:
                    return_data.append({"analysis": {"status": task.status, "id": task.id}})
            value = tmp_value
            del tmp_value
        try:
            projection = lean_search_filters if request.data.get("lean") else None
            records = perform_search(term, value, user_id=request.user.id, privs=request.user.is_staff, web=False, projection=projection)
        except ValueError:
            if not term:
                resp = {"error": True, "error_value": "No option provided."}
            if not value:
                resp = {"error": True, "error_value": "No argument provided."}
            if not term and not value:
                resp = {"error": True, "error_value": "No option or argument provided."}

        if records:
            for results in records:
                if repconf.mongodb.enabled:
                    return_data.append(results)
                if es_as_db:
                    return_data.append(results["_source"])

            resp = {"error": False, "data": return_data}
        else:
            if not return_data:
                resp = {"error": True, "error_value": "Unable to retrieve records"}
            else:
                resp = {"error": False, "data": return_data}
    else:
        if not term:
            resp = {"error": True, "error_value": "No option provided."}
        if not value:
            resp = {"error": True, "error_value": "No argument provided."}
        if not term and not value:
            resp = {"error": True, "error_value": "No option or argument provided."}

    return Response(resp)


# Return Task ID's and data within a range of Task ID's
@csrf_exempt
@api_view(["GET"])
def tasks_list(request, offset=None, limit=None, window=None):
    if not apiconf.tasklist.get("enabled"):
        resp = {"error": True, "error_value": "Task List API is Disabled"}
        return Response(resp)

    resp = {}
    # Limit checks
    if not limit:
        limit = int(apiconf.tasklist.get("defaultlimit"))
    if int(limit) > int(apiconf.tasklist.get("maxlimit")):
        resp = {"warning": "Task limit exceeds API configured limit."}
        limit = int(apiconf.tasklist.get("maxlimit"))

    completed_after = request.query_params.get("completed_after")
    ids_only = request.query_params.get("ids")
    if completed_after:
        completed_after = datetime.fromtimestamp(int(completed_after))

    if not completed_after and window:
        maxwindow = apiconf.tasklist.get("maxwindow")
        if maxwindow > 0:
            if int(window) > maxwindow:
                resp = {"error": True, "error_value": "The Window You Specified is greater than the configured maximum"}
                return Response(resp)
        completed_after = datetime.now() - timedelta(minutes=int(window))

    status = request.query_params.get("status")
    option = request.query_params.get("option")
    category = request.query_params.get("category")

    if offset:
        offset = int(offset)
    resp["data"] = []
    resp["config"] = "Limit: {0}, Offset: {1}".format(limit, offset)
    resp["buf"] = 0

    tasks = db.list_tasks(
        limit=limit,
        details=True,
        category=category,
        offset=offset,
        completed_after=completed_after,
        status=status,
        options_like=option,
        order_by=Task.completed_on.desc(),
        include_hashes=True,
    )

    if not tasks:
        return Response(resp)

    # Dist.py fetches only ids
    if ids_only:
        resp["data"] = [{"id": task.id} for task in tasks]
    else:
        for row in tasks:
            resp["buf"] += 1
            task = row.to_dict()
            task["guest"] = {}
            if row.guest:
                task["guest"] = row.guest.to_dict()

            task["errors"] = []
            for error in row.errors:
                task["errors"].append(error.message)

            task["sample"] = {}
            if row.sample:
                task["sample"] = row.sample.to_dict()

            if task.get("target"):
                task["target"] = convert_to_printable(task["target"])

            resp["data"].append(task)

    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_view(request, task_id):
    if not apiconf.taskview.get("enabled"):
        resp = {"error": True, "error_value": "Task View API is Disabled"}
        return Response(resp)

    task = db.view_task(task_id, details=True)
    if not task:
        resp = {"error": True, "error_value": "Task not found in database"}
        return Response(resp)

    resp = {"error": False}
    entry = task.to_dict()
    if entry["category"] != "url":
        entry["target"] = entry["target"].rsplit("/", 1)[-1]
    entry["guest"] = {}
    if task.guest:
        entry["guest"] = task.guest.to_dict()

    entry["errors"] = []
    for error in task.errors:
        entry["errors"].append(error.message)

    entry["sample"] = {}
    if task.sample_id:
        sample = db.view_sample(task.sample_id)
        entry["sample"] = sample.to_dict()

    if task.status == TASK_RECOVERED and task.custom:
        m = re.match(r"^Recovery_(?P<taskid>\d+)$", task.custom)
        if m:
            task_id = int(m.group("taskid"))
            task = db.view_task(task_id, details=True)
            resp["error"] = []
            if task:
                entry = task.to_dict()
                if entry["category"] != "url":
                    entry["target"] = entry["target"].rsplit("/", 1)[-1]
                    entry["guest"] = {}
                if task.guest:
                    entry["guest"] = task.guest.to_dict()
                entry["errors"] = []
                for error in task.errors:
                    entry["errors"].append(error.message)
                entry["sample"] = {}
                if task.sample_id:
                    sample = db.view_sample(task.sample_id)
                    entry["sample"] = sample.to_dict()

    if repconf.mongodb.enabled:
        rtmp = mongo_find_one(
            "analysis",
            {"info.id": int(task.id)},
            {
                "info": 1,
                "virustotal_summary": 1,
                "malscore": 1,
                "detections": 1,
                "network.pcap_sha256": 1,
                "mlist_cnt": 1,
                "f_mlist_cnt": 1,
                "target.file.clamav": 1,
                "suri_tls_cnt": 1,
                "suri_alert_cnt": 1,
                "suri_http_cnt": 1,
                "suri_file_cnt": 1,
                "trid": 1,
                "_id": 0,
            },
            sort=[("_id", -1)],
        )

    rtmp = None
    if es_as_db:
        rtmp = es.search(
            index=get_analysis_index(),
            query=get_query_by_info_id(str(task.id)),
            _source=[
                "info",
                "virustotal_summary",
                "malscore",
                "detections",
                "network.pcap_sha256",
                "mlist_cnt",
                "f_mlist_cnt",
                "target.file.clamav",
                "suri_tls_cnt",
                "suri_alert_cnt",
                "suri_http_cnt",
                "suri_file_cnt",
                "trid",
            ],
        )["hits"]["hits"]
        if len(rtmp) > 1:
            rtmp = rtmp[-1]["_source"]
        elif len(rtmp) == 1:
            rtmp = rtmp[0]["_source"]
        else:
            pass

    if rtmp:
        for keyword in (
            "detections",
            "virustotal_summary",
            "mlist_cnt",
            "f_mlist_cnt",
            "suri_tls_cnt",
            "suri_alert_cnt",
            "suri_file_cnt",
            "suri_http_cnt",
            "mlist_cnt",
            "f_mlist_cnt",
            "malscore",
        ):
            if keyword in rtmp:
                entry[keyword] = rtmp[keyword]

        if "info" in rtmp:
            for keyword in ("custom", "package"):
                if rtmp["info"].get(keyword, False):
                    entry[keyword] = rtmp["info"][keyword]

        if "network" in rtmp and "pcap_sha256" in rtmp["network"]:
            entry["pcap_sha256"] = rtmp["network"]["pcap_sha256"]

        if rtmp.get("target", {}).get("file", False):
            for keyword in ("clamav", "trid"):
                if rtmp["info"].get(keyword, False):
                    entry[keyword] = rtmp["info"]["target"][keyword]

        if settings.MOLOCH_ENABLED:
            if settings.MOLOCH_BASE[-1] != "/":
                settings.MOLOCH_BASE += "/"
            entry["moloch_url"] = (
                settings.MOLOCH_BASE
                + "?date=-1&expression=tags"
                + quote("\x3d\x3d\x22%s\x3a%s\x22" % (settings.MOLOCH_NODE, task.id), safe="")
            )

    resp["data"] = entry
    return Response(resp)


def _cfg_bool(val) -> bool:
    """Convert config boolean values safely, handling strings like 'no' and '0'."""
    if isinstance(val, str):
        return val.strip().lower() in ("yes", "true", "on", "1")
    return bool(val)


def _task_vnc_auth_classes(cfg, api_cfg=None):
    effective_api_cfg = apiconf if api_cfg is None else api_cfg
    api_sec = getattr(effective_api_cfg, "api", None)
    token_auth_enabled = _cfg_bool(api_sec.get("token_auth_enabled", False)) if hasattr(api_sec, "get") else False
    oidc_cfg = getattr(cfg, "oauth_oidc", None)
    oidc_enabled = _cfg_bool(oidc_cfg.get("enabled", False)) if hasattr(oidc_cfg, "get") else False
    return [
        cls
        for cls in (
            ApiKeyAuthentication if token_auth_enabled else None,
            None if (token_auth_enabled and oidc_enabled) else SessionAuthentication,
        )
        if cls is not None
    ]


_TASK_VNC_AUTH_CLASSES = _task_vnc_auth_classes(web_conf, apiconf)


@csrf_exempt
@api_view(["GET"])
@authentication_classes(_TASK_VNC_AUTH_CLASSES)
def tasks_vnc(request, task_id):
    """Return active VNC connection details (including ephemeral per-task password) for a running task."""
    vnc_conf = getattr(apiconf, "taskvnc", None)
    if not (vnc_conf and _cfg_bool(vnc_conf.get("enabled", False))):
        return Response({"error": True, "error_value": "Task VNC API is Disabled"}, status=403)

    if _cfg_bool(vnc_conf.get("auth_only", True)) and not getattr(request.user, "is_authenticated", False):
        return Response({"error": True, "error_value": "Authentication required"}, status=401)

    task = db.view_task(int(task_id), details=True)
    if not task or task.status != TASK_RUNNING:
        return Response({"error": True, "error_value": "Running task not found"}, status=404)

    # Enforce owner or staff/superuser authorization on authenticated callers whenever
    # TenancyMiddleware did not actively enforce tenant/owner scoping (e.g. middleware
    # inactive, or loaded only for [object_storage] with [multitenancy] and [web_auth] off).
    viewer = getattr(request, "viewer", None)
    tenancy_scoped = False
    if viewer is not None:
        from lib.tenancy.policy import multitenancy_config

        tenancy_scoped = bool(multitenancy_config().enabled) or not getattr(viewer, "see_all", False)
    if not tenancy_scoped and getattr(request.user, "is_authenticated", False):
        is_admin = bool(getattr(request.user, "is_superuser", False) or getattr(request.user, "is_staff", False))
        user_id = getattr(request.user, "id", None)
        if not is_admin and (user_id is None or getattr(task, "user_id", None) != user_id):
            return Response({"error": True, "error_value": "Running task not found"}, status=404)

    from lib.tenancy.storage.guac import local_vnc_port, worker_ip_for_task, worker_vnc_details_for_task

    worker_ip = None
    with suppress(Exception):
        worker_ip = worker_ip_for_task(task.id)

    vm_label = ""
    vnc_port = None
    vnc_password = None
    if worker_ip:
        w_machine, vnc_port, vnc_password = worker_vnc_details_for_task(task.id)
        vm_label = str(w_machine or "")
    else:
        guest = getattr(task, "guest", None)
        guest_label = getattr(guest, "label", None) if guest is not None else None
        vm_label = str(guest_label or "")
        if vm_label:
            with suppress(Exception):
                vnc_port = local_vnc_port(vm_label, retries=1)
        if vnc_port is None:
            opts = get_options(getattr(task, "options", "") or "")
            raw_port = opts.get("vnc_port")
            if raw_port is not None:
                with suppress(TypeError, ValueError):
                    parsed_port = int(raw_port)
                    if parsed_port > 0:
                        vnc_port = parsed_port
        task_attrs = getattr(task, "attributes", None)
        if isinstance(task_attrs, dict):
            raw_pwd = task_attrs.get("vnc_password")
            if isinstance(raw_pwd, str) and raw_pwd:
                vnc_password = raw_pwd

    data = {
        "task_id": int(task.id),
        "machine": vm_label,
        "vnc_port": vnc_port,
    }
    if vnc_password:
        data["vnc_password"] = vnc_password

    resp = Response({"error": False, "data": data})
    resp["Cache-Control"] = "no-store"
    return resp


@csrf_exempt
@api_view(["GET"])
def tasks_reschedule(request, task_id):
    if not apiconf.taskresched.get("enabled"):
        resp = {"error": True, "error_value": "Task Reschedule API is Disabled"}
        return Response(resp)

    if not db.view_task(task_id):
        resp = {"error": True, "error_value": "Task ID does not exist in the database"}
        return Response(resp)

    resp = {}
    new_task_id = db.reschedule(task_id)
    if new_task_id:
        resp["error"] = []
        resp["data"] = {}
        resp["data"]["new_task_id"] = new_task_id
        resp["data"]["message"] = "Task ID {0} has been rescheduled".format(task_id)
    else:
        resp = {
            "error": True,
            "error_value": "An error occurred while trying to reschedule Task ID {0}".format(task_id),
        }

    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_reprocess(request, task_id):
    resp = {}
    if not apiconf.taskreprocess.get("enabled"):
        resp["error"] = True
        resp["error_value"] = "Task Reprocess API is Disabled"
        return Response(resp)

    error, msg, task_status = db.tasks_reprocess(task_id)
    if error:
        return Response({"error": True, "error_value": msg})

    return Response({"error": error, "data": f"Task ID {task_id} with status {task_status} marked for reprocessing"})


@csrf_exempt
@api_view(["GET"])
def tasks_delete(request, task_id, status=False):
    """
    task_id: int or string if many
    example: 1 or 1,2,3,4 or 1-4

    """
    if not (apiconf.taskdelete.get("enabled") or request.user.is_staff):
        resp = {"error": True, "error_value": "Task Deletion API is Disabled"}
        return Response(resp)

    if isinstance(task_id, int):
        task_id = [task_id]
    elif "-" in task_id:
        start, end = map(force_int, task_id.split("-"))
        if start > end:
            resp = {"error": True, "error_value": "Start Task ID is bigger than End Task ID"}
            return Response(resp)
        else:
            task_id = list(range(start, end + 1))
    else:
        task_id = [force_int(task.strip()) for task in task_id.split(",")]

    resp = {}
    s_deleted = []
    f_deleted = []
    for task in task_id:
        check = validate_task(task, status)
        if check["error"]:
            f_deleted.append(str(task))
            continue

        if db.delete_task(task):
            delete_folder(os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task))
            if web_conf.web_reporting.get("enabled", True):
                mongo_delete_data(task)

            s_deleted.append(str(task))
        else:
            f_deleted.append(str(task))

    if s_deleted:
        resp["data"] = "Task(s) ID(s) {0} has been deleted".format(",".join(s_deleted))

    if f_deleted:
        resp["error"] = True
        resp["failed"] = "Task(s) ID(s) {0} failed to remove".format(",".join(f_deleted))

    return Response(resp)


# Re-enable session-cookie auth so the in-browser "End Session" button works
# under SSO deployments where the global DRF chain is API-key-only.
@csrf_exempt
@api_view(["GET", "POST"])
def tasks_status(request, task_id: int | str):
    if not apiconf.taskstatus.get("enabled"):
        resp = {"error": True, "error_value": "Task status API is disabled"}
        return Response(resp)

    resp = {}
    try:
        task = db.view_task(task_id, details=True)
    except TypeError:
        task = db.view_task(task_id)
    if not task:
        resp = {"error": True, "error_value": "Task does not exist"}
        return Response(resp)
    if request.method == "GET":
        status = task.to_dict()["status"]
        resp = {"error": False, "data": status, "has_errors": bool(getattr(task, "errors", None))}
    elif request.method == "POST":
        requested_status = request.data.get("status", "")
        if requested_status == "stop":
            if not apiconf.user_stop.enabled:
                return Response({"error": True, "error_value": "Task stop API is disabled"})
            resp = stop_analysis_task(task_id, mode="stop")
        elif requested_status == "finish":
            if not apiconf.user_stop.enabled:
                return Response({"error": True, "error_value": "Task stop API is disabled"})
            guest = getattr(task, "guest", None)
            if task.status != TASK_RUNNING or guest is None or not getattr(guest, "name", None):
                resp = {"error": True, "error_value": "Task is not running"}
                return Response(resp)
            machine = db.view_machine(guest.name)
            if machine and machine.status == "running":
                try:
                    guest_env = requests.get(f"http://{machine.ip}:8000/environ").json()
                    complete_folder = hashlib.md5(f"cape-{task_id}".encode()).hexdigest()
                    if machine.platform == "windows":
                        dest_folder = f"{guest_env['environ']['TMP']}\\{complete_folder}"
                    elif machine.platform == "linux":
                        dest_folder = f"{guest_env['environ'].get('TMP', '/tmp')}/{complete_folder}"
                    elif machine.platform == "android":
                        dest_folder = f"{guest_env['environ'].get('TMPDIR', '/data/local/tmp')}/{complete_folder}"
                    r = requests.post(f"http://{machine.ip}:8000/mkdir", data={"dirpath": dest_folder})
                    resp = {"error": r.status_code != 200, "data": r.text}
                except requests.exceptions.ConnectionError as e:
                    log.error(e)
                    resp = {"error": True, "error_value": str(e)}
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_report(request, task_id, report_format="json", make_zip=False):
    if not apiconf.taskreport.get("enabled"):
        resp = {"error": True, "error_value": "Task Report API is Disabled"}
        return Response(resp)

    allow_dl = False
    if hasattr(request.user, "userprofile") and request.user.userprofile.reports:
        allow_dl = True
    # check if allowed to download to all + if no if user has permissions
    if not settings.ALLOW_DL_REPORTS_TO_ALL and allow_dl is False:
        return render(
            request,
            "error.html",
            {"error": "You don't have permissions to download reports. Ask admin to enable it for you in user profile."},
        )

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    resp = {}

    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "reports")
    if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found {os.path.basename(srcdir)}"})

    # Report validity check
    if path_exists(srcdir) and len(os.listdir(srcdir)) == 0:
        resp = {"error": True, "error_value": "No reports created for task %s" % task_id}

    formats = {
        "protobuf": "report.protobuf",
        "json": "report.json",
        "html": "report.html",
        "htmlsummary": "summary-report.html",
        "pdf": "report.pdf",
        "maec": "report.maec-4.1.xml",
        "maec5": "report.maec-5.0.json",
        "metadata": "report.metadata.xml",
        "litereport": "lite.json",
        "parti": "report.parti",
    }

    report_formats = {
        # Use the 'all' option if you want all generated files except for memory.dmp and derived pcaps
        "all": {
            "type": "-",
            "files": [
                "memory.dmp",
                "dump.pcapng",
                "dump_decrypted.pcap",
                "dump_mixed.pcap",
                "dump_mixed_sorted.pcap",
                "dump_sorted.pcap",
            ],
        },
        # Use the 'dropped' option if you want all dropped files found in the /files directory
        "dropped": {"type": "+", "files": ["files"]},
        # Use the 'dist' option if you want all generated files except for binary, dump_sorted.pcap, memory.dmp, and
        # those found in the /logs directory
        "dist": {"type": "-", "files": ["binary", "dump_sorted.pcap", "memory.dmp", "logs"]},
        #  Use the 'lite' option if you want the generated files files.json, dump.pcap, and those found
        # in the /CAPE, /files, /procdump, /macros and /shots directories
        "lite": {
            "type": "+",
            "files": [
                "files.json",
                "CAPE",
                "files",
                "procdump",
                "macros",
                "shots",
                "dump.pcap",
                "selfextracted",
                "evtx",
                "tlsdump",
            ],
        },
    }

    if report_format.lower() in formats:
        report_path = os.path.join(srcdir, formats[report_format.lower()])
        if not os.path.normpath(report_path).startswith(ANALYSIS_BASE_PATH):
            return render(request, "error.html", {"error": f"File not found {os.path.basename(report_path)}"})
        if path_exists(report_path):
            if report_format in ("litereport", "json", "maec5"):
                content = "application/json; charset=UTF-8"
                ext = "json"
            elif report_format.startswith("html"):
                content = "text/html"
                ext = "html"
            elif report_format in ("maec", "metadata"):
                content = "text/xml"
                ext = "xml"
            elif report_format == "pdf":
                content = "application/pdf"
                ext = "pdf"
            elif report_format == "protobuf":
                content = "application/octet-stream"
                ext = "protobuf"
            elif report_format == "parti":
                ext = "parti"
                content = "application/zip"
            fname = "%s_report.%s" % (task_id, ext)

            if make_zip:
                if os.path.exists(report_path + ".zip"):
                    report_path += ".zip"
                    resp = StreamingHttpResponse(
                        FileWrapper(open(report_path, "rb"), 8096), content_type="application/zip"
                    )
                    resp["Content-Length"] = os.path.getsize(report_path)
                    resp["Content-Disposition"] = "attachment; filename=" + fname
                else:
                    mem_zip = create_zip(files=report_path)
                    if mem_zip is False:
                        resp = {"error": True, "error_value": "Can't create zip archive for report file"}
                        return Response(resp)

                    resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
                    resp["Content-Length"] = len(mem_zip.getvalue())
                    resp["Content-Disposition"] = f"attachment; filename={report_format}.zip"
            else:
                resp = StreamingHttpResponse(
                    FileWrapper(open(report_path, "rb"), 8096), content_type=content or "application/octet-stream;"
                )
                resp["Content-Length"] = os.path.getsize(report_path)
                resp["Content-Disposition"] = "attachment; filename=" + fname

            return resp

        else:
            resp = {"error": True, "error_value": "Reports directory does not exist"}
            return Response(resp)

    elif report_format.lower() in report_formats:
        if report_format.lower() == "all":
            if not apiconf.taskreport.get("all"):
                resp = {"error": True, "error_value": "Downloading all reports in one call is disabled"}
                return Response(resp)

        report_files = report_formats[report_format.lower()]
        srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(task_id))
        if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH) and path_exists(srcdir):
            return render(request, "error.html", {"error": f"File not found {os.path.basename(srcdir)}"})

        mem_zip = BytesIO()
        with zipfile.ZipFile(mem_zip, "a", zipfile.ZIP_DEFLATED, False) as zf:
            for filedir in os.listdir(srcdir):
                try:
                    filepath = os.path.join(srcdir, filedir)
                    if report_files["type"] == "-" and filedir not in report_files["files"]:
                        if os.path.isdir(filepath):
                            for subfile in os.listdir(filepath):
                                zf.write(os.path.join(filepath, subfile), os.path.join(filedir, subfile))
                        else:
                            zf.write(filepath, filedir)
                    if report_files["type"] == "+" and filedir in report_files["files"]:
                        if os.path.isdir(filepath):
                            for subfile in os.listdir(filepath):
                                zf.write(os.path.join(filepath, subfile), os.path.join(filedir, subfile))
                        else:
                            zf.write(filepath, filedir)
                except Exception as e:
                    log.exception(e)

            # exception for lite report that is under reports/lite.json
            if report_format.lower() == "lite":
                lite_report_path = os.path.join(srcdir, "reports", "lite.json")
                if path_exists(lite_report_path):
                    zf.write(lite_report_path, "reports/lite.json")
                else:
                    log.warning("Lite report does not exist. Did you enable 'litereport' in reporting.conf?")

        mem_zip.seek(0)
        resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
        resp["Content-Length"] = len(mem_zip.getvalue())
        resp["Content-Disposition"] = f"attachment; filename={report_format.lower()}.zip"
        return resp

    else:
        resp = {"error": True, "error_value": "Invalid report format specified"}
        return Response(resp)


_BULK_REPORT_FORMATS = {
    "protobuf": ("report.protobuf", "protobuf"),
    "json": ("report.json", "json"),
    "html": ("report.html", "html"),
    "htmlsummary": ("summary-report.html", "html"),
    "pdf": ("report.pdf", "pdf"),
    "maec": ("report.maec-4.1.xml", "xml"),
    "maec5": ("report.maec-5.0.json", "json"),
    "metadata": ("report.metadata.xml", "xml"),
    "litereport": ("lite.json", "json"),
    "parti": ("report.parti", "parti"),
}


def _parse_bulk_task_ids(raw_task_ids: str = "", start_id: str = "", end_id: str = "", max_reports: int = 3):
    """Parse task ID ranges/lists and enforce max_reports limit."""
    spec = (raw_task_ids or "").strip()
    if not spec and start_id and end_id:
        spec = f"{start_id.strip()}-{end_id.strip()}"
    elif not spec and start_id:
        spec = start_id.strip()

    if not spec:
        return None, "No Task IDs or range specified"

    task_ids = []
    seen = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-", 1)
            start = force_int(pieces[0].strip())
            end = force_int(pieces[1].strip())
            if start <= 0 or end <= 0:
                return None, "Invalid Task ID range specified"
            if start > end:
                return None, "Start Task ID is bigger than End Task ID"
            if (end - start + 1) + len(task_ids) > max_reports:
                return None, f"Requested range exceeds maximum of {max_reports} reports"
            for tid in range(start, end + 1):
                if tid not in seen:
                    seen.add(tid)
                    task_ids.append(tid)
        else:
            tid = force_int(part)
            if tid <= 0:
                return None, "Invalid Task ID specified"
            if tid not in seen:
                if len(task_ids) + 1 > max_reports:
                    return None, f"Requested range exceeds maximum of {max_reports} reports"
                seen.add(tid)
                task_ids.append(tid)

    if not task_ids:
        return None, "No valid Task IDs specified"
    return task_ids, None


_BULK_REPORTS_AUTH_CLASSES = [
    c
    for c in (
        ApiKeyAuthentication if _cfg_bool(apiconf.api.get("token_auth_enabled")) else None,
        SessionAuthentication,
    )
    if c is not None
]


@csrf_exempt
@api_view(["GET"])
@authentication_classes(_BULK_REPORTS_AUTH_CLASSES)
def tasks_reports_bulk(request, task_ids=None, report_format="json"):
    """Bulk download analysis reports as a ZIP archive with files named by sample SHA256."""
    if not _cfg_bool(apiconf.taskreport.get("enabled")) or not _cfg_bool(apiconf.taskreport.get("bulk_download")):
        return Response({"error": True, "error_value": "Bulk Report Download API is Disabled"})

    allow_dl = False
    if hasattr(request.user, "userprofile") and request.user.userprofile.reports:
        allow_dl = True
    if not settings.ALLOW_DL_REPORTS_TO_ALL and allow_dl is False:
        return render(
            request,
            "error.html",
            {"error": "You don't have permissions to download reports. Ask admin to enable it for you in user profile."},
        )

    fmt = (request.GET.get("report_format") or report_format or "json").strip().lower()
    if fmt not in _BULK_REPORT_FORMATS:
        return Response({"error": True, "error_value": "Invalid report format specified"})

    report_filename, ext = _BULK_REPORT_FORMATS[fmt]
    package_filter = (request.GET.get("package") or "").strip().lower()
    raw_max = apiconf.taskreport.get("bulk_max_reports", 3)
    max_reports = force_int(raw_max) if raw_max is not None else 3
    if max_reports <= 0:
        max_reports = 3

    parsed_ids, err = _parse_bulk_task_ids(
        raw_task_ids=task_ids or request.GET.get("task_ids", ""),
        start_id=request.GET.get("start_id", ""),
        end_id=request.GET.get("end_id", ""),
        max_reports=max_reports,
    )
    if err:
        return Response({"error": True, "error_value": err})

    matched_entries = []
    used_arcnames = set()
    for tid in parsed_ids:
        check = validate_task(tid)
        if check.get("error"):
            continue
        if str(check.get("tlp", "")).lower() == "red":
            continue

        task = db.view_task(tid, details=True)
        if not task:
            continue
        if package_filter and (getattr(task, "package", "") or "").lower() != package_filter:
            continue

        effective_tid = check.get("rtid") or tid
        report_path = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(effective_tid), "reports", report_filename)
        if not os.path.normpath(report_path).startswith(ANALYSIS_BASE_PATH) or not path_exists(report_path):
            continue

        sha256 = ""
        sample = getattr(task, "sample", None)
        if sample is not None and getattr(sample, "sha256", None):
            sha256 = sample.sha256
        elif getattr(task, "target", "") and path_exists(task.target):
            with suppress(Exception):
                from lib.cuckoo.common.objects import File as CuckooFile

                sha256 = CuckooFile(task.target).get_sha256()

        base_stem = sha256 if sha256 else f"{tid}_report"
        arcname = f"{base_stem}.{ext}"
        if arcname in used_arcnames:
            arcname = f"{base_stem}_{tid}.{ext}"
        used_arcnames.add(arcname)
        matched_entries.append((report_path, arcname))

    if not matched_entries:
        return Response({"error": True, "error_value": "No matching reports found for the specified criteria"})

    mem_zip = BytesIO()
    with zipfile.ZipFile(mem_zip, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as zf:
        for report_path, arcname in matched_entries:
            zf.write(report_path, arcname)

    archive_size = mem_zip.tell()
    mem_zip.seek(0)
    resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
    resp["Content-Length"] = archive_size
    resp["Content-Disposition"] = f"attachment; filename=reports_{fmt}.zip"
    return resp



@csrf_exempt
@api_view(["GET"])
def tasks_iocs(request, task_id, detail=None):
    if not apiconf.taskiocs.get("enabled"):
        resp = {"error": True, "error_value": "IOC download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    buf = {}
    if repconf.mongodb.get("enabled") and not buf:
        buf = mongo_find_one("analysis", {"info.id": int(task_id)}, {"behavior.calls": 0})
    if es_as_db and not buf:
        tmp = es.search(index=get_analysis_index(), query=get_query_by_info_id(task_id))["hits"]["hits"]
        if tmp:
            buf = tmp[-1]["_source"]
        else:
            buf = None
    if buf is None:
        resp = {"error": True, "error_value": "Sample not found in database"}
        return Response(resp)
    if repconf.jsondump.get("enabled") and not buf:
        jfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "reports", "report.json")
        if os.path.normpath(jfile).startswith(ANALYSIS_BASE_PATH):
            with open(jfile, "r") as jdata:
                buf = json.load(jdata)
    if not buf:
        resp = {"error": True, "error_value": "Unable to retrieve report to parse for IOCs"}
        return Response(resp)

    data = {}
    if "tr_extractor" in buf:
        data["tr_extractor"] = buf["tr_extractor"]
    if "certs" in buf:
        data["certs"] = buf["certs"]
    data["detections"] = buf.get("detections")
    data["malscore"] = buf["malscore"]
    data["info"] = buf["info"]
    del data["info"]["custom"]
    # The machines key won't exist in cases where an x64 binary is submitted
    # when there are no x64 machines.
    if data.get("info", {}).get("machine", {}) and isinstance(data["info"]["machine"], dict):
        del data["info"]["machine"]["manager"]
        del data["info"]["machine"]["label"]
        del data["info"]["machine"]["id"]
    data["signatures"] = []
    """
    # Grab sigs
    for sig in buf["signatures"]:
        del sig["alert"]
        data["signatures"].append(sig)
    """
    # Grab target file info
    if "target" in list(buf.keys()):
        data["target"] = buf["target"]
        if data["target"].get("category") == "file" and isinstance(data["target"].get("file"), dict):
            data["target"]["file"].pop("path", None)
            data["target"]["file"].pop("guest_paths", None)

    data["network"] = {}
    if "network" in list(buf.keys()) and buf["network"]:
        data["network"]["traffic"] = {}
        for netitem in ("tcp", "udp", "irc", "http", "dns", "smtp", "hosts", "domains"):
            if netitem in buf["network"]:
                data["network"]["traffic"][netitem + "_count"] = len(buf["network"][netitem])
            else:
                data["network"]["traffic"][netitem + "_count"] = 0
        data["network"]["traffic"]["http"] = buf["network"]["http"]
        data["network"]["hosts"] = buf["network"]["hosts"]
        data["network"]["domains"] = buf["network"]["domains"]
    data["network"]["ids"] = {}
    if "suricata" in list(buf.keys()) and isinstance(buf["suricata"], dict):
        data["network"]["ids"]["totalalerts"] = len(buf["suricata"]["alerts"])
        data["network"]["ids"]["alerts"] = buf["suricata"]["alerts"]
        data["network"]["ids"]["http"] = buf["suricata"]["http"]
        data["network"]["ids"]["totalfiles"] = len(buf["suricata"]["files"])
        data["network"]["ids"]["files"] = []
        for surifile in buf["suricata"]["files"]:
            if "file_info" in list(surifile.keys()):
                tmpfile = surifile
                tmpfile["sha1"] = surifile["file_info"]["sha1"]
                tmpfile["md5"] = surifile["file_info"]["md5"]
                tmpfile["sha256"] = surifile["file_info"]["sha256"]
                tmpfile["sha512"] = surifile["file_info"]["sha512"]
                del tmpfile["file_info"]
                data["network"]["ids"]["files"].append(tmpfile)

    data["static"] = {}
    if "static" in list(buf.keys()):
        pe = {}
        pdf = {}
        office = {}
        if buf["static"].get("peid_signatures"):
            pe["peid_signatures"] = buf["static"]["peid_signatures"]
        if buf["static"].get("pe_timestamp"):
            pe["pe_timestamp"] = buf["static"]["pe_timestamp"]
        if buf["static"].get("pe_imphash"):
            pe["pe_imphash"] = buf["static"]["pe_imphash"]
        if buf["static"].get("pe_icon_hash"):
            pe["pe_icon_hash"] = buf["static"]["pe_icon_hash"]
        if buf["static"].get("pe_icon_fuzzy"):
            pe["pe_icon_fuzzy"] = buf["static"]["pe_icon_fuzzy"]
        if buf["static"].get("Objects"):
            pdf["objects"] = len(buf["static"]["Objects"])
        if buf["static"].get("Info"):
            if "PDF Header" in list(buf["static"]["Info"].keys()):
                pdf["header"] = buf["static"]["Info"]["PDF Header"]
        if "Streams" in buf["static"]:
            if "/Page" in list(buf["static"]["Streams"].keys()):
                pdf["pages"] = buf["static"]["Streams"]["/Page"]
        if buf["static"].get("Macro"):
            if "Analysis" in buf["static"]["Macro"]:
                office["signatures"] = {}
                for item in buf["static"]["Macro"]["Analysis"]:
                    office["signatures"][item] = []
                    for indicator, desc in buf["static"]["Macro"]["Analysis"][item]:
                        office["signatures"][item].append((indicator, desc))
            if "Code" in buf["static"]["Macro"]:
                office["macros"] = len(buf["static"]["Macro"]["Code"])
        data["static"]["pe"] = pe
        data["static"]["pdf"] = pdf
        data["static"]["office"] = office

    data["files"] = {}
    data["files"]["modified"] = []
    data["files"]["deleted"] = []
    data["registry"] = {}
    data["registry"]["modified"] = []
    data["registry"]["deleted"] = []
    data["mutexes"] = []
    data["executed_commands"] = []
    data["dropped"] = []

    if "behavior" in buf and "summary" in buf["behavior"]:
        if "write_files" in buf["behavior"]["summary"]:
            data["files"]["modified"] = buf["behavior"]["summary"]["write_files"]
        if "delete_files" in buf["behavior"]["summary"]:
            data["files"]["deleted"] = buf["behavior"]["summary"]["delete_files"]
        if "write_keys" in buf["behavior"]["summary"]:
            data["registry"]["modified"] = buf["behavior"]["summary"]["write_keys"]
        if "delete_keys" in buf["behavior"]["summary"]:
            data["registry"]["deleted"] = buf["behavior"]["summary"]["delete_keys"]
        if "mutexes" in buf["behavior"]["summary"]:
            data["mutexes"] = buf["behavior"]["summary"]["mutexes"]
        if "executed_commands" in buf["behavior"]["summary"]:
            data["executed_commands"] = buf["behavior"]["summary"]["executed_commands"]

    data["process_tree"] = {}
    if "behavior" in buf and "processtree" in buf["behavior"] and len(buf["behavior"]["processtree"]) > 0:
        data["process_tree"] = {
            "pid": buf["behavior"]["processtree"][0]["pid"],
            "name": buf["behavior"]["processtree"][0]["name"],
            "spawned_processes": [
                createProcessTreeNode(child_process) for child_process in buf["behavior"]["processtree"][0]["children"]
            ],
        }
    if "dropped" in buf:
        for entry in buf["dropped"]:
            tmpdict = {}
            if entry.get("clamav", False):
                tmpdict["clamav"] = entry["clamav"]
            if entry.get("sha256"):
                tmpdict["sha256"] = entry["sha256"]
            if entry.get("md5"):
                tmpdict["md5"] = entry["md5"]
            if entry.get("yara"):
                tmpdict["yara"] = entry["yara"]
            if entry.get("trid"):
                tmpdict["trid"] = entry["trid"]
            if entry.get("type"):
                tmpdict["type"] = entry["type"]
            if entry.get("guest_paths"):
                tmpdict["guest_paths"] = entry["guest_paths"]
            data["dropped"].append(tmpdict)

    if not detail:
        resp = {"error": False, "data": data}
        return Response(resp)

    if "static" in buf:
        if buf["static"].get("pe_versioninfo"):
            data["static"]["pe"]["pe_versioninfo"] = buf["static"]["pe_versioninfo"]

    if "behavior" in buf and "summary" in buf["behavior"]:
        if "read_files" in buf["behavior"]["summary"]:
            data["files"]["read"] = buf["behavior"]["summary"]["read_files"]
        if "read_keys" in buf["behavior"]["summary"]:
            data["registry"]["read"] = buf["behavior"]["summary"]["read_keys"]
        if "resolved_apis" in buf["behavior"]["summary"]:
            data["resolved_apis"] = buf["behavior"]["summary"]["resolved_apis"]

    if buf["network"] and "http" in buf["network"]:
        data["network"]["http"] = {}
        for req in buf["network"]["http"]:
            if "host" in req:
                data["network"]["http"]["host"] = req["host"]
            else:
                data["network"]["http"]["host"] = ""
            if "data" in req and "\r\n" in req["data"]:
                data["network"]["http"]["data"] = req["data"].split("\r\n", 1)[0]
            else:
                data["network"]["http"]["data"] = ""
            if "method" in req:
                data["network"]["http"]["method"] = req["method"]
            else:
                data["network"]["http"]["method"] = ""
                if "user-agent" in req:
                    data["network"]["http"]["ua"] = req["user-agent"]
                else:
                    data["network"]["http"]["ua"] = ""

    if "strings" in list(buf.keys()):
        data["strings"] = buf["strings"]
    else:
        data["strings"] = ["No Strings"]

    if "trid" in list(buf.keys()):
        data["trid"] = buf["trid"]
    else:
        data["trid"] = ["None matched"]
    resp = {"error": False, "data": data}
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_screenshot(request, task_id, screenshot="all"):
    if not apiconf.taskscreenshot.get("enabled"):
        resp = {"error": True, "error_value": "Screenshot download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "shots")
    if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(srcdir)}"})

    if len(os.listdir(srcdir)) == 0:
        resp = {"error": True, "error_value": "No screenshots created for task %s" % task_id}
        return Response(resp)

    if screenshot == "all":
        mem_zip = create_zip(folder=srcdir)
        if mem_zip is False:
            resp = {"error": True, "error_value": "Can't create zip archive for report file"}
            return Response(resp)

        resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
        resp["Content-Length"] = len(mem_zip.getvalue())
        resp["Content-Disposition"] = f"attachment; filename={task_id}_screenshots.zip"
        return resp

    else:
        for ext, ct in ((".jpg", "image/jpeg"), (".png", "image/png")):
            shot = srcdir + "/" + screenshot.zfill(4) + ext
            if path_exists(shot):
                fname = f"{task_id}_{os.path.basename(shot)}"
                resp = StreamingHttpResponse(FileWrapper(open(shot, "rb"), 8096), content_type=ct)
                resp["Content-Length"] = os.path.getsize(shot)
                resp["Content-Disposition"] = f"attachment; filename={fname}"
                return resp

        else:
            resp = {"error": True, "error_value": "Screenshot does not exist"}
            return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_pcap(request, task_id):
    if not apiconf.taskpcap.get("enabled"):
        resp = {"error": True, "error_value": "PCAP download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    srcfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "dump.pcap")
    if not os.path.normpath(srcfile).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(srcfile)}"})
    if path_exists(srcfile):
        fname = "%s_dump.pcap" % task_id
        resp = StreamingHttpResponse(FileWrapper(open(srcfile, "rb"), 8096), content_type="application/vnd.tcpdump.pcap")
        resp["Content-Length"] = os.path.getsize(srcfile)
        resp["Content-Disposition"] = "attachment; filename=" + fname
        return resp

    else:
        resp = {"error": True, "error_value": "PCAP does not exist"}
        return Response(resp)


def _resolve_task_id(task_id, enabled_key, check_tlp=True):
    """Shared preamble for artifact-download endpoints.

    Returns ((task_id, None)) on success or ((None, Response(error))) on failure.
    `enabled_key` names the apiconf section that gates the endpoint; callers
    that want to share a gate (e.g. all pcap variants under [taskpcap]) reuse
    the same key. TLP:RED checks are skipped only for endpoints that need
    to serve regardless (none at present)."""
    section = getattr(apiconf, enabled_key, None)
    if section is not None and not section.get("enabled"):
        return None, Response({"error": True, "error_value": "%s download API is disabled" % enabled_key})
    check = validate_task(task_id)
    if check["error"]:
        return None, Response(check)
    if check_tlp and (check.get("tlp") or "").lower() == "red":
        return None, Response({"error": True, "error_value": "Task has a TLP of RED"})
    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid
    return task_id, None


def _serve_analysis_file(task_id, rel_path, download_name, content_type="application/octet-stream"):
    """Stream `<analysis>/<rel_path>` back as an attachment. Returns a Response
    object (either a StreamingHttpResponse for success, or a JSON error)."""
    srcfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, rel_path)
    if not os.path.normpath(srcfile).startswith(ANALYSIS_BASE_PATH):
        return Response({"error": True, "error_value": "Invalid path"})
    if not path_exists(srcfile) or os.path.getsize(srcfile) == 0:
        return Response({"error": True, "error_value": f"{os.path.basename(rel_path)} does not exist"})
    resp = StreamingHttpResponse(FileWrapper(open(srcfile, "rb"), 8192), content_type=content_type)
    resp["Content-Length"] = os.path.getsize(srcfile)
    resp["Content-Disposition"] = f"attachment; filename={task_id}_{download_name}"
    return resp


def _zip_paths(task_id, pairs, download_name):
    """Zip (archive_name, absolute_path) pairs into a disk-backed temporary archive and
    return it as a StreamingHttpResponse. Missing / empty sources are skipped."""
    buf = tempfile.NamedTemporaryFile(delete=True)
    written = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, p in pairs:
            if path_exists(p) and os.path.getsize(p) > 0:
                zf.write(p, arcname)
                written += 1
    if not written:
        buf.close()
        return Response({"error": True, "error_value": "No artifacts available for this task"})
    buf.seek(0, os.SEEK_END)
    size = buf.tell()
    buf.seek(0)
    resp = StreamingHttpResponse(FileWrapper(buf, 8192), content_type="application/zip")
    resp["Content-Length"] = size
    resp["Content-Disposition"] = f"attachment; filename={task_id}_{download_name}"
    return resp


def _serve_folder_zip(task_id, rel_folder, download_name, empty_msg=None):
    """Encrypt-zip an entire directory under the analysis dir and stream it.
    Uses `create_zip` (password = ZIP_PWD) for parity with tasks_dropped /
    tasks_payloadfiles. Returns a Response with a JSON error if the folder
    doesn't exist or is empty."""
    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, rel_folder)
    if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
        return Response({"error": True, "error_value": "Invalid path"})
    if not path_exists(srcdir) or not os.listdir(srcdir):
        return Response({"error": True, "error_value": empty_msg or f"No {rel_folder} artifacts for task {task_id}"})
    mem_zip = create_zip(folder=srcdir, encrypted=True, temp_file=True)
    if mem_zip is False:
        return Response({"error": True, "error_value": "Can't create zip archive"})
    mem_zip.seek(0, os.SEEK_END)
    size = mem_zip.tell()
    mem_zip.seek(0)
    resp = StreamingHttpResponse(FileWrapper(mem_zip, 8192), content_type="application/zip")
    resp["Content-Length"] = size
    resp["Content-Disposition"] = f"attachment; filename={task_id}_{download_name}"
    return resp


@csrf_exempt
@api_view(["GET"])
def tasks_tlspcap(request, task_id):
    """Back-compat endpoint: originally served PolarProxy's tls.pcap. We've
    since moved to SSLproxy + GoGoRoboCap which produces dump_decrypted.pcap;
    prefer that, but fall back to the legacy path for old analyses."""
    task_id, err = _resolve_task_id(task_id, "tasktlspcap", check_tlp=False)
    if err:
        return err

    decrypted = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "dump_decrypted.pcap")
    legacy = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "polarproxy", "tls.pcap")
    for srcfile, fname in ((decrypted, "dump_decrypted.pcap"), (legacy, "tls.pcap")):
        if not os.path.normpath(srcfile).startswith(ANALYSIS_BASE_PATH):
            continue
        if path_exists(srcfile) and os.path.getsize(srcfile) > 0:
            resp = StreamingHttpResponse(
                FileWrapper(open(srcfile, "rb"), 8096), content_type="application/vnd.tcpdump.pcap"
            )
            resp["Content-Length"] = os.path.getsize(srcfile)
            resp["Content-Disposition"] = f"attachment; filename={task_id}_{fname}"
            return resp
    return Response({"error": True, "error_value": "TLS PCAP does not exist"})


# Variant tables used by the consolidated dispatcher endpoints. Each handler
# validates <variant> against a whitelist before touching the filesystem so
# the URL parameter can't be used to probe paths outside the analysis dir.

_PCAP_VARIANTS = {
    "decrypted": ("dump_decrypted.pcap", "dump_decrypted.pcap"),
    "mixed": ("dump_mixed.pcap", "dump_mixed.pcap"),
    "sslproxy": (os.path.join("sslproxy", "sslproxy.pcap"), "sslproxy.pcap"),
}

_KEY_SOURCES = {
    "tls": (os.path.join("tlsdump", "tlsdump.log"), "tlsdump.log"),
    "ssl": (os.path.join("aux", "sslkeylogfile", "sslkeys.log"), "sslkeys.log"),
    "master": (os.path.join("sslproxy", "master_keys.log"), "master_keys.log"),
}

_ETW_JSON_SOURCES = {
    "dns": (os.path.join("aux", "dns_etw.json"), "dns_etw.json"),
    "network": (os.path.join("aux", "network_etw.json"), "network_etw.json"),
    "wmi": (os.path.join("aux", "wmi_etw.json"), "wmi_etw.json"),
}

_BULKZIP_FOLDERS = {"logs", "network", "memory", "selfextracted"}


def _pcapng_response(task_id):
    """On-the-fly PCAPNG with TLS keylog records embedded. Output goes to
    a per-request tempfile — concurrent callers must not race on a shared
    path inside the analysis dir."""
    try:
        from lib.cuckoo.common.pcap_utils import PcapToNg
    except ImportError:
        return Response({"error": True, "error_value": "PCAPNG conversion helper unavailable"})
    adir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id)
    pcap_path = os.path.join(adir, "dump.pcap")
    if not path_exists(pcap_path):
        return Response({"error": True, "error_value": "dump.pcap does not exist"})
    tls_log_path = os.path.join(adir, "tlsdump", "tlsdump.log")
    ssl_key_log_path = os.path.join(adir, "aux", "sslkeylogfile", "sslkeys.log")
    tmp = tempfile.NamedTemporaryFile(
        prefix=f"{task_id}_pcapng_", suffix=".pcapng", dir=get_cape_external_dir(), delete=False
    )
    tmp.close()
    try:
        PcapToNg(pcap_path, tls_log_path, ssl_key_log_path).generate(tmp.name)
        if not path_exists(tmp.name) or os.path.getsize(tmp.name) == 0:
            return Response({"error": True, "error_value": "PCAPNG generation failed"})
        size = os.path.getsize(tmp.name)
        # Hand the open fd to the streaming response; unlinking the path in finally
        # keeps the fd alive through streaming and lets the kernel reclaim
        # the inode as soon as the response finishes.
        fd = open(tmp.name, "rb")
        resp = StreamingHttpResponse(FileWrapper(fd, 8192), content_type="application/x-pcapng")
        resp["Content-Length"] = size
        resp["Content-Disposition"] = f"attachment; filename={task_id}_dump.pcapng"
        return resp
    finally:
        with suppress(OSError):
            os.unlink(tmp.name)


def _pcapzip_response(task_id):
    """Zip every available pcap variant (original, decrypted, mixed, sslproxy
    raw, sslproxy cleaned). Variants that are missing or empty are silently
    dropped so consumers only receive what actually ran."""
    adir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id)
    pairs = [
        ("dump.pcap", os.path.join(adir, "dump.pcap")),
        ("dump_decrypted.pcap", os.path.join(adir, "dump_decrypted.pcap")),
        ("dump_mixed.pcap", os.path.join(adir, "dump_mixed.pcap")),
        ("sslproxy.pcap", os.path.join(adir, "sslproxy", "sslproxy.pcap")),
        ("sslproxy_clean.pcap", os.path.join(adir, "sslproxy", "sslproxy_clean.pcap")),
    ]
    return _zip_paths(task_id, pairs, "pcaps.zip")


@csrf_exempt
@api_view(["GET"])
def tasks_pcap_variant(request, task_id, variant):
    """Alternate PCAP artifacts for <task_id>. variant ∈
    {decrypted, mixed, sslproxy, zip, pcapng}. The bare tasks/get/pcap/<id>/
    remains for back-compat with existing callers (serves dump.pcap)."""
    task_id, err = _resolve_task_id(task_id, "taskpcap")
    if err:
        return err
    v = (variant or "").lower()
    if v in _PCAP_VARIANTS:
        rel_path, fname = _PCAP_VARIANTS[v]
        return _serve_analysis_file(task_id, rel_path, fname, content_type="application/vnd.tcpdump.pcap")
    if v == "zip":
        return _pcapzip_response(task_id)
    if v == "pcapng":
        return _pcapng_response(task_id)
    return Response({"error": True, "error_value": f"Unknown pcap variant: {variant}"})


@csrf_exempt
@api_view(["GET"])
def tasks_keys(request, task_id, kind):
    """TLS keylog material. kind ∈ {tls, ssl, master} — each refers to a
    different hook source (tls: MockSSL → tlsdump.log; ssl: bcrypt/NCrypt →
    aux/sslkeylogfile/sslkeys.log; master: SSLproxy → master_keys.log).
    All three are NSS-format keylogs."""
    task_id, err = _resolve_task_id(task_id, "tasktlskeys")
    if err:
        return err
    k = (kind or "").lower()
    if k not in _KEY_SOURCES:
        return Response({"error": True, "error_value": f"Unknown keys kind: {kind}"})
    rel_path, fname = _KEY_SOURCES[k]
    return _serve_analysis_file(task_id, rel_path, fname, content_type="text/plain")


@csrf_exempt
@api_view(["GET"])
def tasks_etw(request, task_id, kind):
    """ETW telemetry downloads. kind ∈ {dns, network, wmi} each map to an
    NDJSON stream; kind == amsi zips the per-buffer AMSI script captures."""
    task_id, err = _resolve_task_id(task_id, "tasketw")
    if err:
        return err
    k = (kind or "").lower()
    if k in _ETW_JSON_SOURCES:
        rel_path, fname = _ETW_JSON_SOURCES[k]
        return _serve_analysis_file(task_id, rel_path, fname, content_type="application/x-ndjson")
    if k == "amsi":
        return _serve_folder_zip(task_id, os.path.join("aux", "amsi_etw"), "amsi_etw.zip")
    return Response({"error": True, "error_value": f"Unknown etw kind: {kind}"})


@csrf_exempt
@api_view(["GET"])
def tasks_bulkzip(request, task_id, folder):
    """Encrypt-zip an entire analysis subdirectory. folder is whitelisted
    to {logs, network, memory, selfextracted}. Archive is AES-encrypted
    with ZIP_PWD for parity with tasks_dropped / tasks_payloadfiles /
    tasks_procdumpfiles."""
    task_id, err = _resolve_task_id(task_id, "taskbulkzip")
    if err:
        return err
    f = (folder or "").lower()
    if f not in _BULKZIP_FOLDERS:
        return Response({"error": True, "error_value": f"Unknown bulkzip folder: {folder}"})
    return _serve_folder_zip(task_id, f, f"{f}.zip")


@csrf_exempt
@api_view(["GET"])
def tasks_evtx(request, task_id):
    if not apiconf.taskevtx.get("enabled"):
        resp = {"error": True, "error_value": "EVTX download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    evtxfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "evtx", "evtx.zip")
    if not os.path.normpath(evtxfile).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(evtxfile)}"})
    if path_exists(evtxfile):
        fname = "%s_evtx.zip" % task_id
        resp = StreamingHttpResponse(FileWrapper(open(evtxfile, "rb")), content_type="application/zip")
        resp["Content-Length"] = os.path.getsize(evtxfile)
        resp["Content-Disposition"] = "attachment; filename=" + fname
        return resp

    else:
        resp = {"error": True, "error_value": "EVTX does not exist"}
        return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_mitmdump(request, task_id):
    if not apiconf.mitmdump.get("enabled"):
        resp = {"error": True, "error_value": "Mitmdump HAR download API is disabled"}
        return Response(resp)
    check = validate_task(task_id)
    if check["error"]:
        return Response(check)
    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid
    harfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "mitmdump", "dump.har")
    if not os.path.normpath(harfile).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(harfile)}"})
    if path_exists(harfile):
        fname = "%s_dump.har" % task_id
        resp = StreamingHttpResponse(FileWrapper(open(harfile, "rb")), content_type="text/plain")
        resp["Content-Length"] = os.path.getsize(harfile)
        resp["Content-Disposition"] = "attachment; filename=" + fname
        return resp
    else:
        resp = {"error": True, "error_value": "HAR file does not exist"}
        return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_dropped(request, task_id):
    if not apiconf.taskdropped.get("enabled"):
        resp = {"error": True, "error_value": "Dropped File download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "files")
    if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(srcdir)}"})

    if not path_exists(srcdir) or not len(os.listdir(srcdir)):
        resp = {"error": True, "error_value": "No files dropped for task %s" % task_id}
        return Response(resp)

    else:
        mem_zip = create_zip(folder=srcdir, encrypted=True)
        if mem_zip is False:
            resp = {"error": True, "error_value": "Can't create zip archive for report file"}
            return Response(resp)

        # in Mb
        dropped_max_size_limit = request.GET.get("max_size", False)
        # convert to MB
        size = len(mem_zip.getvalue())
        size_in_mb = int(size / 1024 / 1024)
        if dropped_max_size_limit and size_in_mb > int(dropped_max_size_limit):
            resp = {
                "error": True,
                "error_value": "Archive is bigger than max size. Current size is {}".format(size_in_mb),
            }
            return Response(resp)

        resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
        resp["Content-Length"] = len(mem_zip.getvalue())
        resp["Content-Disposition"] = f"attachment; filename={task_id}_dropped.zip"
        return resp


@csrf_exempt
@api_view(["GET"])
def tasks_selfextracted(request, task_id, tool="all"):
    if not apiconf.taskselfextracted.get("enabled"):
        resp = {"error": True, "error_value": "Self Extracted File download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})

    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "selfextracted")
    if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(srcdir)}"})

    if not path_exists(srcdir) or not len(os.listdir(srcdir)):
        resp = {"error": True, "error_value": "No self extracted files for task %s" % task_id}
        return Response(resp)

    selfextract_data = {}

    if repconf.mongodb.enabled:
        tmp = mongo_find_one("analysis", {"info.id": int(task_id)}, {"selfextract": 1})
        if tmp and "selfextract" in tmp:
            selfextract_data = tmp["selfextract"]
    elif es_as_db:
        tmp = es.search(
            index=get_analysis_index(), query=get_query_by_info_id(str(task_id)), _source=["selfextract"]
        )["hits"]["hits"]
        if tmp:
            selfextract_data = tmp[-1]["_source"].get("selfextract", {})

    if not selfextract_data:
        jfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "reports", "report.json")
        if path_exists(jfile):
            try:
                with open(jfile, "r") as f:
                    rep = json.load(f)
                    selfextract_data = rep.get("selfextract", {})
            except Exception as e:
                log.error(e)

    if tool != "all" and tool not in selfextract_data:
        resp = {"error": True, "error_value": f"Tool {tool} not found in analysis data"}
        return Response(resp)

    mem_zip = BytesIO()
    with zipfile.ZipFile(mem_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        if tool == "all":
            if selfextract_data:
                processed_sha256s = set()
                for tname, tdata in selfextract_data.items():
                    for fmeta in tdata.get("extracted_files", []):
                        sha256 = fmeta.get("sha256")
                        if not sha256 or not re.match(r"^[a-fA-F0-9]{64}$", sha256):
                            continue

                        fpath = os.path.join(srcdir, sha256)
                        if not os.path.exists(fpath):
                            continue

                        arcname = os.path.join(tname, sha256)
                        zf.write(fpath, arcname)
                        processed_sha256s.add(sha256)

                for f in os.listdir(srcdir):
                    if f not in processed_sha256s:
                        zf.write(os.path.join(srcdir, f), f)
            else:
                for f in os.listdir(srcdir):
                    zf.write(os.path.join(srcdir, f), f)
        else:
            tdata = selfextract_data[tool]
            for fmeta in tdata.get("extracted_files", []):
                sha256 = fmeta.get("sha256")
                if not sha256 or not re.match(r"^[a-fA-F0-9]{64}$", sha256):
                    continue

                fpath = os.path.join(srcdir, sha256)
                if not os.path.exists(fpath):
                    continue

                zf.write(fpath, sha256)

    mem_zip.seek(0)
    resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
    resp["Content-Length"] = len(mem_zip.getvalue())
    resp["Content-Disposition"] = f"attachment; filename={task_id}_selfextracted_{tool}.zip"
    return resp


@csrf_exempt
@api_view(["GET"])
def tasks_surifile(request, task_id):
    if not apiconf.taskdropped.get("enabled"):
        resp = {"error": True, "error_value": "Suricata File download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    srcfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "logs", "files.zip")
    if not os.path.normpath(srcfile).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(srcfile)}"})
    if path_exists(srcfile):
        resp = StreamingHttpResponse(FileWrapper(open(srcfile, "rb"), 8192), content_type="application/octet-stream;")
        resp["Content-Length"] = os.path.getsize(srcfile)
        resp["Content-Disposition"] = f"attachment; filename={task_id}_surifiles.zip"
        return resp

    else:
        resp = {"error": True, "error_value": "No suricata files captured for task %s" % task_id}
        return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_rollingsuri(request, window=60):
    window = int(window)

    if not apiconf.rollingsuri.get("enabled"):
        resp = {"error": True, "error_value": "Suricata Rolling Alerts API is disabled"}
        return Response(resp)
    maxwindow = apiconf.rollingsuri.get("maxwindow")
    if maxwindow > 0:
        if window > maxwindow:
            resp = {"error": True, "error_value": "The Window You Specified is greater than the configured maximum"}
            return Response(resp)

    gen_time = datetime.now() - timedelta(minutes=window)
    dummy_id = ObjectId.from_datetime(gen_time)
    result = list(
        mongo_find(
            "analysis",
            {"suricata.alerts": {"$exists": True}, "_id": {"$gte": dummy_id}},
            {"suricata.alerts": 1, "info.id": 1},
        )
    )
    resp = []
    for e in result:
        for alert in e["suricata"]["alerts"]:
            alert["id"] = e["info"]["id"]
            resp.append(alert)

    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_procmemory(request, task_id, pid="all"):
    if not apiconf.taskprocmemory.get("enabled"):
        resp = {"error": True, "error_value": "Process memory download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    # Check if any process memory dumps exist
    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", f"{task_id}", "memory")
    if not path_exists(srcdir):
        resp = {"error": True, "error_value": "No memory dumps saved"}
        return Response(resp)

    parent_folder = os.path.dirname(srcdir)
    analysis_dir = os.path.join(CUCKOO_ROOT, "storage", "analyses", f"{task_id}")
    if pid == "all":
        if not apiconf.taskprocmemory.get("all"):
            resp = {"error": True, "error_value": "Downloading of all process memory dumps is disabled"}
            return Response(resp)
        if USE_SEVENZIP:
            zip_path = os.path.join(analysis_dir, "procdumps.zip")
            try:
                subprocess.check_call(["/usr/bin/7z", f"-p{settings.ZIP_PWD.decode()}", "a", zip_path, srcdir])
            except subprocess.CalledProcessError:
                resp = {"error": True, "error_value": "error compressing file"}
                return Response(resp)
            # using `with` prematurely closes the file
            zip_fd = open(zip_path, "rb")
            resp = StreamingHttpResponse(zip_fd, content_type="application/zip")
            resp["Content-Length"] = os.path.getsize(zip_path)
        else:
            mem_zip = create_zip(folder=srcdir, encrypted=True)
            if mem_zip is False:
                resp = {"error": True, "error_value": "Can't create zip archive for report file"}
                return Response(resp)
            resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
            resp["Content-Length"] = len(mem_zip.getvalue())
        resp["Content-Disposition"] = f"attachment; filename={task_id}_procdumps.zip"
        return resp
    else:
        filepath = os.path.join(parent_folder, pid + ".dmp")
        if path_exists(filepath):
            if USE_SEVENZIP:
                zip_path = os.path.join(analysis_dir, f"{task_id}-{pid}_dmp.zip")
                try:
                    subprocess.check_call([SEVENZIP_PATH, f"-p{settings.ZIP_PWD.decode()}", "a", zip_path, filepath])
                except subprocess.CalledProcessError:
                    resp = {"error": True, "error_value": "error compressing file"}
                    return Response(resp)
                zip_fd = open(zip_path, "rb")
                resp = StreamingHttpResponse(zip_fd, content_type="application/zip")
                resp["Content-Length"] = os.path.getsize(zip_path)
            else:
                mem_zip = create_zip(files=filepath, encrypted=True)
                if mem_zip is False:
                    resp = {"error": True, "error_value": "Can't create zip archive for report file"}
                    return Response(resp)
                resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
                resp["Content-Length"] = len(mem_zip.getvalue())
            resp["Content-Disposition"] = f"attachment; filename={task_id}-{pid}_dmp.zip"
            return resp
        else:
            resp = {"error": True, "error_value": "Process memory dump does not exist for pid %s" % pid}
            return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_fullmemory(request, task_id):
    if not apiconf.taskfullmemory.get("enabled"):
        resp = {"error": True, "error_value": "Full memory download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    filename = ""
    file_path = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(task_id), "memory.dmp")
    if path_exists(file_path):
        filename = os.path.basename(file_path)
    elif path_exists(file_path + ".zip"):
        file_path = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(task_id), "memory.dmp.zip")
        if path_exists(file_path):
            filename = os.path.basename(file_path)

    if filename:
        content_type = "application/octet-stream"
        chunk_size = 8192
        fname = f"{task_id}_{filename}"
        response = StreamingHttpResponse(FileWrapper(open(file_path, "rb"), chunk_size), content_type=content_type)
        response["Content-Length"] = os.path.getsize(file_path)
        response["Content-Disposition"] = f"attachment; filename={fname}"
        return response
    else:
        resp = {"error": True, "error_value": "Memory dump not found for task " + task_id}
        return Response(resp)


@csrf_exempt
@api_view(["GET"])
def file(request, stype, value):
    if not apiconf.sampledl.get("enabled", False):
        resp = {"error": True, "error_value": "Sample download API is disabled"}
        return Response(resp)

    # This Func is not Synced with views.py "def file()"

    file_hash = False
    if stype in ("md5", "sha1", "sha256"):
        file_hash = value
    elif stype == "task":
        check = validate_task(value)
        if check["error"]:
            return Response(check)

        sid = db.view_task(value).to_dict()["sample_id"]
        file_hash = db.view_sample(sid).to_dict()["sha256"]

    if not file_hash:
        resp = {"error": True, "error_value": "Sample %s was not found" % file_hash}
        return Response(resp)

    paths = db.sample_path_by_hash(sample_hash=file_hash)

    if not paths:
        resp = {"error": True, "error_value": "Sample %s was not found" % file_hash}
        return Response(resp)

    for sample in paths:
        if request.GET.get("encrypted"):
            # Check if file exists in temp folder
            ext_dir = get_cape_external_dir()
            zip_path = os.path.join(ext_dir, f"{file_hash}.zip")
            file_exists = os.path.isfile(zip_path)
            if file_exists:
                resp = StreamingHttpResponse(FileWrapper(open(zip_path, "rb"), 8096), content_type="application/zip")
                resp["Content-Disposition"] = f"attachment; filename={file_hash}.zip"
                return resp

            tmp_zip_fd = tempfile.NamedTemporaryFile(
                dir=ext_dir, prefix=f".{file_hash}_", suffix=".zip", delete=False
            )
            tmp_zip_path = tmp_zip_fd.name
            tmp_zip_fd.close()
            with suppress(OSError):
                os.unlink(tmp_zip_path)

            if USE_SEVENZIP:
                try:
                    subprocess.check_call([SEVENZIP_PATH, f"-p{settings.ZIP_PWD.decode()}", "a", tmp_zip_path, sample])
                    os.replace(tmp_zip_path, zip_path)
                except (subprocess.CalledProcessError, OSError):
                    with suppress(OSError):
                        os.unlink(tmp_zip_path)
                    resp = {"error": True, "error_value": "error compressing file"}
                    return Response(resp)
                zip_fd = open(zip_path, "rb")
                resp = StreamingHttpResponse(zip_fd, content_type="application/zip")
                resp["Content-Length"] = os.path.getsize(zip_path)
                resp["Content-Disposition"] = f"attachment; filename={file_hash}.zip"
                return resp
            else:
                # If files does not exist encrypt and move to tmp folder atomically
                try:
                    with pyzipper.AESZipFile(tmp_zip_path, "w", encryption=pyzipper.WZ_AES) as zf:
                        zf.setpassword(b"infected")
                        zf.write(sample, os.path.basename(sample), zipfile.ZIP_DEFLATED)
                    os.replace(tmp_zip_path, zip_path)
                except Exception:
                    with suppress(OSError):
                        os.unlink(tmp_zip_path)
                    raise
                resp = StreamingHttpResponse(FileWrapper(open(zip_path, "rb"), 8096), content_type="application/zip")
                resp["Content-Disposition"] = f"attachment; filename={file_hash}.zip"
            return resp
        else:
            resp = StreamingHttpResponse(FileWrapper(open(sample, "rb"), 8096), content_type="application/octet-stream")
            resp["Content-Length"] = os.path.getsize(sample)
            resp["Content-Disposition"] = f"attachment; filename={file_hash}.bin"
        return resp


@csrf_exempt
@api_view(["GET"])
def machines_list(request):
    if not apiconf.machinelist.get("enabled"):
        resp = {"error": True, "error_value": "Machine list API is disabled"}
        return Response(resp)

    resp = {}
    resp["data"] = []
    resp["error"] = []
    machines = db.list_machines()
    for row in machines:
        resp["data"].append(row.to_dict())
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def exit_nodes_list(request):
    if not apiconf.list_exitnodes.get("enabled"):
        resp = {"error": True, "error_value": "Exit nodes list API is disabled"}
        return Response(resp)

    resp = {}
    resp["data"] = []
    resp["error"] = []
    resp["data"] += ["socks:" + sock5 for sock5 in apply_route_filter(list(_load_socks5_operational() or []), "socks5")]
    resp["data"] += ["vpn:" + vpn for vpn in apply_route_filter(list(vpns.keys()), "vpn")]
    if routing_conf.tor.enabled and apply_route_filter(["tor"]):
        resp["data"].append("tor")
    if routing_conf.inetsim.enabled and apply_route_filter(["inetsim"]):
        resp["data"].append("inetsim")

    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def machines_view(request, name=None):
    if not apiconf.machineview.get("enabled"):
        resp = {"error": True, "error_value": "Machine view API is disabled"}
        return Response(resp)

    resp = {}
    machine = db.view_machine(name=name)
    if machine:
        resp["data"] = machine.to_dict()
        resp["error"] = []
    else:
        resp["error"] = True
        resp["error_value"] = "Machine not found"
    return Response(resp)


def _bytes2gb(size):
    return int(size / 1024 / 1024 / 1024)


@api_view(["GET"])
def cuckoo_status(request):
    # get
    # print(request.query_params)
    # post
    # request.data
    resp = {}
    if not apiconf.cuckoostatus.get("enabled"):
        resp["error"] = True
        resp["error_value"] = "Cuckoo Status API is disabled"
    else:
        resp["error"] = []
        tasks_dict_with_counts = db.get_tasks_status_count()
        total_sum = 0
        if isinstance(tasks_dict_with_counts, dict):
            total_sum = sum(tasks_dict_with_counts.values())
        resp["data"] = dict(
            version=CUCKOO_VERSION,
            hostname=socket.gethostname(),
            machines=dict(total=len(db.list_machines()), available=db.count_machines_available()),
            tasks=dict(
                total=total_sum,
                pending=tasks_dict_with_counts.get("pending", 0),
                running=tasks_dict_with_counts.get("running", 0),
                completed=tasks_dict_with_counts.get("completed", 0),
                reported=tasks_dict_with_counts.get("reported", 0),
            ),
        )

        if HAVE_PSUTIL:
            du = psutil.disk_usage("/")
            hdd_free = _bytes2gb(du.free)
            hdd_total = _bytes2gb(du.total)
            hdd_used = _bytes2gb(du.used)
            hdd_percent_used = du.percent

            vu = psutil.virtual_memory()
            ram_free = _bytes2gb(vu.free)
            ram_total = _bytes2gb(vu.total)
            ram_used = _bytes2gb(vu.used)

            # add more from https://pypi.org/project/psutil/
            resp["data"]["server"] = {
                "storage": {
                    "free": hdd_free,
                    "total": hdd_total,
                    "used": hdd_used,
                    "used_by": "{}%".format(hdd_percent_used),
                },
                "ram": {"free": ram_free, "total": ram_total, "used": ram_used},
            }
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def task_x_hours(request):
    """Number of tasks added per hour during the last 24 hours."""
    since = datetime.now() - timedelta(days=1)
    with db.transaction():
        stmt = apply_sql_task_filter(select(Task.added_on).where(Task.added_on >= since))
        added = db.session.scalars(stmt).all()
    results = {}
    for added_on in added:
        bucket = added_on.strftime("%Y-%m-%dT%H:00:00")
        results[bucket] = results.get(bucket, 0) + 1
    resp = {"error": False, "stats": results}
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_latest(request, hours):
    resp = {}
    resp["error"] = []
    timestamp = datetime.now() - timedelta(hours=int(hours))
    ids = db.list_tasks(completed_after=timestamp)
    resp["ids"] = [id.to_dict() for id in ids]
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_payloadfiles(request, task_id):
    if not apiconf.payloadfiles.get("enabled"):
        resp = {"error": True, "error_value": "CAPE payload file download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", task_id, "CAPE")

    if not os.path.normpath(srcdir).startswith(ANALYSIS_BASE_PATH):
        return render(request, "error.html", {"error": f"File not found: {os.path.basename(srcdir)}"})

    if path_exists(srcdir):
        mem_zip = create_zip(folder=srcdir, encrypted=True)
        if mem_zip is False:
            resp = {"error": True, "error_value": "Can't create zip archive for report file"}
            return Response(resp)

        resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
        resp["Content-Length"] = len(mem_zip.getvalue())
        resp["Content-Disposition"] = f"attachment; filename=cape_payloads_{task_id}.zip"
        return resp
    return Response({"error": True, "error_value": f"No CAPE file(s) for task {task_id}."})


@csrf_exempt
@api_view(["GET"])
def tasks_procdumpfiles(request, task_id):
    if not apiconf.procdumpfiles.get("enabled"):
        resp = {"error": True, "error_value": "Procdump file download API is disabled"}
        return Response(resp)

    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    # ToDo add all/one

    srcdir = os.path.join(CUCKOO_ROOT, "storage", "analyses", task_id, "procdump")
    if path_exists(srcdir):
        mem_zip = create_zip(folder=srcdir, encrypted=True)
        if mem_zip is False:
            resp = {"error": True, "error_value": "Can't create zip archive for report file"}
            return Response(resp)

        resp = StreamingHttpResponse(mem_zip, content_type="application/zip")
        resp["Content-Length"] = len(mem_zip.getvalue())
        resp["Content-Disposition"] = f"attachment; filename=cape_payloads_{task_id}.zip"
        return resp
    else:
        resp = {"error": True, "error_value": f"No procdump file(s) for task {task_id}."}
        return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_config(request, task_id, cape_name=False):
    if not apiconf.capeconfig.get("enabled"):
        resp = {"error": True, "error_value": "Config download API is disabled"}
        return Response(resp)
    check = validate_task(task_id)

    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})


    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    buf = {}
    if repconf.mongodb.get("enabled"):
        buf = mongo_find_one("analysis", {"info.id": int(task_id)}, {"CAPE.configs": 1}, sort=[("_id", -1)])
    if es_as_db and not buf:
        tmp = es.search(index=get_analysis_index(), query=get_query_by_info_id(task_id))["hits"]["hits"]
        if len(tmp) > 1:
            buf = tmp[-1]["_source"]
        elif len(tmp) == 1:
            buf = tmp[0]["_source"]
        else:
            buf = None
    if repconf.jsondump.get("enabled") and not buf:
        jfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "reports", "report.json")
        if os.path.normpath(jfile).startswith(ANALYSIS_BASE_PATH):
            with open(jfile, "r") as jdata:
                buf = json.load(jdata)

    if buf and not buf.get("CAPE"):
        resp = {"error": True, "error_value": "Unable to retrieve results for task {}.".format(task_id)}
        return Response(resp)

    if isinstance(buf, dict) and buf.get("CAPE", False):
        if zlib_compresion:
            buf["CAPE"] = json.loads(decompress(buf["CAPE"]))
        data = []
        if not isinstance(buf["CAPE"], list) and buf["CAPE"].get("configs"):
            if cape_name and buf["CAPE"]["configs"].get(cape_name, "") == cape_name:
                return Response({cape_name.lower(): buf["CAPE"]["configs"][cape_name]})
            data = buf["CAPE"]["configs"]
        if data:
            resp = {"error": False, "configs": data}
        else:
            resp = {"error": True, "error_value": "CAPE config for task {} does not exist.".format(task_id)}
        return Response(resp)
    else:
        resp = {"error": True, "error_value": "CAPE config for task {} does not exist.".format(task_id)}
        return Response(resp)


@csrf_exempt
@api_view(["GET"])
def tasks_jslog(request, task_id):
    """The js_log section of a task; ?event=<name> keeps only events of that type."""
    if not apiconf.taskjslog.get("enabled"):
        return Response({"error": True, "error_value": "JS log API is disabled"})
    check = validate_task(task_id)
    if check["error"]:
        return Response(check)

    if check.get("tlp", "") in ("red", "Red"):
        return Response({"error": True, "error_value": "Task has a TLP of RED"})

    rtid = check.get("rtid", 0)
    if rtid:
        task_id = rtid

    buf = {}
    if repconf.mongodb.get("enabled"):
        buf = mongo_find_one("analysis", {"info.id": int(task_id)}, {"js_log": 1}, sort=[("_id", -1)])
    if repconf.jsondump.get("enabled") and not (buf or {}).get("js_log"):
        jfile = os.path.join(CUCKOO_ROOT, "storage", "analyses", "%s" % task_id, "reports", "report.json")
        if os.path.normpath(jfile).startswith(ANALYSIS_BASE_PATH) and path_exists(jfile):
            with open(jfile, "r") as jdata:
                buf = json.load(jdata)

    js_log = (buf or {}).get("js_log")
    if not isinstance(js_log, dict) or not js_log:
        return Response({"error": True, "error_value": "JS log for task {} does not exist.".format(task_id)})

    event = request.query_params.get("event")
    if event:
        for key in ("events", "last_events"):
            js_log[key] = [e for e in js_log.get(key) or [] if isinstance(e, dict) and e.get("event") == event]
    return Response({"error": False, "js_log": js_log})


@csrf_exempt
@api_view(["POST"])
# should be securized by checking category, this is just an example how easy to extend webgui with external tools
def post_processing(request, category, task_id):
    content = request.data.get("content", "")
    if content and category:
        content = json.loads(content)
        if not content:
            return Response({"error": True, "msg": "Missed content data or category"})
        _ = mongo_find_one_and_update("analysis", {"info.id": int(task_id)}, {"$set": {category: content}})
        resp = {"error": False, "msg": "Added under the key {}".format(category)}
    else:
        resp = {"error": True, "msg": "Missed content data or category"}

    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def statistics_data(requests, days):
    resp = {}
    if days.isdigit():
        details = statistics(int(days))
        resp = {"Error": False, "data": details}
    else:
        resp = {"Error": True, "error_value": "Provide days as number"}
    return Response(resp)


@api_view(["POST"])
def tasks_delete_many(request):
    if not (apiconf.taskdelete.get("enabled") or request.user.is_staff):
        return Response({"error": True, "error_value": "Task Deletion API is Disabled"})

    response = {}
    delete_mongo = request.POST.get("delete_mongo", True)
    for task_id in request.POST.get("ids", "").split(",") or []:
        task_id = task_id.strip()
        if not task_id:
            continue
        try:
            task_id = int(task_id)
        except ValueError:
            response.setdefault(task_id, "invalid id")
            continue

        task = db.view_task(task_id)
        if task:
            if task.status == TASK_RUNNING:
                response.setdefault(task_id, "running")
                continue
            if db.delete_task(task_id):
                delete_folder(os.path.join(CUCKOO_ROOT, "storage", "analyses", "%d" % task_id))
            if delete_mongo:
                mongo_delete_data(task_id)
        else:
            response.setdefault(task_id, "not exists")
    response["status"] = "OK"
    return Response(response)


def limit_exceeded(request, exception):
    resp = {"error": True, "error_value": "Rate limit exceeded for this API"}
    return Response(resp)


dl_service_map = {
    "VirusTotal": "vtdl",
}


@csrf_exempt
@api_view(["POST"])
def tasks_download_services(request):
    # Check if this API function is enabled
    if not apiconf.downloading_services.get("enabled"):
        return Response({"error": True, "error_value": "Download sample API is Disabled"})
    resp = {}
    hashes = request.POST.get("hashes").strip()
    if not hashes:
        return Response({"error": True, "error_value": "hashes value is empty"})
    resp["error"] = []
    # Parse potential POST options (see submission/views.py)
    options = request.POST.get("options", "")
    custom = request.POST.get("custom", "")
    machine = request.POST.get("machine", "")
    opt_filename = get_user_filename(options, custom)

    details = {}
    task_machines = []
    vm_list = []
    opt_apikey = False
    opts = get_options(options)
    if opts:
        opt_apikey = opts.get("apikey", False)

    for vm in db.list_machines():
        vm_list.append(vm.label)
    if machine.lower() == "all":
        if not apiconf.filecreate.get("allmachines"):
            resp = {"error": True, "error_value": "Machine=all is disabled using the API"}
            return Response(resp)
        for entry in vm_list:
            task_machines.append(entry)
    else:
        # Check if VM is in our machines table
        if machine == "" or machine in vm_list:
            task_machines.append(machine)
        # Error if its not
        else:
            resp = {
                "error": True,
                "error_value": "Machine '{0}' does not exist. Available: {1}".format(machine, ", ".join(vm_list)),
            }
            return Response(resp)

    details = {
        "errors": [],
        "content": False,
        "request": request,
        "task_id": [],
        "url": False,
        "params": {},
        "headers": {},
        "path": "",
        "fhash": False,
        "options": options,
        "only_extraction": False,
        "service": "",
        "user_id": request.user.id or 0,
    }

    if opt_apikey:
        details["apikey"] = opt_apikey

    details = download_from_3rdparty(hashes, opt_filename, details)
    if isinstance(details.get("task_ids"), list):
        tasks_count = len(details["task_ids"])
    else:
        tasks_count = 0
    if tasks_count > 0:
        resp["data"] = {}
        resp["errors"] = details["errors"]
        resp["data"]["task_ids"] = details.get("task_ids", [])
        if len(details.get("task_ids", [])) == 1:
            resp["data"]["message"] = "Task ID {0} has been submitted".format(str(details.get("task_ids", [])[0]))
        else:
            resp["data"]["message"] = "Task IDs {0} have been submitted".format(
                ", ".join(str(x) for x in details.get("task_ids", []))
            )
    else:
        resp = {"error": True, "error_value": "Error adding task to database", "errors": details["errors"]}

    return Response(resp)


@csrf_exempt
@api_view(["POST"])
def tasks_file_stream(request, task_id):
    """Streams a file from the running machine with matching task_id."""

    def _stream_iterator(fp, guest_name, chunk_size=1024):
        pos = 0
        while True:
            machine = db.view_machine(guest_name)
            if machine.status != "running":
                break
            with open(fp, "rb") as fd:
                if pos:
                    fd.seek(pos)
                while True:
                    content = fd.read(chunk_size)
                    if not content:
                        break
                    yield content
                    pos = fd.tell()

    if not apiconf.taskstatus.get("enabled"):
        resp = {"error": True, "error_value": "Task status API is disabled"}
        return Response(resp)
    resp = {}
    try:
        task = db.view_task(task_id, details=True)
    except TypeError:
        task = db.view_task(task_id)
    if not task:
        resp = {"error": True, "error_value": "Task does not exist"}
        return Response(resp)
    guest = getattr(task, "guest", None)
    if task.status != TASK_RUNNING or guest is None or not getattr(guest, "name", None):
        resp = {"error": True, "error_value": "Task is not running"}
        return Response(resp)
    machine = db.view_machine(guest.name)
    if not machine or machine.status != "running":
        resp = {"error": True, "error_value": "Machine is not running", "errors": getattr(machine, "status", None)}
        return Response(resp)
    filepath = request.data.get("filepath")
    if not filepath:
        resp = {"error": True, "error_value": "filepath not set"}
        return Response(resp)
    if request.data.get("is_local", ""):
        if filepath.startswith(("/", r"\/")):
            resp = {"error": True, "error_value": "Filepath mustn't start with /"}
            return Response(resp)
        task_dir = os.path.join(CUCKOO_ROOT, "storage", "analyses", f"{task_id}")
        filepath = os.path.join(task_dir, filepath)
        abs_task_dir = os.path.abspath(task_dir)
        abs_filepath = os.path.abspath(filepath)
        # Inside this task's own directory: "../<other id>/" is another task's (tenant's) files.
        # Allow CAPE's own per-task symlinks (e.g. `binary`, `dump.pcap`) into `storage/binaries/<hash>`,
        # while rejecting symlinks that point into another task directory or outside `storage/binaries/`.
        real_task_dir = os.path.realpath(task_dir)
        real_filepath = os.path.realpath(filepath)
        real_binaries_dir = os.path.realpath(os.path.join(CUCKOO_ROOT, "storage", "binaries"))
        in_task_dir = real_filepath.startswith(real_task_dir + os.sep)
        in_task_binaries_link = (
            abs_filepath.startswith(abs_task_dir + os.sep)
            and os.path.realpath(os.path.dirname(abs_filepath)) == real_task_dir
            and real_filepath.startswith(real_binaries_dir + os.sep)
        )
        if not abs_filepath.startswith(abs_task_dir + os.sep) or not (in_task_dir or in_task_binaries_link):
            resp = {"error": True, "error_value": "Path traversal detected"}
            return Response(resp)
        if not os.path.isfile(filepath):
            resp = {"error": True, "error_value": "file does not exist"}
            return Response(resp)
        return StreamingHttpResponse(
            streaming_content=_stream_iterator(filepath, guest.name), content_type="application/octet-stream"
        )
    try:
        r = requests.post(f"http://{machine.ip}:8000/retrieve", stream=True, data={"filepath": filepath, "streaming": "1"})
        if r.status_code >= 400:
            resp = {"error": True, "error_value": f"{filepath} does not exist"}
            return Response(resp)
        return StreamingHttpResponse(streaming_content=r.iter_content(chunk_size=1024), content_type="application/octet-stream")
    except requests.exceptions.RequestException as ex:
        log.exception(ex)
        resp = {"error": True, "error_value": f"Requests exception: {ex}"}
    return Response(resp)


@csrf_exempt
@api_view(["GET"])
def dist_tasks_reported(request):
    # List finished tasks here
    if not DIST_ENABLED:
        return Response(
            {
                "Error": True,
                "error_value": "Distributed CAPE is not enabled",
            }
        )
    """

        Add new API endpoint in CAPE to query the tasks that are reported and ready to be retrieved
        Add new API endpoint in CAPE to set "task.notificated = True" for a specific task

        yeah we could script that go and fetch reported tasks.
        can you currently list tasks that are finished but waiting to be retrieved in the api?
        e.g. in the notification_loop() in dist.py, where it queries tasks that need to be sent to the callback url it does this:

        if there was an pi endpoint that exposed that, and another that allowed us to set notificated on the task when we'd finished processing it, then we wouldnt need the callback anymore
    """
    stmt = (
        select(DTask.main_task_id)
        .where(DTask.finished.is_(True), DTask.retrieved.is_(True), DTask.notificated.is_(False))
        .order_by(DTask.id.desc())
    )
    with dist_session() as dist_db, dist_db.begin():
        ready = list(dist_db.scalars(stmt).all())
    return Response({"Tasks": ready})


@csrf_exempt
@api_view(["GET"])
def dist_tasks_notification(request, task_id: int):
    with dist_session() as dist_db, dist_db.begin():
        tasks = dist_db.scalars(select(DTask).where(DTask.main_task_id == task_id).order_by(DTask.id.desc())).all()
        if not tasks:
            return Response({"error": True, "error_value": f"No tasks found with main_task_id: {task_id}"})
        for task in tasks:
            # main_db.set_status(task.main_task_id, TASK_REPORTED)
            # log.debug("reporting main_task_id: {}".format(task.main_task_id))
            task.notificated = True
    return Response({"error": False, "data": [task_id]})


@csrf_exempt
@api_view(["POST"])
def yara_uploader(request):
    try:
        if not apiconf.yara_uploader.get("enabled"):
            return Response({"error": True, "error_value": "Yara Uploader API is Disabled"})

        if not HAVE_PLYARA:
            return Response({"error": True, "error_value": "Missing dependency. Contact your administrator."})

        category = request.data.get("category")
        if not category or category not in ALLOWED_YARA_CATEGORIES:
            return Response(
                {"status": "error", "message": f"Invalid or missing category. Allowed categories: {ALLOWED_YARA_CATEGORIES}"},
                status=400,
            )
        if not getattr(request.user, "is_authenticated", False):
            raw_user = getattr(getattr(request, "_request", None), "user", None)
            if getattr(raw_user, "is_authenticated", False):
                request.user = raw_user
            elif ApiKeyAuthentication is not None:
                with suppress(Exception):
                    auth_res = ApiKeyAuthentication().authenticate(request)
                    if auth_res:
                        request.user, request.auth = auth_res

        if apiconf.yara_uploader.get("auth_only", False) and not request.user.is_authenticated:
            return Response({"status": "error", "message": "Authentication required"}, status=401)
        if "file" not in request.FILES:
            return Response({"status": "error", "message": "No file provided"}, status=400)

        uploaded_file = request.FILES["file"]

        # Read content for processing
        try:
            content = uploaded_file.read().decode("utf-8")
        except UnicodeDecodeError:
            return Response({"status": "error", "message": "File must be a text file (UTF-8)"}, status=400)

        # Validate YARA
        if HAVE_YARA_X:
            try:
                compiler = yara_x.Compiler(relaxed_re_syntax=True)
                compiler.define_global("filename", "")
                compiler.add_source(content)
                compiler.build()
            except yara_x.CompileError as e:
                return Response({"status": "error", "message": f"YARA Syntax Error: {str(e)}"}, status=400)
            except Exception as e:
                return Response({"status": "error", "message": f"YARA Error: {str(e)}"}, status=400)
        elif HAVE_YARA:
            try:
                yara.compile(source=content, externals={"filename": ""})
            except yara.SyntaxError as e:
                return Response({"status": "error", "message": f"YARA Syntax Error: {str(e)}"}, status=400)
            except yara.Error as e:
                return Response({"status": "error", "message": f"YARA Error: {str(e)}"}, status=400)
        else:
            return Response({"status": "error", "message": "Neither yara-x nor yara-python is installed"}, status=500)

        try:
            parser = plyara.Plyara()
            rules = parser.parse_string(content)

            if not rules:
                return Response({"status": "error", "message": "No YARA rules found in file"}, status=400)

            main_rule = rules[0]

            # Check for family
            family = None
            metadata = main_rule.get("metadata", [])

            for meta in metadata:
                if "family" in meta:
                    family = meta["family"]
                    break

            if not family:
                # Fallback: check cape_type
                for meta in metadata:
                    if "cape_type" in meta:
                        cape_type_val = meta["cape_type"]
                        if cape_type_val and isinstance(cape_type_val, str):
                            family = cape_type_val.split(" ")[0]
                        break

            if not family:
                return Response({"status": "error", "message": "Missing 'family' in metadata"}, status=400)

            if (
                not isinstance(family, str)
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", family)
                or ".." in family
            ):
                return Response({"status": "error", "message": "Invalid family name"}, status=400)

            # Now iterate all rules to inject cape_type / author if needed
            for rule in rules:
                rule_metadata = rule.get("metadata", [])

                has_cape_type = any("cape_type" in m for m in rule_metadata)
                has_author = any("yara_created_by" in m for m in rule_metadata)  # Using yara_created_by as key

                if not has_cape_type:
                    rule_metadata.append({"cape_type": f"{family} Payload"})

                if request.user.is_authenticated and not has_author:
                    rule_metadata.append({"yara_created_by": request.user.username})

                rule["metadata"] = rule_metadata

            # Define destination path
            original_filename = path_get_filename(uploaded_file.name or "")  # Basic safety
            if category == "monitor":
                dest_dir = os.path.join(CUCKOO_ROOT, "analyzer", "windows", "data", "yara")
            else:
                dest_dir = os.path.join(CUCKOO_ROOT, "data", "yara", category)

            # Ensure directory exists
            if not os.path.exists(dest_dir):
                os.makedirs(dest_dir, exist_ok=True)

            original_dest_path = os.path.join(dest_dir, original_filename) if original_filename else ""

            if (
                original_filename.endswith((".yar", ".yara"))
                and os.path.isfile(original_dest_path)
            ):
                filename = original_filename
                dest_path = original_dest_path
            else:
                # Fallback to standard naming
                filename = f"{family}.yar"
                dest_path = os.path.join(dest_dir, filename)

            dest_path_real = os.path.realpath(dest_path)
            dest_dir_real = os.path.realpath(dest_dir)
            if os.path.dirname(dest_path_real) != dest_dir_real:
                return Response({"status": "error", "message": "Invalid destination path"}, status=400)

            # Check if file exists to append
            if os.path.exists(dest_path):
                with open(dest_path, "r", encoding="utf-8") as f:
                    existing_content = f.read()

                try:
                    existing_rules = parser.parse_string(existing_content)
                    existing_names = {r["rule_name"] for r in existing_rules}

                    # Filter new rules
                    unique_rules = []
                    for rule in rules:
                        if rule["rule_name"] not in existing_names:
                            unique_rules.append(rule)

                    if not unique_rules:
                        # No new rules to add
                        msg = "All rules already exist. Nothing to add."
                        return Response({"status": "success", "message": msg})

                    append_content = ""
                    for rule in unique_rules:
                        append_content += "\n\n" + plyara.utils.rebuild_yara_rule(rule)

                    content = existing_content + append_content

                except Exception as e:
                    return Response({"status": "error", "message": f"Failed to parse existing file for append: {str(e)}"}, status=500)
            else:
                # Rebuild content for new file
                new_content = ""
                for rule in rules:
                    new_content += plyara.utils.rebuild_yara_rule(rule) + "\n\n"

                content = new_content

        except Exception as e:
            return Response({"status": "error", "message": f"Plyara parsing error: {str(e)}"}, status=400)

        # Save file
        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(content)

        msg = "Rule saved! Thank you"

        # Distributed propagation
        try:
            if DIST_ENABLED:
                # Prepare for propagation
                files = {"file": (filename, content)}
                with dist_session() as db_session:
                    nodes = db_session.execute(select(Node).where(Node.enabled.is_(True))).scalars().all()

                    propagated_count = 0
                    total_count = 0

                    for node in nodes:
                        total_count += 1
                        prop_url = urljoin(node.url, "apiv2/yara_uploader/")
                        headers = {"Authorization": f"Token {node.apikey}"}

                        try:
                            data = {"username": request.user.username, "category": category}
                            r = requests.post(prop_url, files=files, data=data, headers=headers, verify=False, timeout=10)
                            if r.status_code == 200:
                                propagated_count += 1
                        except Exception:
                            pass

                    msg += f" (Propagated to {propagated_count}/{total_count} workers)"

        except Exception as e:
            msg += f" (Propagation failed: {str(e)})"

        return Response(
            {
                "status": "success",
                "message": msg,
            }
        )

    except Exception as e:
        return Response({"status": "error", "message": str(e)}, status=500)
