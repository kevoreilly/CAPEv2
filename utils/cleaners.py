# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
import argparse
import os
import sys

CUCKOO_ROOT = os.path.join(os.path.abspath(os.path.dirname(__file__)), "..")
sys.path.append(CUCKOO_ROOT)


def _ensure_not_root() -> None:
    """Refuse running cleaners as root unless explicitly overridden via CAPE_AS_ROOT=1."""
    if hasattr(os, "geteuid") and os.geteuid() == 0 and os.getenv("CAPE_AS_ROOT", "0") != "1":
        sys.exit(
            "Root is not allowed. Running cleaners as root breaks permissions on log/, storage/, and db/ "
            "(run as the cape user, e.g. `sudo -Hu cape ...`, or set CAPE_AS_ROOT=1 to override)."
        )

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-tr", "--time-range", help="Time range can be specified as: 1d, 22h, 55m, etc", action="store", required=False
    )
    clean_group = parser.add_mutually_exclusive_group()
    clean_group.add_argument(
        "--clean",
        help=(
            "Remove all tasks, samples, logs, and storage, and recreate the empty database schema "
            "(stop CAPE services first, run as the cape user, then start services afterward)"
        ),
        action="store_true",
        required=False,
    )
    clean_group.add_argument(
        "--clean-safe",
        help=(
            "Safely remove all completed/inactive tasks, samples, binaries, and temp artifacts "
            "without disrupting pending, running, or processing jobs"
        ),
        action="store_true",
        required=False,
    )
    parser.add_argument("--failed-clean", help="Remove all tasks marked as failed", action="store_true", required=False)
    parser.add_argument("--banned-clean", help="Remove all tasks marked as banned", action="store_true", required=False)
    parser.add_argument(
        "--failed-url-clean",
        help="Remove all tasks that are url tasks but we don't have any HTTP traffic",
        action="store_true",
        required=False,
    )
    parser.add_argument("--delete-older-than", help="Remove all tasks older than time range.", required=False)
    parser.add_argument("--pcap-sorted-clean", help="Remove sorted pcap from jobs", action="store_true", required=False)
    parser.add_argument(
        "--suricata-zero-alert-filter",
        help="only remove events with zero suri alerts (DELETE-OLDER-THAN ONLY)",
        action="store_true",
        required=False,
    )
    parser.add_argument(
        "--urls-only-filter", help="only remove url events filter (DELETE-OLDER-THAN ONLY)", action="store_true", required=False
    )
    parser.add_argument(
        "--files-only-filter", help="only remove files events filter (DELETE-OLDER-THAN ONLY)", action="store_true", required=False
    )
    parser.add_argument(
        "--custom-include-filter", help="Only include jobs that match the custom field (DELETE-OLDER-THAN ONLY)", required=False
    )
    parser.add_argument(
        "--tags-tasks-filter", help="Only include jobs whose tags_tasks contains this string (DELETE-OLDER-THAN ONLY)", required=False
    )
    parser.add_argument(
        "--bson-suri-logs-clean", help="clean bson and suri logs from analysis dirs", required=False, action="store_true"
    )
    parser.add_argument("--pending-clean", help="Remove all tasks marked as pending", required=False, action="store_true")
    parser.add_argument("--malscore", help="Remove all tasks with malscore <= X", required=False, action="store", type=int)
    parser.add_argument("--tlp", help="Remove all tasks with TLP", required=False, default=False, action="store_true")
    parser.add_argument(
        "--delete-tmp-items-older-than",
        help="Remove all items in tmp folder older than time range",
        required=False,
    )
    parser.add_argument(
        "--delete-binaries-items-older-than",
        help="Remove all items in binaries folder older than time range",
        required=False,
    )
    parser.add_argument(
        "--delete-files-items-older-than",
        help="Remove all unreferenced items in files folder older than time range",
        required=False,
    )
    parser.add_argument(
        "-dm", "--delete-mongo", help="Delete data in mongo. By default keep", required=False, default=False, action="store_true"
    )
    parser.add_argument(
        "-dp", "--delete-pending", help="Delete also pending tasks. By default keep", required=False, default=False, action="store_true"
    )
    parser.add_argument(
        "-duf",
        "--delete-unused-file-data-in-mongo",
        help="Delete data from the 'files' collection in mongo that is no longer needed.",
        action="store_true",
    )
    parser.add_argument(
        "-drs",
        "--delete-range",
        help="Delete jobs in range. Ex 1-5",
        action="store",
        required=False,
    )
    parser.add_argument(
        "-ddc",
        "--deduplicated-cluster-queue",
        help="Remove all pending duplicated jobs for our cluster, leave only 1 copy of task",
        action="store_true",
        required=False,
    )
    parser.add_argument(
        "-cmc",
        "--cleanup-mongo-calls",
        help="Manage all pending jobs before time range",
        action="store",
        required=False,
    )

    parser.add_argument(
        "-cfcbi",
        "--cleanup-files-collection-by-id",
        help="Pull out task(s) id lower than X from files collection",
        action="store",
        required=False,
        type=int,
    )

    parser.add_argument(
        "--db-batch-size",
        help="Batch size for database deletions (MongoDB and SQL). Default is 1000",
        required=False,
        default=1000,
        type=int,
    )

    args = parser.parse_args()
    _ensure_not_root()

    from lib.cuckoo.common.cleaners_utils import execute_cleanup
    from lib.cuckoo.core.database import init_database

    init_database()
    execute_cleanup(vars(args))
