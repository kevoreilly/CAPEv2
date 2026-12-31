import logging
import os
import subprocess
from pathlib import Path

from lib.common.constants import OPT_MULTI_PASSWORD
from lib.common.exceptions import CuckooPackageError
from lib.common.hashing import sha256_file
from lib.common.results import upload_to_host

try:
    from shared import archive_utils as _shared
except ImportError:
    from analyzer.shared import archive_utils as _shared

ARCHIVE_EXTENSIONS = _shared.ARCHIVE_EXTENSIONS
NON_RECURSIVE_CONTAINER_EXTENSIONS = _shared.NON_RECURSIVE_CONTAINER_EXTENSIONS + (".deb",)
_COMPRESSED_STREAM_MAGICS = _shared._COMPRESSED_STREAM_MAGICS
_ZIP_MAGICS = _shared._ZIP_MAGICS
_NON_RECURSIVE_ZIP_MARKERS = _shared._NON_RECURSIVE_ZIP_MARKERS
_MAX_ZIP_INSPECT_MEMBERS = _shared._MAX_ZIP_INSPECT_MEMBERS
_ARCHIVE_MAGICS = _shared._ARCHIVE_MAGICS

is_wrong_password_error = _shared.is_wrong_password_error
_password_candidates = _shared._password_candidates
_read_magic_prefix = _shared._read_magic_prefix
has_zip_magic = _shared.has_zip_magic
is_zip_file = _shared.is_zip_file
is_non_recursive_zip_container = _shared.is_non_recursive_zip_container
is_rar_file = _shared.is_rar_file
is_tar_or_compressed = _shared.is_tar_or_compressed
is_within_root = _shared.is_within_root
_safe_member_target = _shared._safe_member_target
is_overwritten = _shared.is_overwritten
get_infos = _shared.get_infos
get_zip_file_names = _shared.get_zip_file_names

log = logging.getLogger(__name__)

_LINUX_DIR_MODE = 0o700


def is_probable_archive(file_path) -> bool:
    return _shared.is_probable_archive(
        file_path,
        non_recursive_extensions=NON_RECURSIVE_CONTAINER_EXTENSIONS,
        archive_extensions=ARCHIVE_EXTENSIONS,
    )


def _cleanup_new_entries(extract_path, existing_entries):
    return _shared._cleanup_new_entries(extract_path, existing_entries, dir_mode=_LINUX_DIR_MODE)


def extract_archive(seven_zip_path, archive_path, extract_path, password="infected", try_multiple_passwords=False):
    return _shared.extract_archive(
        seven_zip_path,
        archive_path,
        extract_path,
        password=password,
        try_multiple_passwords=try_multiple_passwords,
        dir_mode=_LINUX_DIR_MODE,
    )


def extract_zip(
    zip_path,
    extract_path,
    password=b"infected",
    recursion_depth=1,
    try_multiple_passwords=False,
    recursive=True,
):
    return _shared.extract_zip(
        zip_path,
        extract_path,
        password=password,
        recursion_depth=recursion_depth,
        try_multiple_passwords=try_multiple_passwords,
        recursive=recursive,
        dir_mode=_LINUX_DIR_MODE,
    )


def extract_tar(archive_path, extract_path):
    return _shared.extract_tar(archive_path, extract_path, dir_mode=_LINUX_DIR_MODE)


def extract_compressed_stream(archive_path, extract_path):
    return _shared.extract_compressed_stream(archive_path, extract_path, dir_mode=_LINUX_DIR_MODE)


def attempt_multiple_passwords(options: dict, password: str) -> bool:
    return _shared.attempt_multiple_passwords(options, password, opt_multi_password=OPT_MULTI_PASSWORD)


def unrar_extractor(unrar_binary, extract_path, archive_path, password="infected", try_multiple_passwords=False):
    os.makedirs(extract_path, mode=_LINUX_DIR_MODE, exist_ok=True)
    existing_entries = set(os.listdir(extract_path))
    dest_arg = extract_path.rstrip("\\/") + os.sep
    passwords = _password_candidates(password, try_multiple_passwords)
    wrong_password = False
    last_error = ""

    for candidate in passwords:
        cmd = [unrar_binary, "x", "-y", "-o+", f"-p{candidate}", "--", archive_path, dest_arg]
        log.debug(cmd)
        p = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
        log.debug("%s - %s", p.stdout, p.stderr)
        combined = (p.stderr or b"") + (p.stdout or b"")
        combined_lower = combined.lower()
        if p.returncode == 11 or b"wrong password" in combined_lower or b"incorrect password" in combined_lower:
            wrong_password = True
            _cleanup_new_entries(extract_path, existing_entries)
            continue

        if p.returncode == 0:
            return os.listdir(extract_path)

        current_entries = set(os.listdir(extract_path))
        if current_entries - existing_entries:
            details = combined.decode(errors="replace").strip() or f"exit code {p.returncode}"
            log.warning(
                "unrar exited with code %s while extracting %s, continuing with extracted files: %s",
                p.returncode,
                archive_path,
                details,
            )
            return os.listdir(extract_path)

        last_error = combined.decode(errors="replace").strip() or f"exit code {p.returncode}"
        if try_multiple_passwords:
            _cleanup_new_entries(extract_path, existing_entries)

    if wrong_password:
        raise CuckooPackageError("Wrong password(s) provided")
    if last_error:
        raise CuckooPackageError(f"Unable to extract archive with unrar: {last_error}")

    return os.listdir(extract_path)


def upload_extracted_files(root, files_at_root):
    """
    Upload each file that was extracted, for further analysis
    """
    resolved_root = os.path.realpath(root)
    for entry in files_at_root:
        try:
            file_path = os.path.join(root, entry)
            resolved_path = os.path.realpath(file_path)
            if not is_within_root(resolved_root, resolved_path):
                log.warning("Skipping extracted file %s outside extraction root", entry)
                continue
            if not os.path.isfile(resolved_path):
                log.warning("Skipping non-regular extracted path %s", entry)
                continue
            log.info("Uploading %s to host", str(file_path))
            filename = f"files/{sha256_file(file_path)}"
            upload_to_host(file_path, filename, metadata=Path(entry).name, duplicated=False)
        except Exception as e:
            log.warning("Couldn't upload file %s to host %s", str(Path(entry).name), str(e))
