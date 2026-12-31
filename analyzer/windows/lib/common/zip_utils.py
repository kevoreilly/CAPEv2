import hashlib
import logging
import os
import shutil
import subprocess
from pathlib import Path

from lib.common.constants import OPT_MULTI_PASSWORD
from lib.common.exceptions import CuckooPackageError
from lib.common.hashing import hash_file
from lib.common.results import upload_to_host

try:
    from shared import archive_utils as _shared
except ImportError:
    from analyzer.shared import archive_utils as _shared

ARCHIVE_EXTENSIONS = _shared.ARCHIVE_EXTENSIONS
NON_RECURSIVE_CONTAINER_EXTENSIONS = _shared.NON_RECURSIVE_CONTAINER_EXTENSIONS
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
is_probable_archive = _shared.is_probable_archive
is_within_root = _shared.is_within_root
_cleanup_new_entries = _shared._cleanup_new_entries
extract_archive = _shared.extract_archive
is_overwritten = _shared.is_overwritten
get_infos = _shared.get_infos
get_zip_file_names = _shared.get_zip_file_names

log = logging.getLogger(__name__)

FILE_EXT_OF_INTEREST = [
    ".bat",
    ".cmd",
    ".dat",
    ".db",
    ".dll",
    ".doc",
    ".exe",
    ".html",
    ".js",
    ".jse",
    ".lnk",
    ".msi",
    ".ps1",
    ".scr",
    ".temp",
    ".tmp",
    ".vbe",
    ".vbs",
    ".wsf",
    ".xls",
]


def _safe_member_target(resolved_root: str, member_name: str):
    return _shared._safe_member_target(resolved_root, member_name, reject_colon=True)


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
        reject_colon=True,
    )


def extract_tar(archive_path, extract_path):
    return _shared.extract_tar(archive_path, extract_path, reject_colon=True)


def extract_compressed_stream(archive_path, extract_path):
    return _shared.extract_compressed_stream(archive_path, extract_path, reject_colon=True)


def attempt_multiple_passwords(options: dict, password: str) -> bool:
    return _shared.attempt_multiple_passwords(options, password, opt_multi_password=OPT_MULTI_PASSWORD)


def get_file_names(seven_zip_path, archive_path, password="infected", try_multiple_passwords=False):
    """Get the file names from archive file.
    @param seven_zip_path: path to 7z binary
    @param archive_path: archive file path
    @param password: archive password
    @param try_multiple_passwords: split password on ':' and try each
    @return: A list of file names
    """
    passwords = _password_candidates(password, try_multiple_passwords)

    for candidate in passwords:
        cmd = [seven_zip_path, "l", "-y", f"-p{candidate}", "-sccUTF-8", "--", archive_path]
        log.debug(cmd)
        p = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if "Wrong password" in (p.stdout + p.stderr):
            continue

        stdoutput_lines = p.stdout.splitlines()
        in_table = False
        items_under_header = False
        file_names = []
        name_col_index = 53
        for line in stdoutput_lines:
            if in_table:
                if "-----" in line:
                    if items_under_header:
                        items_under_header = False
                    else:
                        items_under_header = True
                        last_space = line.rfind(" ")
                        if last_space != -1:
                            name_col_index = last_space + 1
                    continue
                if items_under_header:
                    if len(line) > name_col_index:
                        file_name = line[name_col_index:].strip()
                        if file_name:
                            file_names.append(file_name)
            else:
                if all(
                    item.lower() in line.lower()
                    for item in (
                        "Date",
                        "Time",
                        "Attr",
                        "Size",
                        "Compressed",
                        "Name",
                    )
                ):
                    in_table = True
        return file_names

    return []


def extract_rar_with_rarfile(archive_path, extract_path, password="infected", try_multiple_passwords=False):
    """Extract a RAR archive using the optional Python rarfile library."""
    try:
        import rarfile
    except ImportError as e:
        raise CuckooPackageError("rarfile Python module not installed in guest") from e

    os.makedirs(extract_path, exist_ok=True)
    existing_entries = set(os.listdir(extract_path))
    resolved_root = os.path.realpath(extract_path)
    passwords = _password_candidates(password, try_multiple_passwords)

    try:
        archive = rarfile.RarFile(archive_path, "r")
    except rarfile.BadRarFile as e:
        raise CuckooPackageError("Invalid Rar file") from e
    except Exception as e:
        raise CuckooPackageError(f"Unable to open Rar file: {e}") from e

    with archive:
        needs_pw = False
        try:
            needs_pw = bool(archive.needs_password())
        except Exception:
            needs_pw = False

        candidates = passwords if needs_pw else [None]
        password_fail = False
        for candidate in candidates:
            try:
                if candidate is not None:
                    archive.setpassword(candidate)
                infos = archive.infolist()
                if not infos and needs_pw:
                    raise rarfile.RarWrongPassword("Wrong password for encrypted RAR headers")
                for info in infos:
                    if getattr(info, "is_symlink", lambda: False)():
                        log.warning("Skipping symlink entry in RAR archive: %s", info.filename)
                        continue
                    target_path = _safe_member_target(resolved_root, info.filename)
                    if target_path is None:
                        log.warning("Skipping unsafe RAR member path: %s", info.filename)
                        continue
                    if info.is_dir():
                        os.makedirs(target_path, exist_ok=True)
                        continue
                    parent_dir = os.path.dirname(target_path)
                    if parent_dir:
                        os.makedirs(parent_dir, exist_ok=True)
                    with archive.open(info, "r", pwd=candidate) as src, open(target_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                password_fail = False
                return
            except (rarfile.RarWrongPassword, rarfile.PasswordRequired) as e:
                log.debug("RAR password '%s' was unsuccessful: %s", candidate, e)
                _cleanup_new_entries(extract_path, existing_entries)
                password_fail = True
                continue
            except rarfile.BadRarFile as e:
                _cleanup_new_entries(extract_path, existing_entries)
                if needs_pw:
                    log.debug("RAR password '%s' failed header decryption: %s", candidate, e)
                    password_fail = True
                    continue
                raise CuckooPackageError("Invalid Rar file") from e
            except Exception as e:
                _cleanup_new_entries(extract_path, existing_entries)
                if "password" in str(e).lower():
                    password_fail = True
                    continue
                raise CuckooPackageError(f"Unable to extract Rar file: {e}") from e

        if password_fail:
            raise CuckooPackageError("Wrong password(s) provided")


def winrar_extractor(winrar_binary, extract_path, archive_path, password="infected", try_multiple_passwords=False):
    os.makedirs(extract_path, exist_ok=True)
    existing_entries = set(os.listdir(extract_path))
    dest_arg = extract_path.rstrip("\\/") + os.sep
    passwords = _password_candidates(password, try_multiple_passwords)
    wrong_password = False
    last_error = ""

    for candidate in passwords:
        cmd = [winrar_binary, "x", "-ibck", "-y", f"-p{candidate}", "--", archive_path, dest_arg]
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
                "WinRAR exited with code %s while extracting %s, continuing with extracted files: %s",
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
        raise CuckooPackageError(f"Unable to extract archive with WinRAR: {last_error}")

    return os.listdir(extract_path)


def get_interesting_files(file_names):
    """
    Using a regular expression that matches interesting file extensions, return interesting files
    """
    interesting_files = []

    for f in file_names:
        if any(f.lower().endswith(file_ext) for file_ext in FILE_EXT_OF_INTEREST):
            interesting_files.append(f)

    return interesting_files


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
            filename = f"files/{hash_file(hashlib.sha256, file_path)}"
            upload_to_host(file_path, filename, metadata=Path(entry).name, duplicated=False)
        except Exception as e:
            log.warning("Couldn't upload file %s to host %s", str(Path(entry).name), str(e))
