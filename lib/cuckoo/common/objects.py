# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import binascii
import contextlib
import copy
import hashlib
import logging
import mmap
import os
import struct
import subprocess
import time
from pathlib import Path
from typing import Any, Dict

from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_ROOT
from lib.cuckoo.common.defines import (
    PAGE_EXECUTE,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD,
    PAGE_NOACCESS,
    PAGE_READONLY,
    PAGE_READWRITE,
    PAGE_WRITECOPY,
)
from lib.cuckoo.common.integrations.clamav import get_clamav
from lib.cuckoo.common.integrations.magika import MAGIKA_ENABLED, magika_info
from lib.cuckoo.common.integrations.parse_pe import IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, PE_HEADER_LIMIT, IsPEImage
from lib.cuckoo.common.path_utils import magic_from_file, path_exists

try:
    # python-magic, not file-magic!
    import magic

    HAVE_MAGIC = True
except ImportError:
    HAVE_MAGIC = False

try:
    import pydeep

    HAVE_PYDEEP = True
except ImportError:
    HAVE_PYDEEP = False

try:
    import re2 as re
except ImportError:
    import re

try:
    import pefile

    HAVE_PEFILE = True
except ImportError:
    HAVE_PEFILE = False

try:
    import tlsh

    HAVE_TLSH = True
except ImportError:
    print("Missed dependency python-tlsh: uv sync --locked --no-install-project --inexact")
    HAVE_TLSH = False

try:
    import yara_x

    HAVE_YARA_X = True
except ImportError:
    HAVE_YARA_X = False
    yara_x = None

try:
    import yara

    if not int(yara.__version__[0]) >= 4:
        raise ImportError("Missed library. Run: uv sync --locked --no-install-project --inexact")
    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False
    yara = None

if not HAVE_YARA_X and not HAVE_YARA:
    print("Missed library: yara-x. Run: uv sync --locked --no-install-project --inexact")

log = logging.getLogger(__name__)

yara_error = {
    "1": "ERROR_INSUFFICIENT_MEMORY",
    "2": "ERROR_COULD_NOT_ATTACH_TO_PROCESS",
    "3": "ERROR_COULD_NOT_OPEN_FILE",
    "4": "ERROR_COULD_NOT_MAP_FILE",
    "6": "ERROR_INVALID_FILE",
    "7": "ERROR_CORRUPT_FILE",
    "8": "ERROR_UNSUPPORTED_FILE_VERSION",
    "9": "ERROR_INVALID_REGULAR_EXPRESSION",
    "10": "ERROR_INVALID_HEX_STRING",
    "11": "ERROR_SYNTAX_ERROR",
    "12": "ERROR_LOOP_NESTING_LIMIT_EXCEEDED",
    "13": "ERROR_DUPLICATED_LOOP_IDENTIFIER",
    "14": "ERROR_DUPLICATED_IDENTIFIER",
    "15": "ERROR_DUPLICATED_TAG_IDENTIFIER",
    "16": "ERROR_DUPLICATED_META_IDENTIFIER",
    "17": "ERROR_DUPLICATED_STRING_IDENTIFIER",
    "18": "ERROR_UNREFERENCED_STRING",
    "19": "ERROR_UNDEFINED_STRING",
    "20": "ERROR_UNDEFINED_IDENTIFIER",
    "21": "ERROR_MISPLACED_ANONYMOUS_STRING",
    "22": "ERROR_INCLUDES_CIRCULAR_REFERENCE",
    "23": "ERROR_INCLUDE_DEPTH_EXCEEDED",
    "24": "ERROR_WRONG_TYPE",
    "25": "ERROR_EXEC_STACK_OVERFLOW",
    "26": "ERROR_SCAN_TIMEOUT",
    "27": "ERROR_TOO_MANY_SCAN_THREADS",
    "28": "ERROR_CALLBACK_ERROR",
    "29": "ERROR_INVALID_ARGUMENT",
    "30": "ERROR_TOO_MANY_MATCHES",
    "31": "ERROR_INTERNAL_FATAL_ERROR",
    "32": "ERROR_NESTED_FOR_OF_LOOP",
    "33": "ERROR_INVALID_FIELD_NAME",
    "34": "ERROR_UNKNOWN_MODULE",
    "35": "ERROR_NOT_A_STRUCTURE",
    "36": "ERROR_NOT_INDEXABLE",
    "37": "ERROR_NOT_A_FUNCTION",
    "38": "ERROR_INVALID_FORMAT",
    "39": "ERROR_TOO_MANY_ARGUMENTS",
    "40": "ERROR_WRONG_ARGUMENTS",
    "41": "ERROR_WRONG_RETURN_TYPE",
    "42": "ERROR_DUPLICATED_STRUCTURE_MEMBER",
    "43": "ERROR_EMPTY_STRING",
    "44": "ERROR_DIVISION_BY_ZERO",
    "45": "ERROR_REGULAR_EXPRESSION_TOO_LARGE",
    "46": "ERROR_TOO_MANY_RE_FIBERS",
    "47": "ERROR_COULD_NOT_READ_PROCESS_MEMORY",
    "48": "ERROR_INVALID_EXTERNAL_VARIABLE_TYPE",
    "49": "ERROR_REGULAR_EXPRESSION_TOO_COMPLEX",
}

type_list = [
    "RAR self-extracting archive",
    "Nullsoft Installer self-extracting archive",
    "7-zip Installer data",
    "Inno Setup",
    "MSI Installer",
    "Microsoft Cabinet",  # ToDo add die support here
]


class PCAP:
    """PCAP base object."""

    def __init__(self, file_path):
        self.file_path = file_path


class URL:
    """URL base object."""

    def __init__(self, url):
        """@param url: URL"""
        self.url = url


class File:
    """Basic file object class with all useful utilities."""

    # ToDo python can be executed on windows too
    LINUX_TYPES = {"Bourne-Again", "POSIX shell script", "ELF"}  # , "Python"
    DARWIN_TYPES = {"Mach-O"}
    ANDROID_TYPES = {"Android package (APK)"}

    # The yara rules should not change during one Cuckoo run and as such we're
    # caching 'em. This dictionary is filled during init_yara().
    # ToDo find a way to get compiled YARA hash so we can loopup files if hash is the same
    yara_rules = {}
    yara_rules_hash = None
    yara_initialized = False
    # category -> time.monotonic() of the last failed forced recompile.
    # get_yara() forces a recompile when a category is missing; without this it
    # would force a full six-category recompile for every scanned file (~3s each
    # on a production ruleset). It is a BACKOFF, not a permanent skip: workers
    # run with max_tasks=0 (no recycling), so permanently disabling a category
    # after one transient failure -- rules mid-update, storage briefly
    # unreadable -- would silently return no matches for the rest of the run.
    yara_uncompilable = {}
    yara_recompile_backoff = 300
    # static fields which indicate whether the user has been
    # notified about missing dependencies already
    notified_yara = False
    notified_pydeep = False

    def __init__(self, file_path, guest_paths=None, file_name=None):
        """@param file_path: file path."""
        self.file_name = file_name
        self.file_path = file_path
        self.file_path_ansii = file_path if isinstance(file_path, str) else file_path.decode()
        self.guest_paths = guest_paths
        self.path_object = Path(self.file_path_ansii)

        # these will be populated when first accessed
        self._file_data = None
        self._crc32 = None
        self._md5 = None
        self._sha1 = None
        self._sha256 = None
        self._sha512 = None
        self._sha3_384 = None
        self._extended_hashes_calculated = False
        self._pefile = False
        self.file_type = None
        self._magika = None
        self.pe = None

    def get_name(self):
        """Get file name.
        @return: file name.
        """
        return self.file_name or Path(self.file_path).name

    def valid(self):
        return self.path_object.exists() and self.path_object.is_file() and self.path_object.stat().st_size

    def get_data(self):
        """Read file contents.
        @return: data.
        """
        return self.file_data

    def get_chunks(self, size=16):
        """Read file contents in chunks (generator)."""
        chunk_size = size * 1024
        with open(self.file_path, "rb") as fd:
            while True:
                chunk = fd.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    def apply_hashes(self, hashes: dict):
        """Populate cached hash attributes from a precomputed dict (e.g. streamed during upload)."""
        if not hashes:
            return self
        for key, attr in (
            ("crc32", "_crc32"),
            ("md5", "_md5"),
            ("sha1", "_sha1"),
            ("sha256", "_sha256"),
            ("sha512", "_sha512"),
            ("sha3_384", "_sha3_384"),
        ):
            if hashes.get(key):
                setattr(self, attr, hashes[key])
        return self

    def calc_sha256(self) -> str:
        """Calculate and cache only SHA256 using streaming file_digest without running slower hashers."""
        if not self._sha256:
            with open(self.file_path, "rb") as fd:
                self._sha256 = hashlib.file_digest(fd, "sha256").hexdigest()
        return self._sha256

    def calc_hashes(self, include_extended: bool = True):
        """Calculate all possible hashes for this file.

        Args:
            include_extended: When True (default), also compute SHA3-384 and TLSH.
                Set False when only SQL Sample columns (CRC32/MD5/SHA1/SHA256/SHA512) are needed.
        """
        crc = 0
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        compute_sha256 = not self._sha256
        sha256 = hashlib.sha256() if compute_sha256 else None
        sha512 = hashlib.sha512()
        sha3_384 = hashlib.sha3_384() if include_extended else None

        tlsh_hash = tlsh.Tlsh() if (include_extended and HAVE_TLSH) else None

        for chunk in self.get_chunks(size=1024):
            crc = binascii.crc32(chunk, crc)
            md5.update(chunk)
            sha1.update(chunk)
            if sha256 is not None:
                sha256.update(chunk)
            sha512.update(chunk)
            if sha3_384 is not None:
                sha3_384.update(chunk)
            if tlsh_hash is not None:
                tlsh_hash.update(chunk)

        self._crc32 = "".join(f"{(crc >> i) & 0xFF:02X}" for i in (24, 16, 8, 0))
        self._md5 = md5.hexdigest()
        self._sha1 = sha1.hexdigest()
        if sha256 is not None:
            self._sha256 = sha256.hexdigest()
        self._sha512 = sha512.hexdigest()
        if sha3_384 is not None:
            self._sha3_384 = sha3_384.hexdigest()
        if tlsh_hash is not None:
            with contextlib.suppress(ValueError):
                tlsh_hash.final()
                self._tlsh_hash = tlsh_hash.hexdigest()
        if include_extended:
            self._extended_hashes_calculated = True

    @property
    def file_data(self):
        if not self._file_data:
            if self.path_object.exists():
                self._file_data = self.path_object.read_bytes()
        return self._file_data

    def get_size(self):
        """Get file size.
        @return: file size.
        """
        return self.path_object.stat().st_size if self.path_object.exists() else 0

    def get_crc32(self):
        """Get CRC32.
        @return: CRC32.
        """
        if not self._crc32:
            self.calc_hashes()
        return self._crc32

    def get_md5(self):
        """Get MD5.
        @return: MD5.
        """
        if not self._md5:
            self.calc_hashes()
        return self._md5

    def get_sha1(self):
        """Get SHA1.
        @return: SHA1.
        """
        if not self._sha1:
            self.calc_hashes()
        return self._sha1

    def get_sha256(self):
        """Get SHA256.
        @return: SHA256.
        """
        if not self._sha256:
            self.calc_hashes()
        return self._sha256

    def get_sha512(self):
        """
        Get SHA512.
        @return: SHA512.
        """
        if not self._sha512:
            self.calc_hashes()
        return self._sha512

    def get_sha3_384(self):
        """
        Get SHA3_384.
        @return: SHA3_384.
        """
        if not self._sha3_384:
            self.calc_hashes()
        return self._sha3_384

    def get_ssdeep(self):
        """Get SSDEEP.
        @return: SSDEEP.
        """
        if not HAVE_PYDEEP:
            if not File.notified_pydeep:
                File.notified_pydeep = True
                log.warning("Unable to import pydeep (install with `pip3 install pydeep`)")
            return None

        try:
            return pydeep.hash_file(self.file_path).decode()
        except Exception:
            return None

    def get_content_type(self):
        """Get MIME content file type (example: image/jpeg).
        @return: file content type.
        """
        file_type = None
        if self.path_object.exists():
            if HAVE_MAGIC:
                file_type = magic_from_file(self.file_path_ansii, magic_module=magic)
                if not file_type:
                    file_type = magic_from_file(self.file_path, mime=True, magic_module=magic)

            if file_type is None:
                try:
                    p = subprocess.Popen(
                        ["file", "-b", "-L", "--mime-type", self.file_path], text=True, stdout=subprocess.PIPE
                    )
                    file_type = p.stdout.read().strip()
                except Exception as e:
                    log.exception(e)

        return file_type

    def get_type(self):
        """Get MIME file type.
        @return: file type.
        """
        if self.file_type:
            return self.file_type
        if self.file_path:
            try:
                # IsPEImage only inspects up to PE_HEADER_LIMIT + 256 bytes; avoid reading multi-GB files into RAM.
                header_size = PE_HEADER_LIMIT + 256
                if self._file_data:
                    header = self._file_data[:header_size]
                elif self.path_object.is_file():
                    with open(self.file_path, "rb") as fd:
                        header = fd.read(header_size)
                else:
                    header = b""
                if IsPEImage(header):
                    self._pefile = True
                    if HAVE_PEFILE:
                        try:
                            if self._file_data:
                                self.pe = pefile.PE(data=self._file_data, fast_load=True)
                            else:
                                self.pe = pefile.PE(self.file_path_ansii, fast_load=True)
                        except pefile.PEFormatError:
                            self.file_type = "PE image for MS Windows"
                            log.debug("Unable to instantiate pefile on image: %s", self.file_path)
                        emulated_isa = {IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386}
                        if self.pe and self.pe.FILE_HEADER.Machine in emulated_isa:
                            is_dll = self.pe.is_dll()
                            is_x64 = self.pe.FILE_HEADER.Machine == IMAGE_FILE_MACHINE_AMD64
                            gui_type = "console" if self.pe.OPTIONAL_HEADER.Subsystem == 3 else "GUI"
                            dotnet_string = ""
                            with contextlib.suppress(AttributeError, IndexError):
                                dotnet_string = (
                                    " Mono/.Net assembly"
                                    if self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                                        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
                                    ].VirtualAddress
                                    != 0
                                    else ""
                                )
                            # Emulate magic for now
                            if is_dll and is_x64:
                                self.file_type = f"PE32+ executable (DLL) (GUI) x86-64{dotnet_string}, for MS Windows"
                            elif is_dll:
                                self.file_type = f"PE32 executable (DLL) (GUI) Intel 80386{dotnet_string}, for MS Windows"
                            elif is_x64:
                                self.file_type = f"PE32+ executable ({gui_type}) x86-64{dotnet_string}, for MS Windows"
                            else:
                                self.file_type = f"PE32 executable ({gui_type}) Intel 80386{dotnet_string}, for MS Windows"
                            log.debug("file type set using basic heuristics for: %s", self.file_path)
                    elif not File.notified_pefile:
                        File.notified_pefile = True
                        log.warning("Unable to import pefile (install with `pip3 install pefile`)")
            except Exception as e:
                log.exception(e)
        if not self.file_type:
            self.file_type = self.get_content_type()

        return self.file_type

    def get_magika(self):
        """Get the Google Magika content type prediction.
        Enable in: processing.conf -> [magika] -> enabled

        Reported alongside, never instead of, get_type(): the libmagic
        verdict is left untouched so both are visible and comparable.

        @return: dict with label/description/mime_type/group/score, or {}.
        """
        if self._magika is None:
            self._magika = magika_info(self.file_path_ansii)
        return self._magika

    def _yara_encode_string(self, yara_string):
        # Beware, spaghetti code ahead.
        if not isinstance(yara_string, bytes):
            return yara_string
        try:
            new = yara_string.decode()
        except UnicodeDecodeError:
            # yara_string = binascii.hexlify(yara_string.lstrip("uU")).upper()
            yara_string = binascii.hexlify(yara_string).upper()
            yara_string = b" ".join(yara_string[i : i + 2] for i in range(0, len(yara_string), 2))
            new = f"{{ {yara_string.decode()} }}"

        return new

    @classmethod
    def init_yara(cls, raise_exception: bool = False, force: bool = False):
        """Generates index for yara signatures.

        Idempotent — safe to call multiple times. Compiling the full ruleset
        is ~3s and the result is cached on the class for the lifetime of the
        process, so subsequent calls short-circuit unless `force=True` is
        passed (used after a yara-rule update). Without this guard, repeated
        callers (e.g. some integration paths that didn't go through the
        get_yara() wrapper) re-compiled all six categories on every call."""

        if not HAVE_YARA and not HAVE_YARA_X:
            return

        if cls.yara_initialized and not force:
            return

        categories = ("binaries", "urls", "memory", "CAPE", "macro", "monitor")
        log.debug("Initializing Yara...")

        # Generate root directory for yara rules.
        yara_root = os.path.join(CUCKOO_ROOT, "data", "yara")
        custom_yara_root = os.path.join(CUCKOO_ROOT, "custom", "yara")

        # Collect all rule files for hashing to ensure determinism
        all_rule_files = []
        for category in categories:
            for path in (yara_root, custom_yara_root):
                root_path = os.path.join(path, category)
                if not path_exists(root_path):
                    continue
                for root, _, filenames in os.walk(root_path, followlinks=True):
                    if root.endswith("deprecated"):
                        continue
                    for filename in filenames:
                        if filename.endswith((".yar", ".yara")):
                            all_rule_files.append(os.path.join(root, filename))

        hasher = hashlib.sha256()
        for filepath in sorted(all_rule_files):
            hasher.update(Path(filepath).read_bytes())
        cls.yara_rules_hash = hasher.hexdigest()

        # Loop through all categories.
        for category in categories:
            rules, indexed = {}, []
            # Check if there is a directory for the given category.
            for path in (yara_root, custom_yara_root):
                root_path = os.path.join(path, category)
                if not path_exists(root_path):
                    log.warning("Missing Yara directory: %s?", root_path)
                    continue

                for root, _, filenames in os.walk(root_path, followlinks=True):
                    if root.endswith("deprecated"):
                        continue
                    for filename in sorted(filenames):
                        if not filename.endswith((".yar", ".yara")):
                            continue
                        filepath = os.path.join(root, filename)
                        rules[f"rule_{category}_{len(rules)}"] = filepath
                        indexed.append(filename)

            # Need to define each external variable that will be used in the
            # future. Otherwise Yara will complain.
            externals = {"filename": ""}

            for _ in range(len(rules) + 1):
                if HAVE_YARA_X:
                    compiler = yara_x.Compiler(relaxed_re_syntax=True)
                    for ext_k, ext_v in externals.items():
                        compiler.define_global(ext_k, ext_v)
                    for name, path in rules.items():
                        try:
                            with open(path, "r") as f:
                                compiler.new_namespace(name)
                                compiler.add_source(f.read())
                        except yara_x.CompileError as err:
                            if raise_exception:
                                log.error("Yara problem: %s - Error: %s", name, str(err))
                                raise yara_x.CompileError

                            bad_rule_path = rules[name]
                            bad_rule_name = os.path.basename(bad_rule_path)
                            log.error("Can't compile YARA rule: %s. Error: %s", bad_rule_path, str(err))

                            del rules[name]
                            if bad_rule_name in indexed:
                                indexed.remove(bad_rule_name)

                            # Break the inner for loop to retry with pruned rules
                            break
                    else:
                        # This runs if the inner for loop finishes WITHOUT break (no errors)
                        compiled_rules = compiler.build()
                        # Cache the compiled Rules, NOT a Scanner. yara_x.Scanner is
                        # unsendable: PyO3 panics with "Scanner is unsendable, but sent
                        # to another thread" if one is touched off its constructing
                        # thread, and writes an unraisable RuntimeError if one is
                        # DROPPED off it (which happens on fork, and at shutdown for
                        # daemon threads -- so caching a Scanner per-thread does not
                        # help either). Rules is sendable; get_yara() builds the
                        # Scanner on the thread that scans.
                        cls.yara_rules[category] = compiled_rules
                        if category == "memory":
                            index_memory = os.path.join(yara_root, "index_memory.yarc")
                            with open(index_memory, "wb") as f:
                                compiled_rules.serialize_into(f)
                        break
                    # If we reached here, it means we hit a 'break' in the inner loop (an error occurred)
                    # The outer 'for _ in range' will retry.
                    continue

                elif HAVE_YARA:
                    try:
                        compiled_rules = yara.compile(filepaths=rules, externals=externals)
                        cls.yara_rules[category] = compiled_rules
                        if category == "memory":
                            index_memory = os.path.join(yara_root, "index_memory.yarc")
                            try:
                                compiled_rules.save(index_memory)
                            except yara.Error as e:
                                if "could not open file" in str(e):
                                    log.info("Can't write index_memory.yarc. Did you starting it with correct user?")
                                else:
                                    log.error(e)
                        break
                    except yara.SyntaxError as e:
                        bad_rule = f"{str(e).split('.yar', 1)[0]}.yar"
                        log.debug(
                            "Trying to disable rule: %s. Can't compile it. Ensure that your YARA is properly installed.", bad_rule
                        )
                        if os.path.basename(bad_rule) not in indexed:
                            break
                        for k, v in rules.items():
                            if v == bad_rule:
                                del rules[k]
                                indexed.remove(os.path.basename(bad_rule))
                                log.error(
                                    "Can't compile YARA rule: %s. Maybe is bad yara but can be missing YARA's module.", bad_rule
                                )
                                break
                    except yara.Error as e:
                        log.error("There was a syntax error in one or more Yara rules: %s", e)
                        break
            else:
                log.error("Failed to compile any Yara rules for category: %s", category)

            indexed = sorted(indexed)

            for entry in indexed:
                if (category, entry) == indexed[-1]:
                    log.debug("\t `-- %s %s", category, entry)
                else:
                    log.debug("\t |-- %s %s", category, entry)
        cls.yara_rules_hash = hasher.hexdigest()
        cls.yara_initialized = True
        # Any category that compiled this time is healthy again, so drop its
        # backoff. Dropping only what actually compiled (rather than clearing the
        # whole record) matters when SEVERAL categories are broken: clearing would
        # make each one forget the others and force a fresh full recompile on
        # every alternating call.
        # Snapshot the keys first: yara_rules is class-level and two threads can
        # be inside a forced init at once (get_yara's fallback triggers one), so
        # iterating it directly can raise "dictionary changed size during
        # iteration". Snapshotting also keeps categories that were injected
        # outside the built-in list, which iterating `categories` would miss.
        for compiled_category in tuple(cls.yara_rules):
            cls.yara_uncompilable.pop(compiled_category, None)

    @staticmethod
    def _load_yara_limits(processing_cfg=None):
        """Read YARA match-string caps from cuckoo.conf [processing] (0 = unlimited)."""
        default_strings = 100
        default_bytes = 512
        try:
            cfg = processing_cfg if processing_cfg is not None else Config().processing
            max_strings = int(cfg.get("yara_max_strings_per_rule", default_strings))
            max_bytes = int(cfg.get("yara_max_string_bytes", default_bytes))
            return max(0, max_strings), max(0, max_bytes)
        except Exception:
            return default_strings, default_bytes

    MAX_YARA_STRINGS_PER_RULE, MAX_YARA_STRING_BYTES = _load_yara_limits.__func__()

    def get_yara(self, category="binaries", externals=None):
        """Get Yara signatures matches.
        @return: matched Yara signatures.
        """
        if not HAVE_YARA_X and HAVE_YARA:
            try:
                # Version check: must be >= 4.3
                v = yara.__version__.split(".")
                if int(v[0]) < 4 or (int(v[0]) == 4 and int(v[1]) < 3):
                    log.error(
                        "You using outdated YARA version: %s. Install yara-x via: uv sync --locked --no-install-project --inexact",
                        yara.__version__,
                    )
                    return []
            except (ValueError, IndexError):
                log.warning("Could not parse YARA version: %s", yara.__version__)

        if not File.yara_initialized:
            File.init_yara()

        if not os.path.exists(self.file_path) or not os.path.getsize(self.file_path):
            log.debug("YARA scan ignored, file is empty: %s", self.file_path)
            return []

        if externals is None:
            externals = {"filename": os.path.basename(self.file_path)}

        results = []
        try:
            rules = self.yara_rules.get(category)
            if not rules:
                # Category not compiled. This happens when another caller replaced/limited the
                # class-level yara_rules (e.g. a test injecting a single custom category) or a
                # prior init only partially compiled: the init_yara() idempotency guard then
                # short-circuits and leaves this category missing. Force ONE full recompile
                # before giving up so a live category is never silently skipped (returning []
                # here would look like "no matches" and hide the misconfiguration).
                last_failure = File.yara_uncompilable.get(category)
                if last_failure is not None and time.monotonic() - last_failure < File.yara_recompile_backoff:
                    # Recently forced a recompile for this category and it still
                    # produced nothing. Back off rather than paying another full
                    # recompile for every remaining file in the task.
                    return []
                File.init_yara(force=True)
                rules = self.yara_rules.get(category)
                if not rules:
                    File.yara_uncompilable[category] = time.monotonic()
                    log.warning(
                        "Yara category '%s' produced no rules after a forced recompile; backing off for %ss "
                        "before retrying it.",
                        category,
                        File.yara_recompile_backoff,
                    )
                    return []

            if HAVE_YARA_X:
                # Built here, on the scanning thread, and deliberately not cached
                # anywhere that outlives the scan -- see init_yara().
                scanner = yara_x.Scanner(rules)
                for ext_k, ext_v in externals.items():
                    with contextlib.suppress(ValueError):
                        scanner.set_global(ext_k, ext_v)
                yara_results = scanner.scan_file(self.file_path)
                file_size = len(self._file_data) if self._file_data else os.path.getsize(self.file_path)
                with contextlib.ExitStack() as stack:
                    fd = None
                    if not self._file_data and yara_results.matching_rules:
                        fd = stack.enter_context(open(self.file_path, "rb"))
                    for match in yara_results.matching_rules:
                        strings = []
                        seen_strings = set()
                        addresses = {}
                        max_strings = self.MAX_YARA_STRINGS_PER_RULE
                        max_bytes = self.MAX_YARA_STRING_BYTES
                        for yara_string in match.patterns:
                            pattern_matches = yara_string.matches
                            if not pattern_matches:
                                continue
                            ident = yara_string.identifier.strip("$")
                            if max_strings > 0 and len(strings) >= max_strings:
                                addresses[ident] = pattern_matches[-1].offset
                                continue
                            for x in pattern_matches:
                                addresses[ident] = x.offset
                                if max_strings > 0 and len(strings) >= max_strings:
                                    addresses[ident] = pattern_matches[-1].offset
                                    break
                                matched_bytes = b""
                                if x.offset >= 0 and x.length > 0 and file_size >= x.offset + x.length:
                                    read_len = min(x.length, max_bytes) if max_bytes > 0 else x.length
                                    if self._file_data:
                                        matched_bytes = self._file_data[x.offset : x.offset + read_len]
                                    elif fd is not None:
                                        fd.seek(x.offset)
                                        matched_bytes = fd.read(read_len)
                                    if getattr(x, "xor_key", None) is not None:
                                        matched_bytes = bytes(b ^ x.xor_key for b in matched_bytes)
                                y_string = self._yara_encode_string(matched_bytes)
                                if y_string not in seen_strings:
                                    seen_strings.add(y_string)
                                    strings.append(y_string)
                        results.append(
                            {
                                "name": match.identifier,
                                "meta": dict(match.metadata),
                                "strings": strings,
                                "addresses": addresses,
                            }
                        )
            elif HAVE_YARA:
                for match in rules.match(self.file_path_ansii, externals=externals):
                    strings = []
                    seen_strings = set()
                    addresses = {}
                    max_strings = self.MAX_YARA_STRINGS_PER_RULE
                    max_bytes = self.MAX_YARA_STRING_BYTES
                    for yara_string in match.strings:
                        instances = yara_string.instances
                        if not instances:
                            continue
                        ident = yara_string.identifier.strip("$")
                        if max_strings > 0 and len(strings) >= max_strings:
                            addresses[ident] = instances[-1].offset
                            continue
                        for x in instances:
                            # ToDo Review of optimized
                            addresses[ident] = x.offset
                            if max_strings > 0 and len(strings) >= max_strings:
                                addresses[ident] = instances[-1].offset
                                break
                            matched_data = x.matched_data[:max_bytes] if max_bytes > 0 else x.matched_data
                            y_string = self._yara_encode_string(matched_data)
                            if y_string not in seen_strings:
                                seen_strings.add(y_string)
                                strings.append(y_string)
                    results.append(
                        {
                            "name": match.rule,
                            "meta": match.meta,
                            "strings": strings,
                            "addresses": addresses,
                        }
                    )
        except Exception as e:
            if HAVE_YARA and isinstance(e, yara.Error):
                errcode = str(e).rsplit(maxsplit=1)[-1]
                if errcode in yara_error:
                    log.exception("Unable to match Yara signatures for %s: %s", self.file_path, yara_error[errcode])
                else:
                    log.exception("Unable to match Yara signatures for %s: unknown code %s", self.file_path, errcode)
            elif HAVE_YARA_X and isinstance(e, (yara_x.CompileError, yara_x.ScanError, yara_x.TimeoutError)):
                log.exception("Unable to match Yara signatures (yara-x) for %s: %s", self.file_path, e)
            else:
                log.exception("Unable to match Yara signatures for %s: %s", self.file_path, e)

        return results

    cape_name_regex = re.compile(r" (?:payload|config|loader|strings)$", re.I)

    @classmethod
    def yara_hit_provides_detection(cls, hit: Dict[str, Any]) -> bool:
        cape_type = hit["meta"].get("cape_type", "")
        return bool(cls.cape_name_regex.search(cape_type))

    @classmethod
    def get_cape_name_from_yara_hit(cls, hit: Dict[str, Any]) -> str:
        """Use the cape_type as defined in the metadata for the yara hit
        (e.g. "SocGholish Payload") and return the part before
        "Loader", "Payload", "Config", or "Strings"
        """
        return cls.get_cape_name_from_cape_type(hit["meta"].get("cape_type", ""))

    @classmethod
    def get_cape_name_from_cape_type(cls, cape_type: str) -> str:
        """Return the part of the cape_type (e.g. "SocGholish Payload") preceding
        " Payload", " Config", " Loader", or " Strings"
        """
        if bool(cls.cape_name_regex.search(cape_type)):
            return cls.cape_name_regex.sub("", cape_type)
        else:
            return ""

    def get_tlsh(self):
        """
        Get TLSH.
        @return: TLSH.
        """
        if not self._extended_hashes_calculated and self.path_object.is_file():
            self.calc_hashes(include_extended=True)
        return getattr(self, "_tlsh_hash", None)

    def get_rh_hash(self):
        if not self.pe:
            return None

        # source https://github.com/RichHeaderResearch/RichPE/blob/master/richpe.py#L34
        rich_header = self.pe.parse_rich_header()
        if rich_header is None:
            return None

        # Get list of @Comp.IDs and counts from Rich header
        # Elements in rich_fields at even indices are @Comp.IDs
        # Elements in rich_fields at odd indices are counts
        rich_fields = rich_header.get("values")
        if len(rich_fields) % 2 != 0:
            return None

        # The RichPE hash of a file is computed by computing the md5 of specific
        # metadata within  the Rich header and the PE header
        md5 = hashlib.md5()

        # Update hash using @Comp.IDs and masked counts from Rich header
        while len(rich_fields):
            compid = rich_fields.pop(0)
            count = rich_fields.pop(0)
            mask = 2 ** (count.bit_length() // 2 + 1) - 1
            count |= mask
            md5.update(struct.pack("<L", compid))
            md5.update(struct.pack("<L", count))

        # Update hash using metadata from the PE header
        md5.update(struct.pack("<L", self.pe.FILE_HEADER.Machine))
        md5.update(struct.pack("<L", self.pe.FILE_HEADER.Characteristics))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.Subsystem))
        md5.update(struct.pack("<B", self.pe.OPTIONAL_HEADER.MajorLinkerVersion))
        md5.update(struct.pack("<B", self.pe.OPTIONAL_HEADER.MinorLinkerVersion))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.MajorOperatingSystemVersion))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.MinorOperatingSystemVersion))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.MajorImageVersion))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.MinorImageVersion))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.MajorSubsystemVersion))
        md5.update(struct.pack("<L", self.pe.OPTIONAL_HEADER.MinorSubsystemVersion))

        # Close PE file and return RichPE hash digest
        return md5.hexdigest()

    def is_sfx(self):
        filetype = self.get_content_type()
        return any([ftype in filetype for ftype in type_list])

    def get_all_hashes(self):
        return {
            "crc32": self.get_crc32(),
            "md5": self.get_md5(),
            "sha1": self.get_sha1(),
            "sha256": self.get_sha256(),
            "sha512": self.get_sha512(),
            "rh_hash": self.get_rh_hash(),
            "ssdeep": self.get_ssdeep(),
            "tlsh": self.get_tlsh(),
            "sha3_384": self.get_sha3_384(),
        }

    def get_all(self):
        """Get all information available.
        @return: information dict.
        """

        infos = {
            "name": self.get_name(),
            "path": self.file_path,
            "guest_paths": self.guest_paths,
            "size": self.get_size(),
            "crc32": self.get_crc32(),
            "md5": self.get_md5(),
            "sha1": self.get_sha1(),
            "sha256": self.get_sha256(),
            "sha512": self.get_sha512(),
            "rh_hash": self.get_rh_hash(),
            "ssdeep": self.get_ssdeep(),
            "type": self.get_type(),
            "yara": self.get_yara(),
            "cape_yara": self.get_yara(category="CAPE"),
            "clamav": get_clamav(self.file_path),
            "tlsh": self.get_tlsh(),
            "sha3_384": self.get_sha3_384(),
        }

        # Sits alongside (below) "type" for every category that goes through
        # File.get_all(): target, dropped, procdumps, CAPE payloads, extracted
        # files, suricata files and process memory dumps. Absent -- not empty
        # -- when magika is disabled or returns nothing, so the UI row simply
        # does not render.
        if MAGIKA_ENABLED:
            magika_result = self.get_magika()
            if magika_result:
                infos["magika"] = magika_result

        return infos, self.pe

    def get_platform(self):
        retval = "windows"
        ftype = self.get_type()
        if isinstance(ftype, str):
            # ToDo check if linux enabled
            if any(x in ftype for x in File.LINUX_TYPES):
                retval = "linux"
            elif any(x in ftype for x in File.DARWIN_TYPES):
                retval = "darwin"
            elif any(x in ftype for x in File.ANDROID_TYPES):
                retval = "android"
        return retval

    def predict_arch(self):
        ftype = self.get_type()
        if isinstance(ftype, str):
            if "ARM" in ftype or "arm executable" in ftype or "Aarch64" in ftype:
                return "arm"
            elif "MIPSEL" in ftype:
                return "mipsel"
            elif "MIPS" in ftype:
                return "mips"
            elif "SPARC" in ftype:
                return "sparc"
            elif "PowerPC" in ftype:
                return "powerpc"
            elif "PE32+" in ftype or "64-bit" in ftype or "x86-64" in ftype:
                return "x64"
            elif "PE32" in ftype or "32-bit" in ftype or "x86" in ftype or "80386" in ftype:
                return "x86"
        return None


class Static(File):
    pass


class ProcDump:
    def __init__(self, dump_file, pretty=False):
        self._dumpfile = open(dump_file, "rb")
        self.dumpfile = mmap.mmap(self._dumpfile.fileno(), 0, access=mmap.ACCESS_READ)
        self.address_space = self.parse_dump()
        self.protmap = {
            PAGE_NOACCESS: "NOACCESS",
            PAGE_READONLY: "R",
            PAGE_READWRITE: "RW",
            PAGE_WRITECOPY: "RWC",
            PAGE_EXECUTE: "X",
            PAGE_EXECUTE_READ: "RX",
            PAGE_EXECUTE_READWRITE: "RWX",
            PAGE_EXECUTE_WRITECOPY: "RWXC",
        }

    def __del__(self):
        self.close()

    def close(self):
        if self.dumpfile:
            self.dumpfile.close()
            self.dumpfile = None
        if self._dumpfile:
            self._dumpfile.close()
            self._dumpfile = None

    def _prot_to_str(self, prot):
        if prot & PAGE_GUARD:
            return "G"
        prot &= 0xFF
        return self.protmap.get(prot, "UNKNOWN")

    def pretty_print(self):
        new_addr_space = copy.deepcopy(self.address_space)
        for map in new_addr_space:
            map["start"] = f"0x{map['start']:08x}"
            map["end"] = f"0x{map['end']:08x}"
            map["size"] = f"0x{map['size']:08x}"
            if map["prot"] is None:
                map["prot"] = "Mixed"
            else:
                map["prot"] = self._prot_to_str(map["prot"])
            for chunk in map["chunks"]:
                chunk["start"] = f"0x{chunk['start']:08x}"
                chunk["end"] = f"0x{chunk['end']:08x}"
                chunk["size"] = f"0x{chunk['size']:08x}"
                chunk["prot"] = self._prot_to_str(chunk["prot"])
        return new_addr_space

    def _coalesce_chunks(self, chunklist):
        low = chunklist[0]["start"]
        high = chunklist[-1]["end"]
        prot = chunklist[0]["prot"]
        PE = chunklist[0]["PE"]
        for chunk in chunklist:
            if chunk["prot"] != prot:
                prot = None
        return {"start": low, "end": high, "size": high - low, "prot": prot, "PE": PE, "chunks": chunklist}

    def parse_dump(self):
        f = self.dumpfile
        address_space = []
        curchunk = []
        lastend = 0
        while True:
            data = f.read(24)
            if data == b"":
                break
            addr, size, mem_state, mem_type, mem_prot = struct.unpack("QIIII", data)
            offset = f.tell()
            if addr != lastend and len(curchunk):
                address_space.append(self._coalesce_chunks(curchunk))
                curchunk = []
            lastend = addr + size
            alloc = {
                "start": addr,
                "end": addr + size,
                "size": size,
                "prot": mem_prot,
                "state": mem_state,
                "type": mem_type,
                "offset": offset,
                "PE": False,
            }

            try:
                if f.read(2) == b"MZ":
                    alloc["PE"] = True
                f.seek(size - 2, 1)
            except Exception:
                break
            curchunk.append(alloc)
        if len(curchunk):
            address_space.append(self._coalesce_chunks(curchunk))

        f.seek(0)

        return address_space

    def get_data(self, addr, size):
        for map in self.address_space:
            if addr < map["start"] or addr >= map["end"]:
                continue
            for chunk in map["chunks"]:
                if addr < chunk["start"] or addr >= chunk["end"]:
                    continue
                maxsize = chunk["start"] + chunk["size"] - addr
                if size > maxsize:
                    size = maxsize
                self.dumpfile.seek(chunk["offset"] + addr - chunk["start"])
                return self.dumpfile.read(size)

    def search(self, regex, flags=0, all=False):
        if all:
            result = {"detail": []}
            matches = []
            for map in self.address_space:
                for chunk in map["chunks"]:
                    self.dumpfile.seek(chunk["offset"])
                    match = re.finditer(regex, self.dumpfile.read(chunk["end"] - chunk["start"]), flags)
                    thismatch = []
                    with contextlib.suppress(StopIteration):
                        while True:
                            m = next(match)
                            thismatch.append(m)
                            matches.append(m.group(0))
                    if thismatch:
                        result["detail"].append({"match": thismatch, "chunk": chunk})
            result["matches"] = matches
            return result
        else:
            for map in self.address_space:
                for chunk in map["chunks"]:
                    self.dumpfile.seek(chunk["offset"])
                    match = re.search(regex, self.dumpfile.read(chunk["end"] - chunk["start"]), flags)
                    if match:
                        return {"match": match, "chunk": chunk}
