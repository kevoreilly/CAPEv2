import logging
import ntpath
import os
import zipfile

from lib.common.abstracts import Package
from lib.common.common import check_file_extension
from lib.common.constants import OPT_ARGUMENTS
from lib.common.exceptions import CuckooPackageError

log = logging.getLogger(__name__)

# CONFIGURATION - allow non installed nodejs
# Best practice: Keep filenames in one place
# Grab a copy of https://nodejs.org/download/release/latest-v25.x/node-v25.2.1-win-x64.zip or another version of your interest
# Store it in extras as nodejs.zip
NODE_ZIP_NAME = "nodejs.zip"
NODE_DIR_NAME = "nodejs"
JS_EXTENSIONS = (".js", ".mjs", ".cjs")


def _is_safe_zip_member(extract_root: str, member_name: str) -> bool:
    """Return True if *member_name* resolves strictly inside *extract_root*."""
    if not member_name or member_name.startswith(("/", "\\")):
        return False
    drive, _ = ntpath.splitdrive(member_name)
    if drive:
        return False
    parts = member_name.replace("\\", "/").split("/")
    if ".." in parts:
        return False
    real_root = os.path.realpath(extract_root)
    real_target = os.path.realpath(os.path.join(real_root, *parts))
    try:
        return os.path.normcase(os.path.commonpath((real_root, real_target))) == os.path.normcase(real_root)
    except ValueError:
        return False


def script_path(path, extensions):
    """Keep a supported script extension; give anything else the first one."""
    if os.path.splitext(path)[-1].lower() in extensions:
        return path
    return check_file_extension(path, extensions[0])


def setup_node_environment():
    """
    Attempts to unzip a portable Node environment.
    Returns: (path_to_node_exe, None) on success (None, error_message) on failure
    """
    return setup_portable_runtime(NODE_ZIP_NAME, NODE_DIR_NAME, "node.exe", "Node")


def setup_portable_runtime(zip_name, dir_name, exe_name, label):
    """
    Attempts to unzip a portable runtime from extras/<zip_name> into
    %USERPROFILE%/AppData/Local/app/<dir_name> and put the folder holding <exe_name> on PATH.
    Returns: (path_to_exe, None) on success (None, error_message) on failure
    """
    try:
        # Determine paths
        user_profile = os.environ.get("USERPROFILE", "C:\\Users\\Admin")
        install_path = os.path.join(user_profile, "AppData", "Local", "app")

        # Look for zip in absolute path relative to current execution or fixed 'extras'
        # Assuming 'extras' is in the current working dir of the analyzer
        node_zip_path = os.path.abspath(os.path.join("extras", zip_name))
        node_bin_path = os.path.join(install_path, dir_name)

        if not os.path.exists(node_zip_path):
            return None, f"Zip not found at {node_zip_path}"

        node_exe_path = None

        # 1. Open Zip and Find node.exe BEFORE extracting
        with zipfile.ZipFile(node_zip_path, "r") as z:
            # Find the internal path to node.exe
            # This works for both "node.exe" (root) and "node-v25.../node.exe" (subfolder)
            node_candidates = [
                member.filename
                for member in z.infolist()
                if not member.is_dir() and os.path.basename(member.filename.replace("\\", "/")).lower() == exe_name
            ]
            node_internal_path = min(node_candidates, key=lambda p: p.replace("\\", "/").count("/")) if node_candidates else None

            if not node_internal_path:
                return None, f"Archive does not contain {exe_name}"

            # 2. Extract
            # We extract to a specific folder to avoid cluttering if it's a "root-files" zip
            # We use the zip name (minus extension) as a container folder
            extract_path = node_bin_path

            # Security: Validate node.exe member path before constructing target path.
            if not _is_safe_zip_member(extract_path, node_internal_path):
                return None, f"Aborting extraction. Zip contains potentially malicious path: {node_internal_path}"

            # 3. Construct the full path
            # extract_path + internal_path_inside_zip
            # e.g. C:\Apps\node-v25\ + node-v25-win-x64/node.exe
            node_exe_path = os.path.join(extract_path, *node_internal_path.replace("\\", "/").split("/"))

            # Normalizing path separators (fixes mix of / and \)
            node_exe_path = os.path.normpath(node_exe_path)

            if not os.path.isfile(node_exe_path):
                # Security: Check for path traversal before extraction.
                for member in z.infolist():
                    if not _is_safe_zip_member(extract_path, member.filename):
                        return None, f"Aborting extraction. Zip contains potentially malicious path: {member.filename}"

                os.makedirs(extract_path, exist_ok=True)
                log.info("Extracting to %s...", extract_path)
                z.extractall(extract_path)

        # 4. Final Verification and Env Setup
        if node_exe_path and os.path.isfile(node_exe_path):
            # Add the folder containing node.exe to PATH
            node_dir = os.path.dirname(node_exe_path)
            current_path = os.environ.get("PATH", "")
            path_entries = [os.path.normcase(p) for p in current_path.split(os.pathsep) if p]
            if os.path.normcase(node_dir) not in path_entries:
                os.environ["PATH"] = f"{node_dir}{os.pathsep}{current_path}" if current_path else node_dir

            return node_exe_path, None
        else:
            return None, f"Extraction finished but {exe_name} not found on disk."

    except (zipfile.BadZipFile, OSError) as e:
        return None, f"Exception during {label} setup: {str(e)}"


def runtime_binary(package, zip_name, dir_name, exe_name, label):
    """The portable runtime from extras/<zip_name> if there is one, else an installed one."""
    if os.path.exists(os.path.join("extras", zip_name)):
        binary, error = setup_portable_runtime(zip_name, dir_name, exe_name, label)
        if binary:
            log.info("Using custom %s: %s", label, binary)
            return binary
        # Fall through to an installed runtime.
        log.error("Failed to setup custom %s: %s", label, error)
    log.info("Falling back to system installed %s", label)
    return package.get_path(exe_name)


class NodeJS(Package):
    """Package for executing JavaScript files using NodeJS."""

    PATHS = [
        # Standard 64-bit Install (most common)
        # Default folder is usually lowercase "nodejs"
        ("ProgramFiles", "nodejs", "node.exe"),
        # 32-bit Node on 64-bit Windows
        ("ProgramFiles(x86)", "nodejs", "node.exe"),
        # Your specific custom paths (Case insensitive, so NodeJS works too)
        ("LOCALAPPDATA", "Programs", "NodeJS", "node.exe"),
        # Fallback for manual installs at root
        ("SystemDrive", "nodejs", "node.exe"),
    ]

    summary = "Executes a JS sample using NodeJS."
    description = "Uses node.exe to execute JavaScript files."
    option_names = (OPT_ARGUMENTS,)

    def start(self, path):
        path = script_path(path, JS_EXTENSIONS)
        args = self.options.get(OPT_ARGUMENTS, "")

        # Prepare the argument list
        # CAPE expects a list of arguments for the process
        node_args = f'"{path}"'

        # Append additional arguments if they exist
        if args:
            node_args += f" {args}"

        binary = runtime_binary(self, NODE_ZIP_NAME, NODE_DIR_NAME, "node.exe", "Node.js")
        if not binary:
            raise CuckooPackageError("Node.js executable not found in custom bundle OR system paths.")

        return self.execute(binary, node_args, path)
