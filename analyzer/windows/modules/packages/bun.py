import logging

from lib.common.abstracts import Package
from lib.common.constants import OPT_ARGUMENTS
from lib.common.exceptions import CuckooPackageError
from modules.packages.nodejs import runtime_binary, script_path

log = logging.getLogger(__name__)

# CONFIGURATION - allow non installed bun
# Grab bun-windows-x64.zip from https://github.com/oven-sh/bun/releases
# Store it in extras as bun.zip
BUN_ZIP_NAME = "bun.zip"
BUN_DIR_NAME = "bun"
BUN_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
OPT_RUNTIME_ARGS = "runtime_args"


class Bun(Package):
    """Package for executing JavaScript and TypeScript files using Bun."""

    PATHS = [
        # Default location of the official installer
        ("USERPROFILE", ".bun", "bin", "bun.exe"),
        ("ProgramFiles", "Bun", "bun.exe"),
        ("SystemDrive", "bun", "bun.exe"),
    ]

    summary = "Executes a JS or TS sample using Bun."
    description = f"""Uses bun.exe to execute JavaScript and TypeScript files.
    Use the '{OPT_RUNTIME_ARGS}' option for bun flags, which go before the script,
    and '{OPT_ARGUMENTS}' for the script's own arguments."""
    option_names = (OPT_ARGUMENTS, OPT_RUNTIME_ARGS)

    def start(self, path):
        path = script_path(path, BUN_EXTENSIONS)
        # bun <runtime_args> "<script>" <arguments>. The js_console auxiliary module, when
        # enabled, loads its interceptor through BUN_OPTIONS.
        bun_args = " ".join(
            part for part in (self.options.get(OPT_RUNTIME_ARGS, ""), f'"{path}"', self.options.get(OPT_ARGUMENTS, "")) if part
        )
        binary = runtime_binary(self, BUN_ZIP_NAME, BUN_DIR_NAME, "bun.exe", "Bun")
        if not binary:
            raise CuckooPackageError("Bun executable not found in custom bundle OR system paths.")
        return self.execute(binary, bun_args, path)
