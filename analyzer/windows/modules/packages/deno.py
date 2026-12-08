import logging

from lib.common.abstracts import Package
from lib.common.constants import OPT_ARGUMENTS
from lib.common.exceptions import CuckooPackageError
from modules.packages.nodejs import runtime_binary, script_path

log = logging.getLogger(__name__)

# CONFIGURATION - allow non installed deno
# Grab deno-x86_64-pc-windows-msvc.zip from https://github.com/denoland/deno/releases
# Store it in extras as deno.zip
DENO_ZIP_NAME = "deno.zip"
DENO_DIR_NAME = "deno"
DENO_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
OPT_RUNTIME_ARGS = "runtime_args"
# Set by the js_console auxiliary module.
OPT_INTERCEPTOR = "js_interceptor_path"


class Deno(Package):
    """Package for executing JavaScript and TypeScript files using Deno."""

    PATHS = [
        # Default location of the official installer
        ("USERPROFILE", ".deno", "bin", "deno.exe"),
        ("ProgramFiles", "Deno", "bin", "deno.exe"),
        ("SystemDrive", "deno", "deno.exe"),
    ]

    summary = "Executes a JS or TS sample using Deno."
    description = f"""Uses deno.exe to execute JavaScript and TypeScript files with 'deno run'.
    Use the '{OPT_RUNTIME_ARGS}' option for deno run flags, which go before the script
    (default: -A, all permissions, so that the sample isn't stopped at a permission prompt),
    and '{OPT_ARGUMENTS}' for the script's own arguments."""
    option_names = (OPT_ARGUMENTS, OPT_RUNTIME_ARGS)

    def start(self, path):
        path = script_path(path, DENO_EXTENSIONS)
        parts = ["run", self.options.get(OPT_RUNTIME_ARGS, "-A")]
        # Deno ignores NODE_OPTIONS, so the js_console interceptor goes in as a preload module
        # (Deno 2.4 and later).
        interceptor = self.options.get(OPT_INTERCEPTOR)
        if interceptor:
            parts.append(f'--preload "{interceptor}"')
        parts += [f'"{path}"', self.options.get(OPT_ARGUMENTS, "")]
        binary = runtime_binary(self, DENO_ZIP_NAME, DENO_DIR_NAME, "deno.exe", "Deno")
        if not binary:
            raise CuckooPackageError("Deno executable not found in custom bundle OR system paths.")
        return self.execute(binary, " ".join(part for part in parts if part), path)
