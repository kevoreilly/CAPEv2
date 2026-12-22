"""Guard against exceptions raised with logging-style arguments.

``log.error("vm %s", name)`` formats its message, but ``raise SomeError("vm %s", name)``
does not: the exception keeps both values in ``args`` and its message reads
``('vm %s', 'win10')``. Exception messages must be formatted before they are raised.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules", "dbus_next"}
PLACEHOLDER = re.compile(r"%[-#0 +]*\d*(?:\.\d+)?[sdrifxX]")


def _python_files():
    for path in ROOT.rglob("*.py"):
        if SKIP_DIRS.intersection(path.parts):
            continue
        yield path


def _unformatted_raises(source):
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Raise) or not isinstance(node.exc, ast.Call):
            continue
        args = node.exc.args
        if len(args) < 2 or not isinstance(args[0], ast.Constant) or not isinstance(args[0].value, str):
            continue
        if PLACEHOLDER.search(args[0].value):
            yield node.lineno


def test_detects_unformatted_raise():
    source = 'raise ValueError("vm %s", name)\nraise ValueError(f"vm {name}")\nraise ValueError("vm %s" % name)\n'
    assert list(_unformatted_raises(source)) == [1]


def test_no_exception_raised_with_logging_style_arguments():
    offenders = []
    for path in _python_files():
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
            lines = list(_unformatted_raises(source))
        except SyntaxError:
            continue
        offenders.extend(f"{path.relative_to(ROOT)}:{line}" for line in lines)
    assert not offenders, "Exceptions raised with unformatted %-placeholders:\n" + "\n".join(offenders)
