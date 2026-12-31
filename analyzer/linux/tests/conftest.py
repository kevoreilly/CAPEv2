import sys
from pathlib import Path

_ANALYZER_ROOT = str(Path(__file__).resolve().parents[2])
if _ANALYZER_ROOT not in sys.path:
    sys.path.insert(0, _ANALYZER_ROOT)
