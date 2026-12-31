# Copyright (C) 2014-2016 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

try:
    from shared.exceptions import CuckooError, CuckooPackageError
except ImportError:
    from analyzer.shared.exceptions import CuckooError, CuckooPackageError

__all__ = ["CuckooError", "CuckooPackageError"]
