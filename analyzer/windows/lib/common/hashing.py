# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

try:
    from shared.hashing import BUFSIZE, hash_file, sha256_file
except ImportError:
    from analyzer.shared.hashing import BUFSIZE, hash_file, sha256_file

__all__ = ["BUFSIZE", "hash_file", "sha256_file"]
