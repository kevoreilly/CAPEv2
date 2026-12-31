try:
    from shared.rand import random_integer, random_string
except ImportError:
    from analyzer.shared.rand import random_integer, random_string

__all__ = ["random_integer", "random_string"]
