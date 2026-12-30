"""Tests for lib.core.startup (Windows guest clock setup)."""

import ctypes
import os
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("SystemDrive", "C:")

if not hasattr(ctypes, "WINFUNCTYPE"):
    ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE
if not hasattr(ctypes, "windll"):
    ctypes.windll = MagicMock()

from lib.common import defines
from lib.core import startup


class TestSetClock(unittest.TestCase):
    def test_set_system_time_argtypes_configured(self):
        self.assertEqual([defines.LPVOID], defines.KERNEL32.SetSystemTime.argtypes)
        self.assertEqual(defines.BOOL, defines.KERNEL32.SetSystemTime.restype)

    def test_set_clock_calls_set_system_time_with_utc_fields(self):
        captured = {}

        def fake_set_system_time(ptr):
            st = ptr._obj
            captured["fields"] = (
                st.wYear,
                st.wMonth,
                st.wDay,
                st.wHour,
                st.wMinute,
                st.wSecond,
                st.wMilliseconds,
            )
            return 1

        fake_k32 = MagicMock()
        fake_k32.SetSystemTime.side_effect = fake_set_system_time

        with patch.object(startup, "KERNEL32", fake_k32):
            startup.set_clock("20261211T14:30:45", 120)

        fake_k32.SetSystemTime.assert_called_once()
        fake_k32.SetLocalTime.assert_not_called()
        self.assertEqual(captured["fields"], (2026, 12, 11, 14, 30, 45, 0))

    def test_set_clock_logs_warning_on_failure(self):
        fake_k32 = MagicMock()
        fake_k32.SetSystemTime.return_value = 0

        with (
            patch.object(startup, "KERNEL32", fake_k32),
            self.assertLogs(startup.log, level="WARNING") as logs,
        ):
            startup.set_clock("20261211T14:30:45", 120)

        self.assertTrue(any("SetSystemTime" in msg for msg in logs.output))
