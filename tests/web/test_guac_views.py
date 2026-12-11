"""Tests for guac.views guest clock sync script generation."""

import datetime
from importlib import import_module

import django
from django.conf import settings

if not settings.configured:
    settings.configure(
        INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes"],
        WEB_AUTHENTICATION=False,
    )
    django.setup()

guac_views = import_module("guac.views")


def test_build_clock_sync_script_windows_uses_set_system_time_utc():
    now_utc = datetime.datetime(2026, 12, 11, 14, 30, 45, tzinfo=datetime.timezone.utc)
    script = guac_views._build_clock_sync_script("windows", now_utc)

    assert "SetSystemTime" in script
    assert "SetLocalTime" not in script
    assert "st.wYear = 2026" in script
    assert "st.wMonth = 12" in script
    assert "st.wDay = 11" in script
    assert "st.wHour = 14" in script
    assert "st.wMinute = 30" in script
    assert "st.wSecond = 45" in script


def test_build_clock_sync_script_linux_uses_utc_date():
    now_utc = datetime.datetime(2026, 12, 11, 14, 30, 45, tzinfo=datetime.timezone.utc)
    script = guac_views._build_clock_sync_script("linux", now_utc)

    assert '["date", "-u", "-s", "2026-12-11 14:30:45"]' in script
