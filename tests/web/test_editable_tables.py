"""Tests for the opt-in [editable_tables] web setting and template gating."""

from types import SimpleNamespace

from django.conf import settings
from django.template.loader import render_to_string


def test_editable_tables_setting_defaults_to_false_and_is_exposed():
    assert settings.EDITABLE_TABLES is False
    assert "EDITABLE_TABLES" in settings.SETTINGS_EXPORT


def test_base_template_gates_cape_tables_script():
    base_ctx = {
        "STATIC_URL": "/static/",
        "request": SimpleNamespace(path="/", user=SimpleNamespace(is_authenticated=False, is_staff=False)),
        "user": SimpleNamespace(is_authenticated=False, is_staff=False),
        "config": {},
    }
    html_off = render_to_string("base.html", {**base_ctx, "settings": SimpleNamespace(EDITABLE_TABLES=False)})
    assert "js/cape-tables.js" not in html_off

    html_on = render_to_string("base.html", {**base_ctx, "settings": SimpleNamespace(EDITABLE_TABLES=True)})
    assert "js/cape-tables.js" in html_on
