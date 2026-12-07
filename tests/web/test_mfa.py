import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from django.conf import settings

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_DIR = REPO_ROOT / "web"


def _run_with_web_conf(tmp_path, web_conf: str, code: str):
    """Run `code` in a fresh Django process whose web.conf overrides are `web_conf`."""
    custom_dir = tmp_path / "isolated_custom" / "conf"
    custom_dir.mkdir(parents=True, exist_ok=True)
    override_dir = tmp_path / "override"
    override_dir.mkdir(exist_ok=True)
    (override_dir / "web.conf").write_text(web_conf, encoding="utf-8")

    env = os.environ.copy()
    for key in ("https_proxy", "http_proxy", "no_proxy", "ftp_proxy", "all_proxy"):
        env.pop(key, None)
    env["CAPE_DISABLE_ROOT_CONFIGS"] = "1"
    env["CAPE_CD"] = str(override_dir)
    env["DJANGO_SETTINGS_MODULE"] = "web.settings"
    env["PYTHONPATH"] = os.pathsep.join((str(WEB_DIR), str(REPO_ROOT)))

    prelude = (
        "import lib.cuckoo.common.config as cfg_mod\n"
        f"cfg_mod.CUSTOM_CONF_DIR = {str(custom_dir)!r}\n"
        "import django\n"
        "django.setup()\n"
        "from django.conf import settings\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", prelude + textwrap.dedent(code)],
        cwd=str(WEB_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_mfa_is_off_by_default():
    assert settings.WEB_MFA is False
    assert "allauth.mfa" not in settings.INSTALLED_APPS


@pytest.mark.django_db
def test_login_page_has_no_passkey_button_when_mfa_is_off(client):
    response = client.get("/accounts/login/")
    assert response.status_code == 200
    assert b'id="passkey_login"' not in response.content
    assert b'id="mfa_login"' not in response.content


def test_mfa_keeps_allauth_email_check_when_email_confirmation_is_on(tmp_path):
    _run_with_web_conf(
        tmp_path,
        "[web_auth]\nmfa = yes\n[registration]\nemail_confirmation = yes\n",
        """
        assert "allauth.mfa" in settings.INSTALLED_APPS
        assert settings.MFA_ALLOW_UNVERIFIED_EMAIL is False
        """,
    )


def test_mfa_enabled_wires_passkey_login_and_admin(tmp_path):
    _run_with_web_conf(
        tmp_path,
        "[web_auth]\nenabled = yes\nmfa = yes\n[registration]\nemail_confirmation = no\n",
        """
        # Keep the real siteauth.sqlite untouched: migrate a private in-memory database.
        settings.DATABASES["default"]["NAME"] = ":memory:"
        from django.core import checks
        from django.core.management import call_command
        from django.db import connection

        call_command("migrate", verbosity=0, interactive=False)
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA database_list")
            assert cursor.fetchone()[2] == "", "test must not write to web/siteauth.sqlite"

        assert "allauth.mfa" in settings.INSTALLED_APPS
        assert settings.MFA_PASSKEY_LOGIN_ENABLED is True
        assert settings.MFA_ALLOW_UNVERIFIED_EMAIL is True
        errors = [e for e in checks.run_checks() if e.level >= checks.ERROR]
        assert not errors, errors

        from django.contrib.auth import get_user_model
        from django.template.loader import render_to_string
        from django.test import Client, RequestFactory
        from django.urls import reverse

        client = Client()
        body = client.get(reverse("account_login")).content.decode()
        assert 'id="passkey_login"' in body
        assert 'id="mfa_login"' in body
        assert reverse("mfa_login_webauthn") in body

        # Admin logins go through allauth, so the second factor applies there too.
        response = client.get("/admin/login/")
        assert response.status_code == 302
        assert response["Location"].startswith(reverse("account_login"))

        user = get_user_model().objects.create_user("alice", password="unused-pw-123")
        client.force_login(user)
        body = client.get(reverse("mfa_index")).content.decode()
        assert "Security Keys / Passkeys" in body
        assert 'href="/accounts/2fa/"' in body

        from web.mfa_forms import PasswordlessAddWebAuthnForm

        form = PasswordlessAddWebAuthnForm(user=user)
        assert form.fields["passwordless"].initial is True
        request = RequestFactory().get(reverse("mfa_add_webauthn"))
        request.user = user
        html = render_to_string("mfa/webauthn/add_form.html", {"form": form, "js_data": {}}, request=request)
        assert 'id="id_passwordless" class="form-check-input" checked' in html
        assert 'id="webauthn_error"' in html
        """,
    )


def test_allauth_mfa_step_uses_the_site_layout(tmp_path):
    _run_with_web_conf(
        tmp_path,
        "[web_auth]\nenabled = yes\nmfa = yes\n[registration]\nemail_confirmation = no\n",
        """
        settings.DATABASES["default"]["NAME"] = ":memory:"
        from django.core.management import call_command

        call_command("migrate", verbosity=0, interactive=False)

        from allauth.mfa.totp.internal.auth import TOTP, generate_totp_secret
        from django.contrib.auth import get_user_model
        from django.test import Client
        from django.urls import reverse

        user = get_user_model().objects.create_user("bob", password="unused-pw-123")
        TOTP.activate(user, generate_totp_secret())

        # A user with a second factor is sent to allauth's own mfa/authenticate.html after the password.
        client = Client()
        response = client.post(reverse("account_login"), {"login": "bob", "password": "unused-pw-123"})
        assert response.status_code == 302
        assert response["Location"] == reverse("mfa_authenticate")
        body = client.get(reverse("mfa_authenticate")).content.decode()
        assert 'name="code"' in body
        assert "CAPE" in body and 'class="navbar' in body, "allauth page rendered without the site layout"
        """,
    )


@pytest.mark.django_db
def test_allauth_pages_without_a_site_template_use_the_site_layout(client, django_user_model):
    # account/reauthenticate.html comes from allauth itself; CAPE does not override it.
    client.force_login(django_user_model.objects.create_user("carol", password="unused-pw-123"))
    response = client.get("/accounts/reauthenticate/")
    assert response.status_code == 200
    assert b'class="navbar' in response.content
    assert b'name="password"' in response.content
