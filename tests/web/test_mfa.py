import os
import subprocess
import sys
import textwrap
from pathlib import Path

from django.conf import settings

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_DIR = REPO_ROOT / "web"


def _run_with_web_conf(tmp_path, web_conf: str, code: str, *, setup: bool = True):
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
    )
    if setup:
        prelude += "django.setup()\nfrom django.conf import settings\n"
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
    assert not hasattr(settings, "TWOFA")
    assert not hasattr(settings, "OTP_TOTP_ISSUER")


def test_legacy_twofa_setting_behavior(tmp_path):
    # Upgraded web.conf files with legacy `2fa = no` keep starting cleanly.
    _run_with_web_conf(
        tmp_path / "disabled",
        "[web_auth]\n2fa = no\n",
        """
        assert not hasattr(settings, "TWOFA")
        """,
    )
    # Legacy `2fa = yes` fails fast instead of silently dropping admin 2FA.
    _run_with_web_conf(
        tmp_path / "enabled",
        "[web_auth]\n2fa = yes\n",
        """
        from django.core.exceptions import ImproperlyConfigured

        try:
            django.setup()
        except ImproperlyConfigured as exc:
            assert "mfa = yes" in str(exc), str(exc)
        else:
            raise AssertionError("Expected ImproperlyConfigured for [web_auth] 2fa = yes")
        """,
        setup=False,
    )


def test_login_page_has_no_passkey_button_when_mfa_is_off(tmp_path):
    # Run in an isolated process with an in-memory DB instead of @pytest.mark.django_db,
    # which leaves an open SQLite connection that breaks subsequent SimpleTestCase streaming tests.
    _run_with_web_conf(
        tmp_path,
        "",
        """
        settings.DATABASES["default"]["NAME"] = ":memory:"
        from django.core.management import call_command
        from django.test import Client

        call_command("migrate", verbosity=0, interactive=False)
        response = Client().get("/accounts/login/")
        assert response.status_code == 200
        assert b'id="passkey_login"' not in response.content
        assert b'id="mfa_login"' not in response.content
        """,
    )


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
        assert settings.MFA_TOTP_ISSUER == "CAPE Sandbox"
        errors = [e for e in checks.run_checks() if e.level >= checks.ERROR]
        assert not errors, errors

        from allauth.mfa.adapter import get_adapter
        from django.contrib.auth import get_user_model
        from django.test import Client
        from django.urls import reverse

        assert get_adapter().get_totp_issuer() == "CAPE Sandbox"

        client = Client()
        body = client.get(reverse("account_login")).content.decode()
        assert 'id="passkey_login"' in body
        assert 'id="mfa_login"' in body
        assert reverse("mfa_login_webauthn") in body

        # Admin logins go through allauth, so the second factor applies there too.
        response = client.get("/admin/login/")
        assert response.status_code == 302
        assert response["Location"].startswith(reverse("account_login"))

        get_user_model().objects.create_user("alice", password="unused-pw-123")
        login_response = client.post(reverse("account_login"), {"login": "alice", "password": "unused-pw-123"})
        assert login_response.status_code == 302

        body = client.get(reverse("mfa_index")).content.decode()
        assert "Security Keys / Passkeys" in body
        assert 'href="/accounts/2fa/"' in body

        # MFA enrollment views require an explicit reauthentication record in allauth >=65.21.
        reauth_response = client.post(reverse("account_reauthenticate"), {"password": "unused-pw-123"})
        assert reauth_response.status_code == 302

        # Hit the real AddWebAuthnView so MFA_FORMS["add_webauthn"] and fido2 registration are verified end-to-end.
        add_response = client.get(reverse("mfa_add_webauthn"))
        assert add_response.status_code == 200, (add_response.status_code, add_response.get("Location"))
        add_html = add_response.content.decode()
        assert 'id="id_passwordless" class="form-check-input" checked' in add_html
        assert 'id="webauthn_error"' in add_html
        assert "creation_options" in add_html

        # TOTP activation renders the transparent-background QR SVG inside a white quiet-zone container.
        totp_response = client.get(reverse("mfa_activate_totp"))
        assert totp_response.status_code == 200, (totp_response.status_code, totp_response.get("Location"))
        totp_html = totp_response.content.decode()
        assert "data:image/svg+xml;base64," in totp_html
        assert 'class="bg-white p-3 rounded"' in totp_html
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
        assert 'id="webauthn_error"' in body
        assert "CAPE" in body and 'class="navbar' in body, "allauth page rendered without the site layout"
        """,
    )


def test_allauth_pages_without_a_site_template_use_the_site_layout(tmp_path):
    _run_with_web_conf(
        tmp_path,
        "",
        """
        settings.DATABASES["default"]["NAME"] = ":memory:"
        from django.contrib.auth import get_user_model
        from django.core.management import call_command
        from django.test import Client

        call_command("migrate", verbosity=0, interactive=False)
        client = Client()
        # account/reauthenticate.html comes from allauth itself; CAPE does not override it.
        client.force_login(get_user_model().objects.create_user("carol", password="unused-pw-123"))
        response = client.get("/accounts/reauthenticate/")
        assert response.status_code == 200
        assert b'class="navbar' in response.content
        assert b'name="password"' in response.content
        assert b'id="webauthn_error"' not in response.content
        """,
    )
