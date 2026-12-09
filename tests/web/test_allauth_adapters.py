import os
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_DIR = REPO_ROOT / "web"


def _run_in_isolated_django(tmp_path, code: str) -> None:
    """Run `code` in a fresh Django process backed by an in-memory SQLite DB.

    Avoids `@pytest.mark.django_db`, which leaves an open SQLite connection that
    breaks subsequent SimpleTestCase streaming tests in the same pytest session.
    """
    custom_dir = tmp_path / "isolated_custom" / "conf"
    custom_dir.mkdir(parents=True, exist_ok=True)
    override_dir = tmp_path / "override"
    override_dir.mkdir(exist_ok=True)

    env = os.environ.copy()
    for key in ("https_proxy", "http_proxy", "no_proxy", "ftp_proxy", "all_proxy"):
        env.pop(key, None)
        env.pop(key.upper(), None)
    env["CAPE_DISABLE_ROOT_CONFIGS"] = "1"
    env["CAPE_CD"] = str(override_dir)
    env["DJANGO_SETTINGS_MODULE"] = "web.settings"
    env["PYTHONPATH"] = os.pathsep.join((str(WEB_DIR), str(REPO_ROOT)))

    prelude = textwrap.dedent(
        f"""\
        import lib.cuckoo.common.config as cfg_mod
        cfg_mod.CUSTOM_CONF_DIR = {str(custom_dir)!r}
        import django
        django.setup()
        from django.conf import settings
        settings.DATABASES["default"]["NAME"] = ":memory:"
        from django.core.management import call_command
        from django.db import connection
        call_command("migrate", verbosity=0, interactive=False)
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA database_list")
            assert cursor.fetchone()[2] == "", "test must not write to web/siteauth.sqlite"
        """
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


def test_social_save_user_is_atomic_on_provisioning_failures(tmp_path):
    """MySocialAccountAdapter.save_user must roll back auth_user on downstream failures."""
    _run_in_isolated_django(
        tmp_path,
        """
        from unittest.mock import patch

        from allauth.account.models import EmailAddress
        from allauth.socialaccount.models import SocialAccount, SocialLogin
        from django.contrib.auth.models import User
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.db import IntegrityError
        from django.test import RequestFactory
        from users.models import UserProfile
        from web.allauth_adapters import MySocialAccountAdapter

        def build_login(email, uid):
            user = User(email=email, first_name="Test", last_name="User")
            account = SocialAccount(
                provider="google",
                uid=uid,
                extra_data={"email": email, "sub": uid, "email_verified": True},
            )
            email_addr = EmailAddress(email=email, verified=True, primary=True)
            return SocialLogin(user=user, account=account, email_addresses=[email_addr])

        adapter = MySocialAccountAdapter()
        request = RequestFactory().get("/accounts/google/login/callback/")
        SessionMiddleware(lambda r: None).process_request(request)
        request.session.save()

        # Happy path provisions User, UserProfile, SocialAccount, and EmailAddress.
        user = adapter.save_user(request, build_login("alice@example.com", "sub-11111111"))
        assert user.username == "alice"
        assert user.email == "alice@example.com"
        assert User.objects.filter(email="alice@example.com").count() == 1
        assert UserProfile.objects.filter(user=user).count() == 1
        assert SocialAccount.objects.filter(user=user, uid="sub-11111111").count() == 1
        assert EmailAddress.objects.filter(user=user, email="alice@example.com").count() == 1

        # Failure inside post_save UserProfile creation must roll back auth_user.
        try:
            with patch.object(UserProfile.objects, "create", side_effect=IntegrityError("profile insert failed")):
                adapter.save_user(request, build_login("bob@example.com", "sub-22222222"))
        except IntegrityError as exc:
            assert "profile insert failed" in str(exc)
        else:
            raise AssertionError("Expected IntegrityError from UserProfile.objects.create")

        assert not User.objects.filter(email="bob@example.com").exists()
        assert not SocialAccount.objects.filter(uid="sub-22222222").exists()
        assert not EmailAddress.objects.filter(email="bob@example.com").exists()

        # Failure while saving SocialAccount must roll back both auth_user and UserProfile.
        try:
            with patch.object(SocialAccount, "save", side_effect=IntegrityError("social account save failed")):
                adapter.save_user(request, build_login("carol@example.com", "sub-33333333"))
        except IntegrityError as exc:
            assert "social account save failed" in str(exc)
        else:
            raise AssertionError("Expected IntegrityError from SocialAccount.save")

        assert not User.objects.filter(email="carol@example.com").exists()
        assert not UserProfile.objects.filter(user__email="carol@example.com").exists()
        assert not EmailAddress.objects.filter(email="carol@example.com").exists()
        """,
    )
