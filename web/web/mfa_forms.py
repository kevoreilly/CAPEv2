# Only imported when [web_auth] mfa is enabled: allauth.mfa must be in INSTALLED_APPS.
from allauth.mfa.webauthn.forms import AddWebAuthnForm


class PasswordlessAddWebAuthnForm(AddWebAuthnForm):
    """Tick "Passwordless" by default, so new keys can also be used for passkey sign-in."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if "passwordless" in self.fields:
            self.fields["passwordless"].initial = True
