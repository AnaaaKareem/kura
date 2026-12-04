"""Custom Django authentication backend for Kura.

Verifies institutional email and password credentials against the kura.User
table while enforcing active status, administrative lockouts, and constant-time
password hashing on missing accounts.
"""
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.utils import timezone

# Resolve the configured AUTH_USER_MODEL (kura.User).
User = get_user_model()


class KuraAuthBackend(ModelBackend):
    """Authenticate Kura users by case-insensitive email and password.

    Queries the kura.User model in PostgreSQL and enforces account activation
    and administrative lockout windows. Configured in AUTHENTICATION_BACKENDS
    after axes.backends.AxesStandaloneBackend.

    Security:
        Constant-time dummy hash on unknown emails to prevent account
        enumeration, plus active-account and locked_until enforcement.
    """

    def authenticate(self, request, username=None, password=None, **kwargs):
        """Verify submitted email and password credentials for an active, unlocked user.

        Reads the kura.User table by case-insensitive email, verifies the
        Argon2id password hash, and checks is_active and locked_until.

        Who can use it:
            Called by Django's django.contrib.auth.authenticate() during login.
        Security:
            Runs a dummy password hash when the email does not exist so
            response timing does not reveal valid accounts, and returns None
            uniformly for all failure reasons.

        Args:
            request: Current Django HttpRequest or None.
            username: Email address submitted in the login form.
            password: Plaintext password submitted in the login form.
            **kwargs: Optional keyword arguments that may include 'email'.

        Returns:
            The authenticated kura.User instance, or None on any failure.
        """
        # Read the email identifier from username or kwargs['email'].
        email = username or kwargs.get("email")
        if not email or not password:
            return None

        # Look up the account in PostgreSQL by case-insensitive email.
        try:
            user = User.objects.get(email__iexact=email)
        except User.DoesNotExist:
            # Run a dummy password hash to equalize timing when the email does not exist.
            User().set_password(password)  # nosemgrep: python.django.security.audit.unvalidated-password.unvalidated-password
            return None

        # Verify the submitted password against the stored Argon2id hash.
        if not user.check_password(password):
            return None

        # Reject deactivated accounts.
        if not user.is_active:
            return None

        # Reject accounts currently under an administrative lockout window.
        if user.locked_until and user.locked_until > timezone.now():
            return None

        return user
