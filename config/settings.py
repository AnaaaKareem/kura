"""Django settings for the Kura application.

Configures PostgreSQL connections, Vault secrets and Transit encryption keys,
ClamAV scanning, database-backed rate-limit caches, SMTP email delivery,
middleware security gates, session and cookie hardening, CSP headers, structured
security logging, django-axes lockout rules, and FIDO2 passkey settings.
"""

import hashlib
import hmac
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv
from fido2.webauthn import ResidentKeyRequirement, UserVerificationRequirement

from kura.vault_secrets import get_gmail_app_password

# Resolve the repository root directory for locating .env, templates, and static files.
BASE_DIR = Path(__file__).resolve().parent.parent

# Load local environment variables from .env into os.environ for development runs.
load_dotenv(BASE_DIR / ".env")


def read_secret(name, fallback=""):
    """Read a secret value from /run/secrets or fall back to an environment variable.

    Checks the Docker secrets directory at /run/secrets/<name> first and reads
    its stripped text. When the file does not exist or cannot be read, falls
    back to the uppercase environment variable in os.environ or the supplied
    default string.

    Who can use it:
        Internal startup helper called by config.settings during Django
        initialization.
    Security:
        Keeps secret values out of source control and environment dumps when
        Docker secrets are mounted at /run/secrets.

    Args:
        name: Lowercase secret filename under /run/secrets and env var base name.
        fallback: Default value returned when neither file nor env var is set.

    Returns:
        The secret string with leading and trailing whitespace removed.
    """
    secret_file = Path(f"/run/secrets/{name}")
    if secret_file.is_file():
        try:
            return secret_file.read_text().strip()
        except OSError:
            pass
    return os.environ.get(name.upper(), fallback)


# Read DEBUG from the environment and default to False so production fails closed.
DEBUG = os.environ.get("DEBUG", "False").lower() == "true"

# Load Django's signing key from /run/secrets/django_secret_key or SECRET_KEY in the environment.
# Django uses this key to sign session cookies, CSRF tokens, and password-reset tokens.
SECRET_KEY = read_secret("django_secret_key", os.environ.get("SECRET_KEY", ""))

# Supply a throwaway signing key only when DEBUG is True so local development can boot without a secret file.
if DEBUG and not SECRET_KEY:
    SECRET_KEY = "django-insecure-local-development-only"

# Fail closed at startup in production when SECRET_KEY is missing, uses the dev placeholder, or is shorter than 50 characters.
if not DEBUG:
    if not SECRET_KEY or SECRET_KEY.startswith("django-insecure-") or len(SECRET_KEY) < 50:
        raise ImproperlyConfigured(
            "SECRET_KEY is missing or too weak. Run ./setup.sh secrets "
            "or set a random SECRET_KEY of at least 50 characters."
        )

# Load a dedicated HMAC key for kura.logging_utils tamper-evident log chains, or derive one from SECRET_KEY with domain separation.
LOG_HMAC_KEY = read_secret(
    "log_hmac_key",
    os.environ.get("LOG_HMAC_KEY")
    or hmac.new(SECRET_KEY.encode("utf-8"), b"kura-log-hmac-v1", hashlib.sha256).hexdigest(),
)

# Restrict incoming Host headers to the comma-separated list from ALLOWED_HOSTS to prevent Host header injection.
ALLOWED_HOSTS = os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",")


# Register Django built-in apps, security extensions (django-csp, django-axes, django-otp, django-mfa2), and the kura app.

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Emit Content-Security-Policy headers via django-csp.
    "csp",
    # Track failed logins and enforce IP/account lockouts via django-axes.
    "axes",
    # Provide TOTP and static recovery-code MFA models via django-otp.
    "django_otp",
    "django_otp.plugins.otp_totp",
    "django_otp.plugins.otp_static",
    # Provide WebAuthn/FIDO2 passkey registration and sign-in via django-mfa2.
    "mfa",
    # Load Kura models, views, templates, signals, and management commands.
    "kura.apps.KuraConfig",
]

# Point Django's auth system at the custom kura.User model.
AUTH_USER_MODEL = "kura.User"

# Keep AutoField as the default primary key type so django-mfa2 migrations match existing database columns.
DEFAULT_AUTO_FIELD = "django.db.models.AutoField"

# Configure authentication backends so django-axes checks lockout state before kura.backends.KuraAuthBackend verifies credentials.
AUTHENTICATION_BACKENDS = [
    # Reject locked-out IP or username/IP combinations before password verification runs.
    "axes.backends.AxesStandaloneBackend",
    # Authenticate against kura.User while enforcing administrative locks and constant-time password checks.
    "kura.backends.KuraAuthBackend",
]

# Ordered request/response middleware pipeline enforcing transport headers, outages, auth, RLS, MFA, rate limits, and lockout tracking.
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # Attach Content-Security-Policy headers configured in CONTENT_SECURITY_POLICY.
    "csp.middleware.CSPMiddleware",
    # Catch PostgreSQL or Vault outages and return HTTP 503 via templates/503.html instead of an unhandled HTTP 500.
    "kura.middleware.DependencyOutageMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # Enforce a fail-closed login gate across all views unless decorated with @login_not_required.
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    # Set PostgreSQL session variables for Row-Level Security (RLS) policies from request.user.
    "kura.middleware.RowLevelSecurityMiddleware",
    # Attach the verified django-otp device state to request.user on each request.
    "django_otp.middleware.OTPMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    # Verify that the current Django session matches an active, unrevoked UserSession row in PostgreSQL.
    "kura.middleware.SessionValidationMiddleware",
    # Redirect authenticated users to password change or MFA setup when their account flags require it.
    "kura.middleware.SecurityEnforcementMiddleware",
    # Enforce database-backed burst rate limits on sensitive endpoints using the ratelimit cache.
    "kura.middleware.RateLimitMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Record failed login attempts and apply django-axes lockout rules.
    "axes.middleware.AxesMiddleware",
]

# Point Django's URL resolver at config/urls.py.
ROOT_URLCONF = "config.urls"

# Configure Django template discovery under templates/ and app template directories, including kura.views.nav_roles context data.
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "kura.views.nav_roles",
            ],
        },
    },
]

# Point Django's WSGI integration at config/wsgi.py.
WSGI_APPLICATION = "config.wsgi.application"


# Configure the primary PostgreSQL database connection from environment variables and /run/secrets/db_password.

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("DATABASE_NAME", "kura"),
        "USER": os.environ.get("DATABASE_USER", "kura-admin"),
        "PASSWORD": read_secret("db_password", os.environ.get("DATABASE_PASSWORD", "")),
        "HOST": os.environ.get("DATABASE_HOST", "localhost"),
        "PORT": os.environ.get("DATABASE_PORT", "5432"),
    }
}

# Require verify-full TLS certificate and hostname verification for PostgreSQL outside DEBUG mode and loopback hosts.
DB_OPTIONS = {}
_default_db_ssl_mode = "" if (DEBUG or DATABASES["default"]["HOST"] in ("localhost", "127.0.0.1", "::1")) else "verify-full"
DB_SSL_MODE = os.environ.get("DB_SSL_MODE", _default_db_ssl_mode)
if DB_SSL_MODE:
    DB_OPTIONS["sslmode"] = DB_SSL_MODE
    if os.environ.get("DB_SSL_ROOTCERT"):
        DB_OPTIONS["sslrootcert"] = os.environ.get("DB_SSL_ROOTCERT")
    if os.environ.get("DB_SSL_CERT"):
        DB_OPTIONS["sslcert"] = os.environ.get("DB_SSL_CERT")
    if os.environ.get("DB_SSL_KEY"):
        DB_OPTIONS["sslkey"] = os.environ.get("DB_SSL_KEY")

# Enable psycopg 3 server-side parameter binding so pgAudit logs parameterized SQL ($1) without bound secret values.
DB_OPTIONS["server_side_binding"] = True
DATABASES["default"]["OPTIONS"] = DB_OPTIONS

# Switch the database engine to kura/base.py when VAULT_DATABASE_CREDENTIALS is enabled so each new connection fetches a short-lived PostgreSQL user from Vault.
VAULT_DATABASE_CREDENTIALS = os.environ.get("VAULT_DATABASE_CREDENTIALS", "False").lower() in ("true", "1")
if VAULT_DATABASE_CREDENTIALS:
    DATABASES["default"]["ENGINE"] = "kura"

# Define a second database alias to the same PostgreSQL instance so kura/views.py can commit QuarantinedFile rows even when the main upload transaction rolls back.
DATABASES["quarantine"] = dict(DATABASES["default"])
DATABASES["quarantine"]["TEST"] = {"MIRROR": "default"}


# Enforce password complexity and a 12-character minimum length across all Django password validation flows.

AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {
            "min_length": 12,
        },
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]


# Set language and timezone defaults for Django and PostgreSQL timezone-aware timestamps.

LANGUAGE_CODE = "en-us"

TIME_ZONE = "Africa/Cairo"

USE_I18N = True

USE_TZ = True


# Configure static asset URLs, source directories, and collectstatic output path for nginx.

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

# Use ManifestStaticFilesStorage so collectstatic appends content hashes to static filenames for safe 30-day browser caching via nginx.
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.ManifestStaticFilesStorage"},
}
MEDIA_URL = "/media/"


# Configure email delivery: print to console in DEBUG mode, or send via SMTP with STARTTLS in production.
# Views enqueue OutgoingEmail rows and the send_queued_emails management command delivers them.
if DEBUG:
    EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
else:
    EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
EMAIL_HOST = os.environ.get("EMAIL_HOST", "smtp.gmail.com")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", 587))
EMAIL_USE_TLS = os.environ.get("EMAIL_USE_TLS", "True").lower() in ("true", "1")
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_TIMEOUT = 10
# Set the From address for all outbound mail sent through Django's email backend.
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "Kura <kuralmsedu@gmail.com>")
# Build absolute links in outbound emails from this fixed origin instead of the incoming Host header to prevent password-reset poisoning.
SITE_URL = os.environ.get("SITE_URL", "http://localhost:8000").rstrip("/")

# Store search and rate-limit counters in PostgreSQL tables so all Gunicorn workers share one quota state.
CACHES = {
    "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
    "search_limits": {
        "BACKEND": "django.core.cache.backends.db.DatabaseCache",
        "LOCATION": "kura_search_cache",
        "OPTIONS": {"MAX_ENTRIES": 1000000},
    },
    "ratelimit": {
        "BACKEND": "django.core.cache.backends.db.DatabaseCache",
        "LOCATION": "kura_ratelimit_cache",
        "OPTIONS": {"MAX_ENTRIES": 1000000},
    },
}


# Hash new passwords with Argon2id while keeping legacy hashers available for verification and transparent upgrades.
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    "django.contrib.auth.hashers.ScryptPasswordHasher",
]
# Retain the last 5 password hashes in PasswordHistory to block password reuse.
PASSWORD_HISTORY_COUNT = 5


# Set the named URL targets for login redirects and post-login landing pages in kura/urls.py.
LOGIN_URL = "kura:login"
LOGIN_REDIRECT_URL = "kura:home"


# Configure django-axes brute-force lockout rules using callables in kura/views.py that read the live SecurityPolicy row.
AXES_FAILURE_LIMIT = "kura.views.get_axes_failure_limit"
AXES_COOLOFF_TIME = "kura.views.get_axes_cooloff_timedelta"
AXES_RESET_ON_SUCCESS = True
AXES_LOCKOUT_PARAMETERS = ["ip_address", ["username", "ip_address"]]
AXES_LOCKOUT_CALLABLE = "kura.views.axes_lockout_callable"
# Resolve the visitor IP through kura.views.get_client_ip so django-axes locks out the visitor instead of the Coraza WAF container.
AXES_CLIENT_IP_CALLABLE = "kura.views.get_client_ip"


# Trust the X-Real-IP header only when TRUST_PROXY_IP_HEADER is True (where Gunicorn enforces mTLS from the WAF container).
TRUST_PROXY_IP_HEADER = os.environ.get("TRUST_PROXY_IP_HEADER", "False").lower() in ("true", "1")


# Configure session and CSRF cookie flags, idle timeout, and absolute session lifetime.
SESSION_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
# Set a 30-minute sliding idle timeout refreshed on each request.
SESSION_COOKIE_AGE = 1800
SESSION_SAVE_EVERY_REQUEST = True
# Cap total session lifetime at 12 hours in UserSession.expires_at regardless of activity.
SESSION_ABSOLUTE_HOURS = 12
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

CSRF_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
# Route CSRF verification failures to kura.views.csrf_failure_view for security logging and a generic error response.
CSRF_FAILURE_VIEW = "kura.views.csrf_failure_view"

# Set browser clickjacking, MIME-sniffing, and referrer headers emitted by SecurityMiddleware and XFrameOptionsMiddleware.
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"

# Enable HSTS, __Host- cookie prefixes, and HTTPS redirect enforcement whenever DEBUG is False.
if not DEBUG:
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True
    # Prefix session and CSRF cookies with __Host- so browsers enforce Secure, Path=/, and host-only scope.
    SESSION_COOKIE_NAME = "__Host-kura_session"
    CSRF_COOKIE_NAME = "__Host-kura_csrftoken"
    SESSION_COOKIE_PATH = "/"
    CSRF_COOKIE_PATH = "/"
    SESSION_COOKIE_DOMAIN = None
    CSRF_COOKIE_DOMAIN = None
    # Default SECURE_SSL_REDIRECT to True; disable only where nginx already redirects HTTP to HTTPS or during plain-HTTP CI smoke tests.
    SECURE_SSL_REDIRECT = os.environ.get("SECURE_SSL_REDIRECT", "True").lower() == "true"

# Trust X-Forwarded-Proto and X-Forwarded-Host from nginx via the mTLS-authenticated WAF proxy.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
USE_X_FORWARDED_HOST = True

# Enforce a strict Content-Security-Policy via django-csp that blocks inline scripts, framing, and plugins.
CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": ("'self'",),
        "script-src": ("'self'",),
        "style-src": ("'self'",),
        "img-src": ("'self'", "data:"),
        "font-src": ("'self'",),
        "connect-src": ("'self'",),
        "frame-ancestors": ("'none'",),
        "form-action": ("'self'",),
        "base-uri": ("'self'",),
        "object-src": ("'none'",),
    }
}

# Emit structured key-value security logs to stdout for Docker and Alloy collection without writing inside the read-only container.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "security": {
            "format": "time=%(asctime)s level=%(levelname)s logger=%(name)s %(message)s",
            "datefmt": "%Y-%m-%dT%H:%M:%S%z",
        },
    },
    "filters": {
        "redact_secrets": {
            "()": "kura.logging_utils.RedactSecretsFilter",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "security",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "WARNING",
    },
    "loggers": {
        "kura.security": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        },
        "django.request": {"handlers": ["console"], "level": "INFO", "propagate": False, "filters": ["redact_secrets"]},
        "django.security": {"handlers": ["console"], "level": "WARNING", "propagate": False},
        "axes": {"handlers": ["console"], "level": "WARNING", "propagate": False},
    },
}

# Configure the ClamAV daemon TCP endpoint used by kura/views.py to scan uploaded files in memory over INSTREAM.
CLAMAV_HOST = os.environ.get("CLAMAV_HOST", "clamav")
CLAMAV_PORT = int(os.environ.get("CLAMAV_PORT", "3310"))
# Fail closed on ClamAV errors when DEBUG is False so unscanned uploads are rejected in production.
if "CLAMAV_REQUIRED" in os.environ:
    CLAMAV_REQUIRED = os.environ["CLAMAV_REQUIRED"].lower() in ("true", "1")
else:
    CLAMAV_REQUIRED = not DEBUG
CLAMAV_TIMEOUT_SECONDS = int(os.environ.get("CLAMAV_TIMEOUT_SECONDS", "10"))

# Configure HashiCorp Vault TLS, AppRole credentials, Transit key names, and database secrets engine settings.
VAULT_URL = os.environ.get("VAULT_URL", "https://vault:8200")
VAULT_CA_CERT = os.environ.get("VAULT_CA_CERT", "/certs/internal/ca.crt")
VAULT_ROLE_ID = read_secret("vault_role_id")
VAULT_SECRET_ID = read_secret("vault_secret_id")
# Fetch the SMTP password from Vault KV via kura.vault_secrets.get_gmail_app_password; returns empty string if Vault is disabled or unreachable.
EMAIL_HOST_PASSWORD = get_gmail_app_password()

# Enable Vault Transit operations by default outside DEBUG mode so TOTP seeds, file keys, and receipts use Vault in production.
if "VAULT_ENABLED" in os.environ:
    VAULT_ENABLED = os.environ["VAULT_ENABLED"].lower() in ("true", "1")
else:
    VAULT_ENABLED = not DEBUG
# Vault Transit key used to encrypt User.mfa_secret TOTP seeds.
VAULT_TRANSIT_KEY = os.environ.get("VAULT_TRANSIT_KEY", "kura-mfa")
# Vault Transit RSA-4096 key used to wrap per-file AES-256-GCM data keys in FileContent.wrapped_key.
VAULT_FILES_KEY = os.environ.get("VAULT_FILES_KEY", "kura-files")
# Vault Transit ECDSA P-256 key used by kura.signing to sign submission receipts and grade decisions.
VAULT_RECEIPTS_KEY = os.environ.get("VAULT_RECEIPTS_KEY", "kura-receipts")
# Control whether FileContent downloads may fall back to reading legacy plaintext blobs when wrapped_key is absent.
ALLOW_LEGACY_UNENCRYPTED_FILE_READS = os.environ.get("ALLOW_LEGACY_UNENCRYPTED_FILE_READS", "False").lower() in (
    "true",
    "1",
)
VAULT_TRANSIT_MOUNT = os.environ.get("VAULT_TRANSIT_MOUNT", "transit")
VAULT_DB_MOUNT = os.environ.get("VAULT_DB_MOUNT", "database")
VAULT_DB_ROLE = os.environ.get("VAULT_DB_ROLE", "kura-app")
# Email address monitored as a honeytoken account to trigger high-severity security alerts on login attempts.
KURA_HONEYTOKEN_EMAIL = os.environ.get("KURA_HONEYTOKEN_EMAIL", "it-support@kura.edu").strip().lower()

# Configure django-mfa2 FIDO2/WebAuthn passkey settings, user verification, and post-login callback routing.
MFA_SERVER_PATH = "mfa/"
FIDO_SERVER_ID = os.environ.get("FIDO_SERVER_ID", "localhost")
FIDO_SERVER_NAME = "Kura LMS"
MFA_METHODS = ["FIDO2"]
MFA_ALWAYS_RESTART = False
# Prefer discoverable passkeys and require authenticator user verification (PIN, biometric, or device unlock).
MFA_FIDO2_RESIDENT_KEY = ResidentKeyRequirement.PREFERRED
MFA_FIDO2_USER_VERIFICATION = UserVerificationRequirement.REQUIRED
MFA_REDIRECT_AFTER_REGISTRATION = "kura:passkey_manage"
MFA_SUCCESS_REGISTRATION_MSG = "Passkey successfully enrolled."
MFA_LOGIN_CALLBACK = "kura.views.mfa_login_callback"
