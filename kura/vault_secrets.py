"""Vault KV v2 secret retrieval for Kura.

Reads runtime application secrets such as the SMTP app password from HashiCorp
Vault KV v2 over internal HTTPS using AppRole authentication so those values
stay in memory rather than on disk.
"""

import logging

import hvac
from django.conf import settings

# Emit Vault availability warnings to the kura.security logger.
logger = logging.getLogger("kura.security")

# Vault KV v2 secret path storing the outbound Gmail SMTP app password.
GMAIL_APP_PASSWORD_PATH = "gmail-app-password"

# Cache the authenticated hvac.Client in process memory for reuse across calls.
_client_cache = {"client": None}


def _vault_client():
    """Return a cached hvac.Client authenticated to Vault via AppRole.

    Connects to settings.VAULT_URL with settings.VAULT_CA_CERT and logs in
    using VAULT_ROLE_ID and VAULT_SECRET_ID on first call.

    Who can use it:
        Internal helper called by get_secret().
    Security:
        Verifies Vault's TLS certificate against the internal CA and uses
        AppRole authentication.

    Returns:
        An authenticated hvac.Client instance.
    """
    if _client_cache["client"] is not None:
        return _client_cache["client"]
    client = hvac.Client(
        url=settings.VAULT_URL,
        verify=settings.VAULT_CA_CERT,
    )
    client.auth.approle.login(
        role_id=settings.VAULT_ROLE_ID,
        secret_id=settings.VAULT_SECRET_ID,
    )
    _client_cache["client"] = client
    return client


def get_secret(path):
    """Read a secret string from Vault KV v2 at secret/data/<path>.

    Calls Vault's KV v2 read_secret_version endpoint through _vault_client()
    and extracts the 'value' field from the response payload.

    Who can use it:
        Internal helper called by get_gmail_app_password() and config.settings.
    Security:
        Propagates Vault communication errors so callers can decide whether to
        fail closed or fall back.

    Args:
        path: Secret path relative to the KV v2 mount.

    Returns:
        The secret string stored under the 'value' key, or None if absent.
    """
    client = _vault_client()
    response = client.secrets.kv.v2.read_secret_version(path=path)
    data = response.get("data", {}).get("data", {})
    return data.get("value")


def get_gmail_app_password():
    """Return the Gmail SMTP app password from Vault KV v2, or an empty string.

    Called by config/settings.py at import time to populate
    EMAIL_HOST_PASSWORD. Falls back to an empty string when Vault is disabled
    or unreachable so collectstatic and local commands still load.

    Who can use it:
        Called by config/settings.py during Django settings initialization.
    Security:
        Logs only the exception class name on failure and never logs secret
        values or Vault response payloads.

    Returns:
        The SMTP password string from Vault, or "" if unavailable.
    """
    try:
        value = get_secret(GMAIL_APP_PASSWORD_PATH)
        if value:
            return value
    except Exception as error:
        # Log only the exception type on Vault failure so no credential material reaches stdout.
        logger.warning("Vault unavailable for gmail app password: %s", type(error).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
    return ""
