"""Custom PostgreSQL database backend backed by Vault dynamic credentials.

Talks to HashiCorp Vault over HTTPS using AppRole authentication to obtain
short-lived PostgreSQL credentials for each Gunicorn worker, then injects those
credentials into Django's PostgreSQL connection parameters. Enabled in
config/settings.py when VAULT_DATABASE_CREDENTIALS is True.
"""

import logging
import time

import hvac
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db.backends.postgresql import base
from django.db.utils import OperationalError

from kura.logging_utils import log_security_event


def get_vault_client():
    """Authenticate to HashiCorp Vault with the web AppRole over internal TLS.

    Connects to settings.VAULT_URL using the internal CA bundle at
    settings.VAULT_CA_CERT and logs in with VAULT_ROLE_ID and VAULT_SECRET_ID.

    Who can use it:
        Internal database-backend helper called by
        get_dynamic_database_credentials().
    Security:
        Verifies Vault's TLS certificate against the internal CA and authenticates
        with least-privilege AppRole credentials.

    Returns:
        An authenticated hvac.Client instance.
    """
    client = hvac.Client(url=settings.VAULT_URL, verify=settings.VAULT_CA_CERT)
    client.auth.approle.login(role_id=settings.VAULT_ROLE_ID, secret_id=settings.VAULT_SECRET_ID)
    return client


# Cache the active Vault-issued PostgreSQL login per worker until 5 minutes before lease expiry.
database_login_cache = {"username": "", "password": "", "refresh_after": 0}


def get_dynamic_database_credentials():
    """Fetch and cache a short-lived PostgreSQL login from Vault's database engine.

    Calls Vault's database secrets engine at settings.VAULT_DB_MOUNT for role
    settings.VAULT_DB_ROLE when the cached lease is missing or within 5 minutes
    of expiration. Logs a vault.error security event on failure.

    Who can use it:
        Internal database-backend helper called by
        DatabaseWrapper.get_connection_params().
    Security:
        Short-lived dynamic database credentials and audit logging without
        recording credential values.

    Returns:
        The worker-local cache dict containing username, password, and
        refresh_after.

    Raises:
        ValidationError: If Vault cannot issue dynamic database credentials.
    """
    if time.time() < database_login_cache["refresh_after"]:
        return database_login_cache

    # Request a new temporary PostgreSQL role from Vault and log only the failure event on error.
    try:
        client = get_vault_client()
        response = client.secrets.database.generate_credentials(
            name=settings.VAULT_DB_ROLE,
            mount_point=settings.VAULT_DB_MOUNT,
        )
    except Exception as error:
        log_security_event(None, "vault.error", {"operation": "get_dynamic_database_credentials"}, level=logging.ERROR)
        raise ValidationError("Could not get a database login from Vault.") from error

    database_login_cache["username"] = response["data"]["username"]
    database_login_cache["password"] = response["data"]["password"]
    database_login_cache["refresh_after"] = time.time() + response["lease_duration"] - 300
    return database_login_cache


class DatabaseWrapper(base.DatabaseWrapper):
    """Django PostgreSQL DatabaseWrapper that injects Vault dynamic credentials.

    Inherits all connection and TLS behavior from
    django.db.backends.postgresql.base.DatabaseWrapper and replaces only the
    username and password in get_connection_params().
    """

    def get_connection_params(self):
        """Return PostgreSQL connection parameters with a Vault-issued login.

        Calls the parent PostgreSQL backend for host, port, database name, and
        TLS options, then replaces user and password with the cached Vault
        dynamic credentials.

        Security:
            Translates Vault credential failures into OperationalError so
            DependencyOutageMiddleware returns HTTP 503 without leaking details.

        Returns:
            Dictionary of psycopg connection parameters.

        Raises:
            OperationalError: If Vault cannot supply database credentials.
        """
        connection_params = super().get_connection_params()

        # Fetch the cached or fresh Vault PostgreSQL login and convert failures into OperationalError.
        try:
            database_login = get_dynamic_database_credentials()
        except ValidationError as error:
            raise OperationalError("Could not get a database login from Vault.") from error

        # Inject the temporary Vault username and password into the psycopg connection dictionary.
        connection_params["user"] = database_login["username"]
        connection_params["password"] = database_login["password"]
        return connection_params
