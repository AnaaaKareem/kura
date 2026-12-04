"""Django application configuration for Kura.

Hooks into Django's startup lifecycle to initialize the per-worker
tamper-evident security log chain in kura.logging_utils.
"""
from django.apps import AppConfig


class KuraConfig(AppConfig):
    """Django AppConfig for the kura application.

    Registers the kura app label and runs startup initialization in ready().
    """

    name = "kura"

    def ready(self):
        """Start the per-worker HMAC-SHA256 security log chain when Django boots.

        Imports and calls kura.logging_utils.ensure_log_chain_started so the
        first log.chain.start anchor record is emitted before requests arrive.

        Security:
            Initializes the tamper-evident audit log chain for this worker.
        """
        from .logging_utils import ensure_log_chain_started

        # Emit the initial sequence-0 HMAC chain anchor on kura.security.
        ensure_log_chain_started()
