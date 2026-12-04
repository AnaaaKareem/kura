"""Management command to export Kura application counts in Prometheus text format.

Queries OutgoingEmail, QuarantinedFile, and UserSession in PostgreSQL and
writes gauge and counter metrics to stdout for Alloy's textfile collector.
Prints aggregate counts only and never outputs personal data.
"""

from django.core.management.base import BaseCommand
from django.utils import timezone

from kura.models import (
    OutgoingEmail,
    OutgoingEmailStatus,
    QuarantinedFile,
    UserSession,
)


class Command(BaseCommand):
    """Emit aggregate Kura operational metrics in Prometheus exposition format.

    Reads OutgoingEmail, QuarantinedFile, and UserSession counts from
    PostgreSQL for scraping by Alloy and Prometheus.
    """

    help = "Prints application metrics (counts only) in Prometheus text format."

    def handle(self, *args, **options):
        """Query aggregate operational counts and write Prometheus HELP/TYPE/value lines.

        Args:
            *args: Unused positional CLI arguments.
            **options: Parsed CLI options.
        """
        now = timezone.now()

        # Emails still waiting to be sent, and how long the oldest has waited.
        pending_emails = OutgoingEmail.objects.filter(status=OutgoingEmailStatus.PENDING)
        pending_count = pending_emails.count()
        oldest_pending = pending_emails.order_by("created_at").first()
        oldest_pending_seconds = 0
        if oldest_pending:
            oldest_pending_seconds = int((now - oldest_pending.created_at).total_seconds())

        # Emails given up on (it only ever grows, so alerts can use increase()).
        failed_count = OutgoingEmail.objects.filter(status=OutgoingEmailStatus.FAILED).count()

        # Rejected uploads kept for investigation.
        quarantined_count = QuarantinedFile.objects.count()

        # Sessions that are still valid (not ended and not expired).
        active_sessions = UserSession.objects.filter(revoked_at__isnull=True, expires_at__gt=now).count()

        # One block per metric: a description, its type, and its value.
        metrics = [
            ("kura_outbox_pending", "gauge", "Emails waiting in the outbox.", pending_count),
            ("kura_outbox_oldest_pending_seconds", "gauge", "Age of the oldest waiting email.", oldest_pending_seconds),
            ("kura_outbox_failed_total", "counter", "Emails given up on after all attempts.", failed_count),
            ("kura_quarantined_files", "gauge", "Uploads rejected by ClamAV and kept in quarantine.", quarantined_count),
            ("kura_active_sessions", "gauge", "Sessions that are still valid.", active_sessions),
        ]
        for name, metric_type, description, value in metrics:
            self.stdout.write(f"# HELP {name} {description}")
            self.stdout.write(f"# TYPE {name} {metric_type}")
            self.stdout.write(f"{name} {value}")
