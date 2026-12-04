"""Management command to purge aged ClamAV-quarantined uploads from PostgreSQL.

Deletes QuarantinedFile rows older than --days (default 7) while leaving the
original kura.security rejection log entries intact.
"""

from django.core.management.base import BaseCommand
from django.utils import timezone

from kura.models import QuarantinedFile


class Command(BaseCommand):
    """Delete QuarantinedFile rows older than the configured day threshold.

    Operates on the quarantined_files table in PostgreSQL and prints only the
    deleted row count.
    """

    help = "Deletes quarantined uploads older than --days (default 7)."

    def add_arguments(self, parser):
        """Register the --days CLI argument.

        Args:
            parser: Django CommandParser instance.
        """
        parser.add_argument(
            "--days",
            type=int,
            default=7,
            help="Keep quarantined uploads for this many days (default: 7).",
        )

    def handle(self, *args, **options):
        """Delete QuarantinedFile rows created before the cutoff timestamp.

        Args:
            *args: Unused positional CLI arguments.
            **options: Parsed CLI options containing days.
        """
        # Compute the UTC cutoff timestamp from --days.
        cutoff = timezone.now() - timezone.timedelta(days=options["days"])

        # Remove expired quarantine rows and their binary payloads in one SQL DELETE.
        deleted_count, _ = QuarantinedFile.objects.filter(created_at__lt=cutoff).delete()

        # Report only the aggregate count to stdout, never filenames or payloads.
        self.stdout.write(self.style.SUCCESS(f"Deleted {deleted_count} quarantined upload(s)."))
