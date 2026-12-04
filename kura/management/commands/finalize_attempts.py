"""Management command to auto-seal overdue in-progress assessment attempts.

Runs under service_rls_context(), locks each overdue AssessmentAttempt row with
select_for_update(), computes its SHA-256 submission hash and Vault/dev
signature, and moves it to REQUIRES_MANUAL_GRADING.
"""
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from kura.models import AssessmentAttempt, AttemptStatus
from kura.permissions import service_rls_context
from kura.signing import build_submission_payload, sign_payload
from kura.views import compute_submission_hash


class Command(BaseCommand):
    """Seal open AssessmentAttempt rows whose assessment due_date has passed.

    Interacts with AssessmentAttempt in PostgreSQL and kura.signing (Vault
    Transit in production) to produce signed submission receipts.
    """

    help = "Auto-finalizes assessment attempts that passed their deadline without manual submission."

    def handle(self, *args, **options):
        """Find overdue IN_PROGRESS attempts and seal each one atomically.

        Args:
            *args: Unused positional CLI arguments.
            **options: Parsed CLI options.
        """
        with service_rls_context():
            # Query PostgreSQL for in-progress attempts past their assessment due_date.
            now = timezone.now()
            overdue_attempts = AssessmentAttempt.objects.filter(
                status=AttemptStatus.IN_PROGRESS,
                assessment__due_date__lt=now,
            )

            finalized_count = 0
            for overdue_attempt in overdue_attempts:
                # Lock the attempt row to coordinate with concurrent student uploads or submissions.
                with transaction.atomic():
                    attempt = AssessmentAttempt.objects.select_for_update().select_related("assessment").get(
                        id=overdue_attempt.id
                    )
                    if attempt.status != AttemptStatus.IN_PROGRESS or attempt.assessment.due_date >= timezone.now():
                        continue
                    # Seal even empty attempts with a SHA-256 hash and signature as a non-submission record.
                    finalized_at = timezone.now()
                    attempt.submitted_at = finalized_at
                    attempt.late_by_seconds = max(0, int((finalized_at - attempt.assessment.due_date).total_seconds()))
                    attempt.status = AttemptStatus.REQUIRES_MANUAL_GRADING
                    attempt.submission_hash = compute_submission_hash(attempt)
                    attempt.submission_signature = sign_payload(build_submission_payload(attempt))
                    attempt.save()
                    finalized_count += 1

        self.stdout.write(
            self.style.SUCCESS(f"Successfully finalized {finalized_count} overdue assessment attempt(s).")
        )
