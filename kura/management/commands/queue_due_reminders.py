"""Management command to enqueue 24-hour assessment due-date reminder emails.

Runs under service_rls_context(), queries open assessments in published courses
due within 24 hours, skips students who already submitted or restricted data
processing, and inserts deduplicated OutgoingEmail rows via queue_email().
"""

from django.conf import settings
from django.core.management.base import BaseCommand
from django.urls import reverse
from django.utils import timezone

from kura.models import Assessment, AssessmentAttempt, Enrollment, EnrollmentStatus
from kura.permissions import service_rls_context
from kura.views import queue_email


class Command(BaseCommand):
    """Queue 24-hour deadline reminders into OutgoingEmail for unsubmitted students.

    Uses unique event_key values ("reminder-24h:<assessment>:<student>") so
    hourly runs never send duplicate reminders.
    """

    help = "Queues reminder emails for assessments due in the next 24 hours."

    def handle(self, *args, **options):
        """Scan upcoming assessments and enqueue reminder emails for eligible students.

        Args:
            *args: Unused positional CLI arguments.
            **options: Parsed CLI options.
        """
        now = timezone.now()
        queued_count = 0

        with service_rls_context():
            # Open assessments in published courses that are due within the next 24 hours.
            assessments = Assessment.objects.filter(
                opens_at__lte=now,
                due_date__gt=now,
                due_date__lte=now + timezone.timedelta(hours=24),
                course__is_published=True,
            ).select_related("course")

            for assessment in assessments:
                course = assessment.course
                link = settings.SITE_URL + reverse("kura:assessment_detail", kwargs={"assessment_id": assessment.id})
                due_text = timezone.localtime(assessment.due_date).strftime("%d %b %Y, %H:%M")

                # Students who already submitted an attempt do not need a reminder.
                submitted_student_ids = set(
                    AssessmentAttempt.objects.filter(assessment=assessment, submitted_at__isnull=False).values_list(
                        "student_id", flat=True
                    )
                )

                enrollments = Enrollment.objects.filter(
                    course=course,
                    status=EnrollmentStatus.ACTIVE,
                    student__is_active=True,
                    student__is_processing_restricted=False,
                ).select_related("student")
                for enrollment in enrollments:
                    if enrollment.student_id in submitted_student_ids:
                        continue
                    queue_email(
                        f"reminder-24h:{assessment.id}:{enrollment.student_id}",
                        enrollment.student.email,
                        f"Due soon: {assessment.title}",
                        f"Hello,\n\nThis is a reminder that {assessment.title} ({course.code}) is due on {due_text}, "
                        "and you have not submitted it yet.\n\n"
                        f"Log in to Kura to complete it:\n{link}\n\n"
                        "This is an automatic message from Kura. Please do not reply.",
                    )
                    queued_count += 1

        # Print only a count, never addresses.
        self.stdout.write(f"Checked {len(assessments)} assessment(s); {queued_count} reminder(s) considered.")
