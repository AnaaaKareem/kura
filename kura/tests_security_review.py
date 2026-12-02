"""Security review regression tests for the 1 Dec 2026 Kura findings."""

import hashlib
import re
import subprocess
from pathlib import Path
from unittest import skipIf

from unittest.mock import patch

import yaml
from django.conf import settings
from django.core.cache import caches
from django.core.exceptions import ValidationError
from django.test import Client, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from kura.models import AcademicLevel, Department, OutgoingEmail, PasswordResetToken, User
from kura.tests_security_fixtures import _create_synthetic_user, create_authenticated_client

BASE_DIR = Path(settings.BASE_DIR)

# SHA-256 digests of the two previously exposed Vault AppRole UUIDs so the test
# can verify they never reappear without storing the burned values in git.
BURNED_VAULT_UUID_HASHES = {
    "a8dd8698137d90d49ff4f79693a454c063509be7274b71739a96c5fe68254216",
    "2399b9bfeaf45b1e20ea71e01980a50d83f7e216302fe6bb27b10bbc4db6f0d9",
}
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
INLINE_VAULT_UUID_RE = re.compile(
    r"VAULT_(?:ROLE|SECRET)_ID\s*[:=]\s*['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?",
    re.IGNORECASE,
)


def _load_compose():
    return yaml.safe_load((BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


class ComposeSecurityTests(SimpleTestCase):
    """Static verification of Docker Compose, Vault AppRole, and repository secret hygiene."""

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_compose_has_no_inline_vault_credentials(self):
        compose = _load_compose()
        for svc_name, svc in compose.get("services", {}).items():
            env = svc.get("environment") or {}
            if isinstance(env, dict):
                keys = set(env.keys())
            else:
                keys = {item.split("=", 1)[0] for item in env}
            self.assertNotIn("VAULT_ROLE_ID", keys, f"{svc_name} must not set VAULT_ROLE_ID in environment")
            self.assertNotIn("VAULT_SECRET_ID", keys, f"{svc_name} must not set VAULT_SECRET_ID in environment")

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_web_service_mounts_vault_secrets(self):
        compose = _load_compose()
        web_secrets = compose["services"]["web"].get("secrets") or []
        secret_names = {s["source"] if isinstance(s, dict) else s for s in web_secrets}
        self.assertIn("vault_role_id", secret_names)
        self.assertIn("vault_secret_id", secret_names)

    @skipIf(not (BASE_DIR / ".git").exists(), ".git not available")
    def test_no_uuid_shaped_vault_values_in_repo(self):
        tracked = subprocess.check_output(
            ["git", "ls-files"],
            cwd=BASE_DIR,
            text=True,
        ).splitlines()
        for rel_path in tracked:
            full_path = BASE_DIR / rel_path
            if not full_path.is_file():
                continue
            raw = full_path.read_bytes()
            if b"\x00" in raw[:8192]:
                continue
            text = raw.decode("utf-8", errors="ignore")
            self.assertIsNone(
                INLINE_VAULT_UUID_RE.search(text),
                f"Inline Vault AppRole UUID found in {rel_path}",
            )
            for match in UUID_RE.findall(text):
                digest = hashlib.sha256(match.lower().encode("utf-8")).hexdigest()
                self.assertNotIn(
                    digest,
                    BURNED_VAULT_UUID_HASHES,
                    f"Previously exposed Vault AppRole UUID found in {rel_path}",
                )

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh not available")
    def test_setup_binds_vault_approle_to_backend_subnet(self):
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("secret_id_ttl=24h", setup_text)
        self.assertIn("secret_id_bound_cidrs=172.28.20.0/24", setup_text)
        self.assertIn("token_bound_cidrs=172.28.20.0/24", setup_text)

    @skipIf(not (BASE_DIR / "docker" / "nftables" / "kura.nft").exists(), "kura.nft not available")
    def test_nft_egress_jump_uses_pinned_bridge_name(self):
        nft_text = (BASE_DIR / "docker" / "nftables" / "kura.nft").read_text(encoding="utf-8")
        self.assertIn('iifname "kura-egress" ip saddr 172.28.60.10 jump web_egress', nft_text)
        self.assertIn('meta nfproto ipv6 iifname "kura-egress" drop', nft_text)
        self.assertNotIn('iifname "eth1"', nft_text)
        web_egress_block = re.search(r"chain web_egress \{([^}]*)\}", nft_text, re.DOTALL)
        self.assertIsNotNone(web_egress_block)
        last_rule = [line.strip() for line in web_egress_block.group(1).splitlines() if line.strip()][-1]
        self.assertEqual(last_rule, "counter drop")

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_compose_pins_egress_bridge_name(self):
        compose = _load_compose()
        egress = compose["networks"]["egress"]
        self.assertEqual(egress["driver_opts"]["com.docker.network.bridge.name"], "kura-egress")

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_db_service_publishes_no_ports(self):
        compose = _load_compose()
        self.assertNotIn("ports", compose["services"]["db"])

    @skipIf(not (BASE_DIR / "docker" / "postgres" / "pg_hba.conf").exists(), "pg_hba.conf not available")
    def test_pg_hba_has_no_remote_superuser_line(self):
        lines = (BASE_DIR / "docker" / "postgres" / "pg_hba.conf").read_text(encoding="utf-8").splitlines()
        for raw in lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if parts[0].startswith("host"):
                self.assertNotIn("kura-admin", parts, f"Remote superuser rule found: {stripped}")

    def test_fido2_requires_user_verification(self):
        from fido2.webauthn import UserVerificationRequirement

        self.assertEqual(settings.MFA_FIDO2_USER_VERIFICATION, UserVerificationRequirement.REQUIRED)

    @skipIf(not (BASE_DIR / "docker" / "crowdsec" / "parsers" / "kura-whitelist.yaml").exists(), "whitelist missing")
    def test_crowdsec_whitelist_is_narrow(self):
        data = yaml.safe_load(
            (BASE_DIR / "docker" / "crowdsec" / "parsers" / "kura-whitelist.yaml").read_text(encoding="utf-8")
        )
        cidrs = data["whitelist"]["cidr"]
        self.assertNotIn("172.16.0.0/12", cidrs)
        self.assertNotIn("127.0.0.0/8", cidrs)
        self.assertIn("127.0.0.1/32", cidrs)
        self.assertIn("172.28.0.0/16", cidrs)

    @skipIf(not (BASE_DIR / "docker" / "vault" / "config" / "vault.hcl").exists(), "vault.hcl missing")
    def test_vault_hcl_enables_generate_root_for_recovery_commands(self):
        hcl = (BASE_DIR / "docker" / "vault" / "config" / "vault.hcl").read_text(encoding="utf-8")
        self.assertIn('enable_unauthenticated_access = ["generate-root"]', hcl)

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh missing")
    def test_temp_root_token_accepts_several_unseal_keys(self):
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        function_body = setup_text.split("obtain_temp_root_token() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("threshold", function_body)
        self.assertIn("while", function_body)
        self.assertIn("Unseal key %s of %s", function_body)

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh missing")
    def test_setup_script_supports_multiple_key_shares(self):
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("VAULT_KEY_SHARES", setup_text)
        self.assertIn("VAULT_KEY_THRESHOLD", setup_text)
        self.assertNotIn("-key-shares=1", setup_text)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_alloy_does_not_mount_host_root(self):
        compose = _load_compose()
        alloy = compose["services"]["alloy"]
        volumes = alloy.get("volumes") or []
        for vol in volumes:
            vol_str = vol if isinstance(vol, str) else f"{vol.get('source', '')}:{vol.get('target', '')}"
            source = vol_str.split(":", 1)[0]
            self.assertNotEqual(source, "/", f"Alloy must not mount host root: {vol_str}")
            self.assertNotIn("/host/root", vol_str)
        cmd = alloy.get("command") or []
        self.assertNotIn("--server.http.listen-addr=0.0.0.0:12345", cmd)
        self.assertIn("--server.http.listen-addr=127.0.0.1:12345", cmd)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_docker_proxy_denies_post_and_exec(self):
        compose = _load_compose()
        env = compose["services"]["docker-api-proxy"]["environment"]
        self.assertEqual(str(env.get("POST")), "0")
        self.assertEqual(str(env.get("EXEC")), "0")

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_docker_proxy_keeps_containers_and_denies_exec(self):
        compose = _load_compose()
        env = compose["services"]["docker-api-proxy"]["environment"]
        self.assertEqual(str(env.get("CONTAINERS")), "1")
        self.assertEqual(str(env.get("EXEC")), "0")
        self.assertEqual(str(env.get("POST")), "0")

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh missing")
    def test_setup_enforces_offsite_dir_in_production(self):
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("KURA_OFFSITE_BACKUP_DIR must point to a separate disk", setup_text)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_web_service_has_no_migrator_key_mount(self):
        compose = _load_compose()
        web_vols = compose["services"]["web"].get("volumes") or []
        for vol in web_vols:
            vol_str = vol if isinstance(vol, str) else f"{vol.get('source', '')}:{vol.get('target', '')}"
            self.assertNotIn("migrator.crt", vol_str)
            self.assertNotIn("migrator.key", vol_str)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_web_service_has_no_source_bind_mounts(self):
        compose = _load_compose()
        web_vols = compose["services"]["web"].get("volumes") or []
        for vol in web_vols:
            vol_str = vol if isinstance(vol, str) else f"{vol.get('source', '')}:{vol.get('target', '')}"
            self.assertNotIn("./kura:/app/kura", vol_str)
            self.assertNotIn("./config:/app/config", vol_str)

    def test_vault_secrets_has_no_migrator_key_getter(self):
        from kura import vault_secrets

        self.assertFalse(hasattr(vault_secrets, "get_migrator_key"))
        self.assertFalse(hasattr(vault_secrets, "MIGRATOR_KEY_PATH"))

    @skipIf(not (BASE_DIR / "docker" / "nftables" / "kura-firewall.service").exists(), "firewall unit missing")
    def test_firewall_unit_does_not_order_before_network_target(self):
        unit = (BASE_DIR / "docker" / "nftables" / "kura-firewall.service").read_text(encoding="utf-8")
        self.assertNotIn("Before=network.target", unit)
        self.assertIn("After=network-pre.target docker.service", unit)


ACTIVATION_LINK_RE = re.compile(r"/password/reset/([A-Za-z0-9_-]+)/")
STRONG_TEST_PASSWORD = "KuraReview!2026#SecurePass"


@override_settings(SITE_URL="https://kura.example.com")
class AccountActivationSecurityReviewTests(TestCase):
    """Verify new accounts start with unusable passwords and single-use activation links."""

    def setUp(self):
        caches["ratelimit"].clear()
        self.admin = _create_synthetic_user("review_admin@kura.edu", ["Admin"])
        self.registrar = _create_synthetic_user("review_registrar@kura.edu", ["Registrar"])
        self.department = Department.objects.create(name="Review Dept", code="REV")
        self.admin_client, _ = create_authenticated_client(self.admin)
        self.registrar_client, _ = create_authenticated_client(self.registrar)

    def _create_staff(self, email="review.staff@kura.edu"):
        return self.admin_client.post(
            reverse("kura:staff_create"),
            {
                "email": email,
                "first_name": "Review",
                "last_name": "Staff",
                "department": self.department.id,
                "staff_title": "Instructor",
            },
        )

    def _create_student(self, email="review.student@kura.edu"):
        return self.registrar_client.post(
            reverse("kura:student_create"),
            {
                "email": email,
                "first_name": "Review",
                "last_name": "Student",
                "department": self.department.id,
                "current_level": AcademicLevel.YEAR_1,
                "matriculation_year": "2026",
            },
        )

    def _extract_token(self, email):
        msg = OutgoingEmail.objects.get(to_email=email, event_key__startswith="account-activation:")
        match = ACTIVATION_LINK_RE.search(msg.body)
        self.assertIsNotNone(match)
        return match.group(1)

    def test_staff_create_does_not_store_password_in_session(self):
        response = self._create_staff()
        self.assertRedirects(response, reverse("kura:staff_list"))
        for key in self.admin_client.session.keys():
            self.assertNotIn("password", key.lower())
        listing = self.admin_client.get(reverse("kura:staff_list"))
        self.assertNotIn(b"Temporary password", listing.content)

    def test_new_account_has_unusable_password(self):
        self._create_staff("unusable.staff@kura.edu")
        self._create_student("unusable.student@kura.edu")
        staff = User.objects.get(email="unusable.staff@kura.edu")
        student = User.objects.get(email="unusable.student@kura.edu")
        self.assertFalse(staff.has_usable_password())
        self.assertFalse(student.has_usable_password())

    @patch("kura.views.check_breached_password")
    def test_activation_token_is_single_use(self, _mock_breach):
        self._create_staff("single.use@kura.edu")
        token = self._extract_token("single.use@kura.edu")
        url = reverse("kura:password_reset_confirm", kwargs={"token": token})
        anon = Client()
        resp = anon.post(url, {"new_password": STRONG_TEST_PASSWORD, "confirm_password": STRONG_TEST_PASSWORD})
        self.assertRedirects(resp, reverse("kura:login"))
        second = anon.post(url, {"new_password": STRONG_TEST_PASSWORD + "2", "confirm_password": STRONG_TEST_PASSWORD + "2"})
        self.assertRedirects(second, reverse("kura:password_reset_request"))

    def test_activation_token_expires(self):
        self._create_staff("expired.link@kura.edu")
        token = self._extract_token("expired.link@kura.edu")
        record = PasswordResetToken.objects.get(user__email="expired.link@kura.edu")
        record.expires_at = timezone.now() - timezone.timedelta(seconds=1)
        record.save(update_fields=["expires_at"])
        url = reverse("kura:password_reset_confirm", kwargs={"token": token})
        resp = Client().get(url)
        self.assertRedirects(resp, reverse("kura:password_reset_request"))
        self.assertFalse(User.objects.get(email="expired.link@kura.edu").has_usable_password())

    @patch(
        "kura.views.check_breached_password",
        side_effect=ValidationError("Password breached", code="password_breached"),
    )
    def test_activation_rejects_breached_password(self, _mock_breach):
        self._create_staff("breached.link@kura.edu")
        token = self._extract_token("breached.link@kura.edu")
        url = reverse("kura:password_reset_confirm", kwargs={"token": token})
        resp = Client().post(url, {"new_password": STRONG_TEST_PASSWORD, "confirm_password": STRONG_TEST_PASSWORD})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(User.objects.get(email="breached.link@kura.edu").has_usable_password())
        self.assertIsNone(PasswordResetToken.objects.get(user__email="breached.link@kura.edu").used_at)

    def test_creator_cannot_log_in_as_new_user(self):
        self._create_staff("no.login@kura.edu")
        anon = Client()
        for candidate in ("", "password", "KuraPass!2026#Admin", "TestPass123!"):
            resp = anon.post(reverse("kura:login"), {"email": "no.login@kura.edu", "password": candidate})
            self.assertNotEqual(resp.status_code, 302)



class SubmissionLatenessSecurityReviewTests(TestCase):
    """Verify late submissions record the real timestamp, lateness, receipt line, and hash."""

    def setUp(self):
        from decimal import Decimal
        from kura.models import Assessment, Course, CourseStaff, Enrollment, EnrollmentStatus

        self.dept = Department.objects.create(name="Late Dept", code="LATE")
        self.instructor = _create_synthetic_user("late.instructor@kura.edu", ["Instructor"])
        self.student = _create_synthetic_user("late.student@kura.edu", ["Student"])
        self.course = Course.objects.create(
            department=self.dept,
            code="LATE101",
            title="Late Course",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.instructor,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.instructor, staff_role="lead_instructor")
        Enrollment.objects.create(course=self.course, student=self.student, status=EnrollmentStatus.ACTIVE)
        self.assessment_late = Assessment.objects.create(
            course=self.course,
            title="Past Due CW",
            max_score=Decimal("100.00"),
            opens_at=timezone.now() - timezone.timedelta(days=1),
            due_date=timezone.now() - timezone.timedelta(hours=2, minutes=15),
            created_by=self.instructor,
        )
        self.assessment_ontime = Assessment.objects.create(
            course=self.course,
            title="On Time CW",
            max_score=Decimal("100.00"),
            opens_at=timezone.now() - timezone.timedelta(days=1),
            due_date=timezone.now() + timezone.timedelta(hours=2),
            created_by=self.instructor,
        )
        self.student_client, _ = create_authenticated_client(self.student)
        self.instructor_client, _ = create_authenticated_client(self.instructor)

    def _make_attempt_with_file(self, assessment):
        from kura.models import AssessmentAttempt, AttemptFile, StoredFile

        attempt = AssessmentAttempt.objects.create(
            assessment=assessment,
            student=self.student,
            attempt_no=1,
            ip_address="127.0.0.1",
        )
        stored = StoredFile.objects.create(
            original_filename="answer.pdf",
            mime_type="application/pdf",
            size_bytes=128,
            sha256_hash="a" * 64,
            uploaded_by=self.student,
        )
        AttemptFile.objects.create(attempt=attempt, file=stored)
        return attempt

    def test_late_submission_records_real_time(self):
        attempt = self._make_attempt_with_file(self.assessment_late)
        before = timezone.now()
        resp = self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        self.assertEqual(resp.status_code, 302)
        attempt.refresh_from_db()
        self.assertGreaterEqual(attempt.submitted_at, before)
        self.assertGreater(attempt.submitted_at, self.assessment_late.due_date)

    def test_late_submission_sets_late_by_seconds(self):
        attempt = self._make_attempt_with_file(self.assessment_late)
        self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        attempt.refresh_from_db()
        self.assertGreaterEqual(attempt.late_by_seconds, 2 * 3600)
        detail = self.student_client.get(reverse("kura:attempt_detail", kwargs={"attempt_id": attempt.id}))
        self.assertContains(detail, f"Late by {attempt.late_by_display}")
        marking = self.instructor_client.get(reverse("kura:grade_entry", kwargs={"attempt_id": attempt.id}))
        self.assertContains(marking, f"Late by {attempt.late_by_display}")

    def test_on_time_submission_has_zero_late_by(self):
        attempt = self._make_attempt_with_file(self.assessment_ontime)
        self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        attempt.refresh_from_db()
        self.assertEqual(attempt.late_by_seconds, 0)
        receipt = OutgoingEmail.objects.get(event_key=f"submission-receipt:{attempt.id}")
        self.assertNotIn("Late by:", receipt.body)

    def test_receipt_shows_late_line(self):
        attempt = self._make_attempt_with_file(self.assessment_late)
        self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        attempt.refresh_from_db()
        receipt = OutgoingEmail.objects.get(event_key=f"submission-receipt:{attempt.id}")
        self.assertIn("Submitted at:", receipt.body)
        self.assertIn(f"Late by: {attempt.late_by_display}", receipt.body)

    def test_hash_changes_with_submitted_at(self):
        from kura.views import compute_submission_hash

        attempt = self._make_attempt_with_file(self.assessment_ontime)
        attempt.submitted_at = timezone.now()
        hash_one = compute_submission_hash(attempt)
        attempt.submitted_at = attempt.submitted_at + timezone.timedelta(seconds=30)
        hash_two = compute_submission_hash(attempt)
        self.assertNotEqual(hash_one, hash_two)

    def test_finalize_attempts_records_real_time_and_lateness(self):
        from django.core.management import call_command

        attempt = self._make_attempt_with_file(self.assessment_late)
        before = timezone.now()
        call_command("finalize_attempts")
        attempt.refresh_from_db()
        self.assertGreaterEqual(attempt.submitted_at, before)
        self.assertGreaterEqual(attempt.late_by_seconds, 2 * 3600)


class ResultReleaseAndGradeChangeTests(TestCase):
    """Verify course result release skips ungraded/dropped students and grade changes enforce max_score."""

    def setUp(self):
        from decimal import Decimal
        from kura.models import (
            Assessment,
            AssessmentAttempt,
            AttemptStatus,
            Course,
            CourseStaff,
            Enrollment,
            EnrollmentStatus,
            Grade,
            GradeStatus,
        )

        self.head = _create_synthetic_user("rr.head@kura.edu", ["Department head"])
        self.instructor = _create_synthetic_user("rr.instructor@kura.edu", ["Instructor"])
        self.student_graded = _create_synthetic_user("rr.graded@kura.edu", ["Student"])
        self.student_ungraded = _create_synthetic_user("rr.ungraded@kura.edu", ["Student"])
        self.student_dropped = _create_synthetic_user("rr.dropped@kura.edu", ["Student"])
        self.dept = Department.objects.create(name="Results Dept", code="RES", head_user=self.head)
        self.course = Course.objects.create(
            department=self.dept,
            code="RES101",
            title="Results Course",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.instructor,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(
            course=self.course,
            user=self.instructor,
            staff_role="lead_instructor",
            can_release_grades=True,
        )
        Enrollment.objects.create(course=self.course, student=self.student_graded, status=EnrollmentStatus.ACTIVE)
        Enrollment.objects.create(course=self.course, student=self.student_ungraded, status=EnrollmentStatus.ACTIVE)
        Enrollment.objects.create(
            course=self.course,
            student=self.student_dropped,
            status=EnrollmentStatus.DROPPED,
            dropped_at=timezone.now(),
            dropped_by=self.head,
        )

        now = timezone.now()
        self.assessment = Assessment.objects.create(
            course=self.course,
            title="CW1",
            max_score=Decimal("50.00"),
            opens_at=now - timezone.timedelta(days=2),
            due_date=now - timezone.timedelta(days=1),
            created_by=self.instructor,
        )
        attempt = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student_graded,
            attempt_no=1,
            status=AttemptStatus.REQUIRES_MANUAL_GRADING,
            submitted_at=now - timezone.timedelta(days=1),
            ip_address="127.0.0.1",
        )
        self.released_grade = Grade.objects.create(
            assessment=self.assessment,
            student=self.student_graded,
            attempt=attempt,
            score=Decimal("40.00"),
            status=GradeStatus.RELEASED,
        )
        self.instructor_client, _ = create_authenticated_client(self.instructor, fresh_mfa=True)
        self.head_client, _ = create_authenticated_client(self.head, fresh_mfa=True)

    def test_release_skips_students_with_no_released_grades(self):
        from kura.models import CourseResult, GradeStatus

        resp = self.instructor_client.post(reverse("kura:course_result_release", kwargs={"course_id": self.course.id}))
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(
            CourseResult.objects.filter(
                course=self.course,
                student=self.student_graded,
                status=GradeStatus.RELEASED,
            ).exists()
        )
        self.assertFalse(
            CourseResult.objects.filter(course=self.course, student=self.student_ungraded).exists()
        )

    def test_release_skips_dropped_students(self):
        from decimal import Decimal
        from kura.models import CourseResult, GradeStatus

        dropped_draft = CourseResult.objects.create(
            course=self.course,
            student=self.student_dropped,
            final_score=Decimal("60.00"),
            status=GradeStatus.DRAFT,
        )
        self.instructor_client.post(reverse("kura:course_result_release", kwargs={"course_id": self.course.id}))
        dropped_draft.refresh_from_db()
        self.assertEqual(dropped_draft.status, GradeStatus.DRAFT)

    def test_release_lists_students_before_confirming(self):
        url = reverse("kura:course_result_release", kwargs={"course_id": self.course.id})
        resp = self.instructor_client.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, self.student_graded.email)
        self.assertContains(resp, "80.00%")
        self.assertNotContains(resp, self.student_ungraded.email)
        self.assertNotContains(resp, self.student_dropped.email)
        self.assertEqual(self.instructor_client.put(url).status_code, 405)
        self.assertEqual(self.instructor_client.delete(url).status_code, 405)

    def test_change_request_rejects_score_above_max(self):
        from kura.models import GradeChangeRequest

        url = reverse("kura:grade_change_request_create", kwargs={"grade_id": self.released_grade.id})
        resp = self.instructor_client.post(url, {"proposed_score": "55.00", "reason": "Regrade above max"})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(GradeChangeRequest.objects.filter(grade=self.released_grade).exists())

    def test_approve_revalidates_max(self):
        from decimal import Decimal
        from kura.models import ChangeRequestStatus, GradeChangeRequest

        bad_req = GradeChangeRequest.objects.create(
            grade=self.released_grade,
            requested_by=self.instructor,
            current_score=self.released_grade.score,
            proposed_score=Decimal("99.00"),
            reason="Tampered above max",
            status=ChangeRequestStatus.PENDING,
        )
        url = reverse("kura:grade_change_request_review", kwargs={"request_id": bad_req.id})
        resp = self.head_client.post(
            url,
            {"decision": ChangeRequestStatus.APPROVED, "review_note": "Approve attempt"},
        )
        self.assertEqual(resp.status_code, 400)
        bad_req.refresh_from_db()
        self.released_grade.refresh_from_db()
        self.assertEqual(bad_req.status, ChangeRequestStatus.PENDING)
        self.assertEqual(self.released_grade.score, Decimal("40.00"))

    def test_percentage_is_clamped_before_average(self):
        from decimal import Decimal
        from kura.models import Assessment, AssessmentAttempt, AttemptStatus, Grade, GradeStatus
        from kura.views import calculate_student_course_score

        now = timezone.now()
        second_assessment = Assessment.objects.create(
            course=self.course,
            title="CW2",
            max_score=Decimal("50.00"),
            opens_at=now - timezone.timedelta(days=2),
            due_date=now - timezone.timedelta(days=1),
            created_by=self.instructor,
        )
        attempt2 = AssessmentAttempt.objects.create(
            assessment=second_assessment,
            student=self.student_graded,
            attempt_no=1,
            status=AttemptStatus.REQUIRES_MANUAL_GRADING,
            submitted_at=now - timezone.timedelta(days=1),
            ip_address="127.0.0.1",
        )
        # First grade is 40/50 (80%). Second grade is inflated to 100/50 (200%), clamped to 100%.
        # Clamped average is (80 + 100) / 2 = 90.00, not (80 + 200) / 2 = 140 -> 100.
        Grade.objects.create(
            assessment=second_assessment,
            student=self.student_graded,
            attempt=attempt2,
            score=Decimal("100.00"),
            status=GradeStatus.RELEASED,
        )
        self.assertEqual(calculate_student_course_score(self.course, self.student_graded), Decimal("90.00"))

    def test_database_rejects_change_request_above_max(self):
        from decimal import Decimal
        from django.db import IntegrityError, transaction
        from kura.models import ChangeRequestStatus, GradeChangeRequest

        with self.assertRaises(IntegrityError), transaction.atomic():
            GradeChangeRequest.objects.create(
                grade=self.released_grade,
                requested_by=self.instructor,
                current_score=self.released_grade.score,
                proposed_score=Decimal("150.00"),
                assessment_max_score=Decimal("100.00"),
                reason="Above DB max constraint",
                status=ChangeRequestStatus.PENDING,
            )

    def test_database_allows_change_request_within_max(self):
        from decimal import Decimal
        from kura.models import ChangeRequestStatus, GradeChangeRequest

        req = GradeChangeRequest.objects.create(
            grade=self.released_grade,
            requested_by=self.instructor,
            current_score=self.released_grade.score,
            proposed_score=Decimal("90.00"),
            assessment_max_score=Decimal("100.00"),
            reason="Within DB max constraint",
            status=ChangeRequestStatus.PENDING,
        )
        self.assertEqual(req.proposed_score, Decimal("90.00"))
        self.assertEqual(req.assessment_max_score, Decimal("100.00"))

    def test_create_view_stores_assessment_max_score(self):
        from kura.models import GradeChangeRequest

        url = reverse("kura:grade_change_request_create", kwargs={"grade_id": self.released_grade.id})
        resp = self.instructor_client.post(url, {"proposed_score": "45.00", "reason": "Valid regrade"})
        self.assertEqual(resp.status_code, 302)
        created = GradeChangeRequest.objects.get(grade=self.released_grade)
        self.assertEqual(created.assessment_max_score, self.released_grade.assessment.max_score)


class RLSMissingContextTests(TestCase):
    """Verify PostgreSQL RLS returns zero rows when session variables are unset."""

    def test_missing_rls_user_id_returns_no_rows(self):
        from decimal import Decimal
        from django.db import connection
        from kura.models import (
            Assessment,
            AssessmentAttempt,
            AttemptStatus,
            Course,
            Grade,
            GradeStatus,
        )

        instructor = _create_synthetic_user("rls.instructor@kura.edu", ["Instructor"])
        student = _create_synthetic_user("rls.student@kura.edu", ["Student"])
        dept = Department.objects.create(name="RLS Dept", code="RLS")
        course = Course.objects.create(
            department=dept,
            code="RLS101",
            title="RLS Course",
            semester="1",
            academic_year=2026,
        )
        now = timezone.now()
        assessment = Assessment.objects.create(
            course=course,
            title="RLS CW",
            max_score=Decimal("100.00"),
            opens_at=now - timezone.timedelta(days=2),
            due_date=now - timezone.timedelta(days=1),
            created_by=instructor,
        )
        attempt = AssessmentAttempt.objects.create(
            assessment=assessment,
            student=student,
            attempt_no=1,
            status=AttemptStatus.REQUIRES_MANUAL_GRADING,
            submitted_at=now - timezone.timedelta(days=1),
            ip_address="127.0.0.1",
        )
        Grade.objects.create(
            assessment=assessment,
            student=student,
            attempt=attempt,
            score=Decimal("85.00"),
            status=GradeStatus.RELEASED,
        )
        self.assertGreater(Grade.objects.count(), 0)

        with connection.cursor() as cursor:
            cursor.execute("SET ROLE kura_app;")
            try:
                cursor.execute("RESET kura.current_user_id;")
                cursor.execute("RESET kura.service_role;")
                self.assertEqual(Grade.objects.count(), 0)
            finally:
                cursor.execute("RESET ROLE;")


class LowAndHousekeepingSecurityTests(TestCase):
    """Verify section 16 hardening: breach logging, attendance check-in, lock step-up, Coraza, jose, cookies."""

    def setUp(self):
        caches["ratelimit"].clear()

    def test_breach_check_failure_is_logged_and_allows_password(self):
        import urllib.error
        from kura.views import check_breached_password

        class _FailingOpener:
            def open(self, req, timeout=None):
                raise urllib.error.URLError("upstream unreachable")

        with (
            patch("urllib.request.build_opener", return_value=_FailingOpener()),
            self.assertLogs("kura.security", level="ERROR") as log_ctx,
        ):
            check_breached_password("UniquePass!2026#Safe")

        self.assertIn("auth.breach_check.unavailable", "\n".join(log_ctx.output))

    def test_checkin_passcode_is_eight_chars(self):
        from kura.models import Course, CourseStaff, ModuleAttendanceSession

        instructor = _create_synthetic_user("att.instructor@kura.edu", ["Instructor"])
        dept = Department.objects.create(name="Att Dept", code="ATT")
        course = Course.objects.create(
            department=dept,
            code="ATT101",
            title="Attendance Course",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=instructor,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=course, user=instructor, staff_role="lead_instructor")
        client, _ = create_authenticated_client(instructor)
        resp = client.post(
            reverse("kura:attendance_session_start", kwargs={"course_id": course.id}),
            {"title": "Week 1 Lecture", "duration_minutes": 15},
        )
        self.assertEqual(resp.status_code, 302)
        session = ModuleAttendanceSession.objects.get(course=course, title="Week 1 Lecture")
        raw_passcode = client.session[f"session_passcode_{session.id}"]
        self.assertEqual(len(raw_passcode), 8)
        self.assertRegex(raw_passcode, r"^[0-9A-F]{8}$")
        nginx_conf = (BASE_DIR / "docker" / "nginx" / "conf.d" / "kura.conf").read_text(encoding="utf-8")
        self.assertIn("/attendance/[0-9a-f-]+/checkin/?$", nginx_conf)
        self.assertIn("limit_req zone=login_limit", nginx_conf)

    def test_checkin_locks_after_five_wrong_codes(self):
        from kura.models import Course, CourseStaff, Enrollment, EnrollmentStatus, ModuleAttendanceSession
        from kura.views import hash_attendance_passcode

        instructor = _create_synthetic_user("att2.instructor@kura.edu", ["Instructor"])
        student = _create_synthetic_user("att2.student@kura.edu", ["Student"])
        dept = Department.objects.create(name="Att2 Dept", code="ATT2")
        course = Course.objects.create(
            department=dept,
            code="ATT201",
            title="Attendance Course 2",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=instructor,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=course, user=instructor, staff_role="lead_instructor")
        Enrollment.objects.create(course=course, student=student, status=EnrollmentStatus.ACTIVE)
        session = ModuleAttendanceSession.objects.create(
            course=course,
            created_by=instructor,
            title="Week 2",
            passcode_hash=hash_attendance_passcode("ABCD1234"),
            expires_at=timezone.now() + timezone.timedelta(minutes=20),
            is_active=True,
        )
        student_client, _ = create_authenticated_client(student)
        url = reverse("kura:student_checkin", kwargs={"session_id": session.id})

        with self.assertLogs("kura.security", level="WARNING") as log_ctx:
            for i in range(4):
                r = student_client.post(url, {"passcode": f"0000000{i}"})
                self.assertEqual(r.status_code, 400)
            fifth = student_client.post(url, {"passcode": "00000009"})
            self.assertEqual(fifth.status_code, 429)
            # Even the real passcode is rejected while locked.
            sixth = student_client.post(url, {"passcode": "ABCD1234"})
            self.assertEqual(sixth.status_code, 429)

        self.assertIn("attendance.checkin.locked", "\n".join(log_ctx.output))

    def test_lock_toggle_requires_step_up(self):
        admin = _create_synthetic_user("lock.admin@kura.edu", ["Admin"])
        target = _create_synthetic_user("lock.target@kura.edu", ["Instructor"])
        url = reverse("kura:user_lock_toggle", kwargs={"user_id": target.id})

        stale_client, _ = create_authenticated_client(admin, fresh_mfa=False)
        resp = stale_client.post(url)
        self.assertEqual(resp.status_code, 302)
        self.assertIn(reverse("kura:mfa_reauth"), resp["Location"])
        target.refresh_from_db()
        self.assertIsNone(target.locked_until)

        fresh_client, _ = create_authenticated_client(admin, fresh_mfa=True)
        resp_ok = fresh_client.post(url)
        self.assertEqual(resp_ok.status_code, 302)
        target.refresh_from_db()
        self.assertIsNotNone(target.locked_until)

    @skipIf(
        not (BASE_DIR / "docker" / "coraza" / "rules.d" / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf").exists(),
        "coraza exclusions missing",
    )
    def test_coraza_password_exclusion_is_path_scoped(self):
        conf = (
            BASE_DIR / "docker" / "coraza" / "rules.d" / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
        ).read_text(encoding="utf-8")
        self.assertNotIn("SecAction", conf)
        self.assertIn('SecRule REQUEST_FILENAME "@rx ^/(?:login|password/(?:change|reset)(?:/.*)?)/?$"', conf)
        self.assertNotIn("nh3", conf)

    def test_jose_shim_is_active(self):
        import jose.jwt

        self.assertEqual(jose.jwt.encode.__module__, "kura")
        self.assertEqual(jose.jwt.decode.__module__, "kura")

    def test_python_jose_not_executed(self):
        import sys

        self.assertIn("jose", sys.modules)
        self.assertEqual(sys.modules["jose"].__class__.__module__, "kura")
        self.assertFalse(hasattr(sys.modules["jose"], "__file__"))

    def test_cookie_samesite_is_lax(self):
        self.assertEqual(settings.SESSION_COOKIE_SAMESITE, "Lax")
        self.assertEqual(settings.CSRF_COOKIE_SAMESITE, "Lax")

    def test_login_post_without_csrf_returns_403(self):
        csrf_client = Client(enforce_csrf_checks=True)
        resp_login = csrf_client.post(reverse("kura:login"), {"email": "a@b.co", "password": "x"})
        self.assertEqual(resp_login.status_code, 403)
        resp_reset = csrf_client.post(reverse("kura:password_reset_request"), {"email": "a@b.co"})
        self.assertEqual(resp_reset.status_code, 403)
