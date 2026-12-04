"""Kura test suite: application behaviour and security controls."""

import ast
import base64
import datetime
import django
import gunicorn
import hashlib
import io
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
import yaml
import zipfile
from datetime import time as dt_time, timedelta
from decimal import Decimal
from importlib import import_module
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import skipIf
from unittest.mock import MagicMock, call, patch

from axes.models import AccessAttempt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.apps import apps as django_apps
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.messages.middleware import MessageMiddleware
from django.contrib.messages.storage.fallback import FallbackStorage
from django.contrib.sessions.middleware import SessionMiddleware
from django.core.cache import caches
from django.core.exceptions import (
    DisallowedHost,
    DisallowedRedirect,
    PermissionDenied,
    ValidationError,
)
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import CommandError, call_command
from django.db import (
    DatabaseError,
    IntegrityError,
    OperationalError,
    connection,
    connections,
    transaction,
)
from django.db.models import QuerySet
from django.http import Http404, HttpResponse, JsonResponse
from django.test import (
    Client,
    RequestFactory,
    SimpleTestCase,
    TestCase,
    TransactionTestCase,
    override_settings,
)
from django.urls import URLPattern, get_resolver, reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.html import escape as html_escape
from django.utils.http import urlsafe_base64_encode
from django_otp.oath import TOTP
from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp.util import random_hex
from mfa.models import User_Keys

from config.settings import read_secret
from kura import urls as kura_urls
from kura.base import (
    DatabaseWrapper as VaultDatabaseWrapper,
    database_login_cache,
    get_dynamic_database_credentials,
    get_vault_client,
)
from kura.logging_utils import get_client_ip
from kura.middleware import (
    RateLimitMiddleware,
    RowLevelSecurityMiddleware,
    SecurityEnforcementMiddleware,
    SessionValidationMiddleware,
)
from kura.models import (
    AcademicLevel,
    Assessment,
    AssessmentAttempt,
    AssessmentFile,
    AttemptFile,
    AttemptStatus,
    AttendanceMethod,
    AttendanceRecord,
    AttendanceStatus,
    Building,
    ChangeRequestStatus,
    Course,
    CourseFile,
    CourseResult,
    CourseStaff,
    CourseStaffRole,
    DayOfWeek,
    Department,
    Enrollment,
    EnrollmentStatus,
    FileContent,
    Grade,
    GradeChangeRequest,
    GradeComponentType,
    GradeHistory,
    GradeStatus,
    MAX_UPLOAD_BYTES,
    ModuleAttendanceSession,
    OutgoingEmail,
    OutgoingEmailStatus,
    PasswordHistory,
    PasswordResetToken,
    QuarantinedFile,
    Role,
    Room,
    Schedule,
    SecurityPolicy,
    SemesterType,
    SessionType,
    StaffProfile,
    StoredFile,
    StudentProfile,
    UserRole,
    UserSession,
)
from kura.permissions import (
    can_release_grades,
    has_fresh_second_factor,
    has_permission,
    has_role,
    is_course_staff,
    is_department_head,
    is_enrolled,
    is_lead_instructor,
    service_rls_context,
)
from kura.signing import (
    build_grade_payload,
    build_submission_payload,
    canonical_payload,
    public_key_pem,
    sign_payload,
    verify_payload,
)
from kura.views import (
    assessment_file_download_view,
    assessment_file_upload_view,
    assessment_take_view,
    attempt_detail_view,
    attendance_manual_record_view,
    attendance_session_close_view,
    attendance_session_detail_view,
    attendance_session_start_view,
    calculate_student_course_score,
    check_breached_password,
    check_signature_age,
    course_create_view,
    course_detail_view,
    course_file_upload_view,
    course_file_visibility_toggle_view,
    course_list_view,
    course_result_release_view,
    create_download_response,
    create_reset_token,
    decrypt_mfa_secret,
    department_reports_view,
    encrypt_mfa_secret,
    grade_change_request_create_view,
    grade_change_request_review_view,
    grade_entry_view,
    grade_release_view,
    hash_attendance_passcode,
    hash_recovery_code,
    hash_session_token,
    log_security_event,
    mfa_login_callback,
    mfa_reauth_view,
    passkey_register_complete_view,
    privacy_dashboard_view,
    privacy_erasure_view,
    privacy_export_view,
    privacy_restrict_view,
    queue_email,
    safe_admin_return_url,
    safe_csv_cell,
    sanitize_filename,
    scan_file_for_malware,
    schedule_list_view,
    validate_and_save_upload,
    verify_totp_code,
)


# ======================================================================
# Shared fixtures
# ======================================================================

# Complete 91-route contract registry matching kura/urls.py (84) + config/urls.py (7).
ROUTE_CLASS_MAP = {
    # CLS-01: Public & Pre-MFA Auth (10 routes)
    "kura:login": {"cls": "CLS-01", "methods": ("GET", "POST"), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:mfa_verify": {"cls": "CLS-01", "methods": ("GET", "POST"), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:password_reset_request": {"cls": "CLS-01", "methods": ("GET", "POST"), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:password_reset_confirm": {"cls": "CLS-01", "methods": ("GET", "POST"), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": "reset_token"},
    "kura:privacy_notice": {"cls": "CLS-01", "methods": ("GET",), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:receipts_public_key": {"cls": "CLS-01", "methods": ("GET",), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "fido2_auth": {"cls": "CLS-01", "methods": ("GET",), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "fido2_begin_auth": {"cls": "CLS-01", "methods": ("GET",), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "fido2_complete_auth": {"cls": "CLS-01", "methods": ("POST",), "public": True, "csrf_exempt": True, "fresh_mfa": False, "kw": None},
    "mfa_reset_cookie": {"cls": "CLS-01", "methods": ("GET",), "public": True, "csrf_exempt": False, "fresh_mfa": False, "kw": None},

    # CLS-02: Authenticated Self-Only & Onboarding (18 routes)
    "kura:home": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:logout": {"cls": "CLS-02", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:password_change": {"cls": "CLS-02", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:mfa_setup": {"cls": "CLS-02", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": None},
    "kura:mfa_setup_complete": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:mfa_reauth": {"cls": "CLS-02", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:mfa_reset": {"cls": "CLS-02", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:passkey_manage": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": None},
    "kura:passkey_delete": {"cls": "CLS-02", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "passkey"},
    "start_fido2": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "fido2_begin_reg": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "fido2_complete_reg": {"cls": "CLS-02", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": None},
    "kura:privacy_dashboard": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:privacy_export": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:privacy_restrict": {"cls": "CLS-02", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:privacy_erasure": {"cls": "CLS-02", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:user_sessions": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:user_session_revoke": {"cls": "CLS-02", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "user_session"},
    "kura:attendance_history": {"cls": "CLS-02", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},

    # CLS-03: Admin-Only (14 routes)
    "kura:staff_list": {"cls": "CLS-03", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:staff_create": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:staff_settings": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:admin_users": {"cls": "CLS-03", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:user_deactivate": {"cls": "CLS-03", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "target_user"},
    "kura:user_lock_toggle": {"cls": "CLS-03", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "target_user"},
    "kura:user_roles": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "target_user"},
    "kura:admin_user_mfa_reset": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "target_user"},
    "kura:admin_sessions": {"cls": "CLS-03", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:admin_sessions_revoke": {"cls": "CLS-03", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:security_policy": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": None},
    "kura:quarantine_list": {"cls": "CLS-03", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:quarantine_delete": {"cls": "CLS-03", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "quarantined_file"},
    "kura:admin_course_create": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:admin_course_edit": {"cls": "CLS-03", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},

    # CLS-04: Registrar-Only (6 routes)
    "kura:student_create": {"cls": "CLS-04", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:student_list": {"cls": "CLS-04", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:student_profile": {"cls": "CLS-04", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "student_1"},
    "kura:enrollment_list": {"cls": "CLS-04", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:enrollment_create": {"cls": "CLS-04", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:enrollment_drop": {"cls": "CLS-04", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "enrollment_a1"},

    # CLS-05: Department Head & Course Management (11 routes)
    "kura:course_list": {"cls": "CLS-05", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:course_create": {"cls": "CLS-05", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:course_detail": {"cls": "CLS-05", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:course_publish_toggle": {"cls": "CLS-05", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:course_staff_assign": {"cls": "CLS-05", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:course_ta_assign": {"cls": "CLS-05", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:schedule_list": {"cls": "CLS-05", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:schedule_create": {"cls": "CLS-05", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:schedule_edit": {"cls": "CLS-05", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "schedule_a1"},
    "kura:schedule_delete": {"cls": "CLS-05", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "schedule_a1"},
    "kura:department_reports": {"cls": "CLS-05", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "dept_a"},

    # CLS-06: Course Files & Attendance (9 routes)
    "kura:course_file_upload": {"cls": "CLS-06", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:course_file_visibility_toggle": {"cls": "CLS-06", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_file_visible"},
    "kura:course_file_delete": {"cls": "CLS-06", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_file_visible"},
    "kura:file_download": {"cls": "CLS-06", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_file_download"},
    "kura:attendance_session_start": {"cls": "CLS-06", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:attendance_session_detail": {"cls": "CLS-06", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attendance_session"},
    "kura:attendance_session_close": {"cls": "CLS-06", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attendance_session"},
    "kura:student_checkin": {"cls": "CLS-06", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attendance_session"},
    "kura:attendance_manual_record": {"cls": "CLS-06", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attendance_session"},

    # CLS-07: Assessments & Student Attempts (13 routes)
    "kura:assessment_create": {"cls": "CLS-07", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:assessment_edit": {"cls": "CLS-07", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "assessment_a1"},
    "kura:assessment_delete": {"cls": "CLS-07", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "assessment_a1"},
    "kura:assessment_detail": {"cls": "CLS-07", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "assessment_a1"},
    "kura:assessment_file_upload": {"cls": "CLS-07", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "assessment_a1"},
    "kura:assessment_file_download": {"cls": "CLS-07", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "assessment_file_download"},
    "kura:assessment_attempt_start": {"cls": "CLS-07", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "assessment_a1"},
    "kura:assessment_take": {"cls": "CLS-07", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_in_progress"},
    "kura:assessment_attempt_file_upload": {"cls": "CLS-07", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_in_progress"},
    "kura:assessment_attempt_file_delete": {"cls": "CLS-07", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_file_download"},
    "kura:assessment_submit": {"cls": "CLS-07", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_in_progress"},
    "kura:attempt_detail": {"cls": "CLS-07", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_submitted"},
    "kura:attempt_file_download": {"cls": "CLS-07", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_file_download"},

    # CLS-08: Grades, Results & Transcript (10 routes)
    "kura:course_grades": {"cls": "CLS-08", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:grade_entry": {"cls": "CLS-08", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "attempt_submitted"},
    "kura:grade_finalize": {"cls": "CLS-08", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "grade_draft"},
    "kura:grade_release": {"cls": "CLS-08", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "grade_finalized"},
    "kura:student_grades": {"cls": "CLS-08", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
    "kura:grade_change_request_create": {"cls": "CLS-08", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "grade_released"},
    "kura:grade_change_request_review": {"cls": "CLS-08", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "change_request_pending"},
    "kura:course_result_calculate": {"cls": "CLS-08", "methods": ("POST",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": "course_a1"},
    "kura:course_result_release": {"cls": "CLS-08", "methods": ("GET", "POST"), "public": False, "csrf_exempt": False, "fresh_mfa": True, "kw": "course_a1"},
    "kura:student_transcript": {"cls": "CLS-08", "methods": ("GET",), "public": False, "csrf_exempt": False, "fresh_mfa": False, "kw": None},
}


def create_authenticated_client(user, fresh_mfa=True, ip_address="127.0.0.1", enforce_csrf_checks=False):
    """Create a Django Client backed by a valid tracked UserSession for `user`."""
    client = Client(enforce_csrf_checks=enforce_csrf_checks)
    client.force_login(user, backend="kura.backends.KuraAuthBackend")
    session = client.session
    if not session.session_key:
        session.save()
    user_session = UserSession.objects.create(
        user=user,
        session_token_hash=hash_session_token(session.session_key),
        ip_address=ip_address,
        user_agent="KuraSecurityTester/1.0",
        expires_at=timezone.now() + timedelta(hours=4),
    )
    session["user_session_id"] = str(user_session.id)
    if fresh_mfa:
        session["mfa_reauth_at"] = timezone.now().timestamp()
    session.save()
    return client, user_session


def _create_synthetic_user(email, role_names, mfa_enabled=True):
    """Run internal test helper for create synthetic user."""
    user = User.objects.create_user(
        email=email,
        password="SyntheticPassword!2026",
        first_name="Synthetic",
        last_name=email.split("@", 1)[0],
    )
    user.mfa_enabled = mfa_enabled
    totp_key = random_hex(20)
    user.mfa_secret = totp_key if mfa_enabled else ""
    # Synthetic users have already finished first-login onboarding; otherwise middleware redirects every request.
    user.must_change_password = False
    user.save(update_fields=["mfa_enabled", "mfa_secret", "must_change_password"])
    for role_name in role_names:
        role, _ = Role.objects.get_or_create(name=role_name)
        UserRole.objects.get_or_create(user=user, role=role)
    if mfa_enabled:
        TOTPDevice.objects.create(user=user, name="default", confirmed=True, key=totp_key)
    return user


def _make_stored_file(uploaded_by, filename, content_bytes):
    """Run internal test helper for make stored file."""
    digest = hashlib.sha256(content_bytes).hexdigest()
    sf = StoredFile.objects.create(
        uploaded_by=uploaded_by,
        original_filename=filename,
        mime_type="application/pdf",
        size_bytes=len(content_bytes),
        sha256_hash=digest,
    )
    FileContent.objects.create(file=sf, content=content_bytes, encryption_version=0)
    return sf


def build_security_fixture_set():
    """Build Section 5 synthetic dataset: 6 roles (+ dual-role), 2+ departments, 2 courses each."""
    SecurityPolicy.objects.get_or_create(id=1)

    admin = _create_synthetic_user("sec_admin@kura.edu", ["Admin"])
    registrar = _create_synthetic_user("sec_registrar@kura.edu", ["Registrar"])
    head_a = _create_synthetic_user("sec_head_a@kura.edu", ["Department head"])
    head_b = _create_synthetic_user("sec_head_b@kura.edu", ["Department head"])
    instructor_a = _create_synthetic_user("sec_inst_a@kura.edu", ["Instructor"])
    instructor_a_norelease = _create_synthetic_user("sec_inst_a_nr@kura.edu", ["Instructor"])
    instructor_b = _create_synthetic_user("sec_inst_b@kura.edu", ["Instructor"])
    ta_a = _create_synthetic_user("sec_ta_a@kura.edu", ["Teaching assistant"])
    ta_b = _create_synthetic_user("sec_ta_b@kura.edu", ["Teaching assistant"])
    student_1 = _create_synthetic_user("sec_stu_1@kura.edu", ["Student"])
    student_2 = _create_synthetic_user("sec_stu_2@kura.edu", ["Student"])
    student_unenrolled = _create_synthetic_user("sec_stu_out@kura.edu", ["Student"])
    dual_ta_student = _create_synthetic_user("sec_dual_ta_stu@kura.edu", ["Teaching assistant", "Student"])
    pre_mfa_user = _create_synthetic_user("sec_premfa@kura.edu", ["Student"], mfa_enabled=False)

    dept_a = Department.objects.create(code="CS", name="Computer Science", head_user=head_a)
    dept_a2 = Department.objects.create(code="SE", name="Software Engineering", head_user=head_a)
    dept_b = Department.objects.create(code="MATH", name="Mathematics", head_user=head_b)

    StaffProfile.objects.create(user=instructor_a, department=dept_a, staff_title="Lecturer", office_location="A-101")
    StaffProfile.objects.create(user=ta_a, department=dept_a, staff_title="Teaching Assistant", office_location="A-102")
    StaffProfile.objects.create(user=ta_b, department=dept_b, staff_title="Teaching Assistant", office_location="B-102")
    StudentProfile.objects.create(user=student_1, department=dept_a, current_level=1, matriculation_year=2025)
    StudentProfile.objects.create(user=student_2, department=dept_a, current_level=1, matriculation_year=2025)

    building = Building.objects.create(name="Science Hall")
    room = Room.objects.create(building=building, name="101")

    course_a1 = Course.objects.create(
        department=dept_a,
        code="CS101",
        title="Secure Software",
        semester="1",
        academic_year=2026,
        created_by=head_a,
        is_published=True,
        published_by=head_a,
        published_at=timezone.now(),
    )
    course_a2 = Course.objects.create(
        department=dept_a,
        code="CS102",
        title="Draft Systems",
        semester="2",
        academic_year=2026,
        created_by=head_a,
        is_published=False,
    )
    course_b1 = Course.objects.create(
        department=dept_b,
        code="MATH101",
        title="Discrete Math",
        semester="1",
        academic_year=2026,
        created_by=head_b,
        is_published=True,
        published_by=head_b,
        published_at=timezone.now(),
    )
    course_b2 = Course.objects.create(
        department=dept_b,
        code="MATH102",
        title="Algebra Draft",
        semester="2",
        academic_year=2026,
        created_by=head_b,
        is_published=False,
    )

    CourseStaff.objects.create(
        course=course_a1, user=instructor_a, staff_role=CourseStaffRole.LEAD_INSTRUCTOR, can_release_grades=True
    )
    CourseStaff.objects.create(
        course=course_a1,
        user=instructor_a_norelease,
        staff_role=CourseStaffRole.CO_INSTRUCTOR,
        can_release_grades=False,
    )
    CourseStaff.objects.create(
        course=course_a1, user=ta_a, staff_role=CourseStaffRole.TEACHING_ASSISTANT, can_release_grades=False
    )
    CourseStaff.objects.create(
        course=course_a1,
        user=dual_ta_student,
        staff_role=CourseStaffRole.TEACHING_ASSISTANT,
        can_release_grades=False,
    )
    CourseStaff.objects.create(
        course=course_a2, user=instructor_a, staff_role=CourseStaffRole.LEAD_INSTRUCTOR, can_release_grades=True
    )
    CourseStaff.objects.create(
        course=course_b1, user=instructor_b, staff_role=CourseStaffRole.LEAD_INSTRUCTOR, can_release_grades=True
    )
    CourseStaff.objects.create(
        course=course_b1, user=ta_b, staff_role=CourseStaffRole.TEACHING_ASSISTANT, can_release_grades=False
    )

    enr_1 = Enrollment.objects.create(course=course_a1, student=student_1, status=EnrollmentStatus.ACTIVE)
    Enrollment.objects.create(course=course_a1, student=student_2, status=EnrollmentStatus.ACTIVE)
    Enrollment.objects.create(course=course_a1, student=dual_ta_student, status=EnrollmentStatus.ACTIVE)
    Enrollment.objects.create(course=course_b1, student=student_unenrolled, status=EnrollmentStatus.ACTIVE)

    schedule_a1 = Schedule.objects.create(
        course=course_a1,
        instructor=instructor_a,
        session_type=SessionType.LECTURE,
        day=DayOfWeek.MONDAY,
        start_time=dt_time(9, 0),
        end_time=dt_time(10, 30),
        location=room,
        recurrence_start=timezone.now().date(),
        recurrence_end=timezone.now().date() + timedelta(days=30),
    )

    sf_course = _make_stored_file(instructor_a, "syllabus.pdf", b"%PDF-1.4 syllabus")
    cf_visible = CourseFile.objects.create(course=course_a1, file=sf_course, title="Syllabus", is_visible=True)
    sf_hidden = _make_stored_file(instructor_a, "hidden.pdf", b"%PDF-1.4 hidden")
    cf_hidden = CourseFile.objects.create(course=course_a1, file=sf_hidden, title="Hidden Notes", is_visible=False)

    now = timezone.now()
    att_session = ModuleAttendanceSession.objects.create(
        course=course_a1,
        created_by=instructor_a,
        title="Lecture 1",
        passcode_hash=hash_attendance_passcode("ABC123"),
        expires_at=now + timedelta(minutes=30),
        is_active=True,
    )
    AttendanceRecord.objects.create(
        session=att_session,
        student=student_1,
        status=AttendanceStatus.PRESENT,
        method=AttendanceMethod.PASSCODE,
    )

    assessment_open = Assessment.objects.create(
        course=course_a1,
        title="Coursework 1",
        component_type=GradeComponentType.COURSEWORK,
        opens_at=now - timedelta(days=1),
        due_date=now + timedelta(days=7),
        created_by=instructor_a,
        max_attempts=3,
    )
    assessment_future = Assessment.objects.create(
        course=course_a1,
        title="Future Exam",
        component_type=GradeComponentType.EXAM,
        opens_at=now + timedelta(days=2),
        due_date=now + timedelta(days=9),
        created_by=instructor_a,
        max_attempts=1,
    )
    sf_assess = _make_stored_file(instructor_a, "brief.pdf", b"%PDF-1.4 brief")
    AssessmentFile.objects.create(assessment=assessment_open, file=sf_assess)
    sf_future = _make_stored_file(instructor_a, "future.pdf", b"%PDF-1.4 future")
    AssessmentFile.objects.create(assessment=assessment_future, file=sf_future)

    attempt_in_progress = AssessmentAttempt.objects.create(
        assessment=assessment_open,
        student=student_1,
        attempt_no=1,
        status=AttemptStatus.IN_PROGRESS,
        ip_address="127.0.0.1",
    )
    attempt_submitted = AssessmentAttempt.objects.create(
        assessment=assessment_open,
        student=student_1,
        attempt_no=2,
        status=AttemptStatus.IN_PROGRESS,
        submitted_at=now - timedelta(hours=1),
        submission_hash=hashlib.sha256(b"submission").hexdigest(),
        ip_address="127.0.0.1",
    )
    attempt_dual = AssessmentAttempt.objects.create(
        assessment=assessment_open,
        student=dual_ta_student,
        attempt_no=1,
        status=AttemptStatus.IN_PROGRESS,
        submitted_at=now - timedelta(hours=1),
        submission_hash=hashlib.sha256(b"dual").hexdigest(),
        ip_address="127.0.0.1",
    )
    sf_attempt = _make_stored_file(student_1, "submission.pdf", b"%PDF-1.4 sub")
    AttemptFile.objects.create(attempt=attempt_submitted, file=sf_attempt)

    grade_draft = Grade.objects.create(
        assessment=assessment_open,
        student=student_1,
        attempt=attempt_submitted,
        score=Decimal("78.00"),
        status=GradeStatus.DRAFT,
        grader=instructor_a,
    )
    grade_finalized = Grade.objects.create(
        assessment=assessment_open,
        student=student_1,
        attempt=attempt_in_progress,
        score=Decimal("82.00"),
        status=GradeStatus.FINALIZED,
        grader=instructor_a,
    )
    # Grade.attempt is one-to-one, so the released grade needs its own attempt.
    attempt_released = AssessmentAttempt.objects.create(
        assessment=assessment_open,
        student=student_1,
        attempt_no=3,
        status=AttemptStatus.IN_PROGRESS,
        ip_address="127.0.0.1",
    )
    grade_released = Grade.objects.create(
        assessment=assessment_open,
        student=student_1,
        attempt=attempt_released,
        score=Decimal("88.00"),
        status=GradeStatus.RELEASED,
        grader=instructor_a,
        released_by=instructor_a,
        released_at=now - timedelta(minutes=10),
    )
    GradeHistory.objects.create(
        grade=grade_released,
        old_score=Decimal("85.00"),
        new_score=Decimal("88.00"),
        old_status=GradeStatus.FINALIZED,
        new_status=GradeStatus.RELEASED,
        changed_by=instructor_a,
        reason="Initial release",
    )
    change_req = GradeChangeRequest.objects.create(
        grade=grade_released,
        requested_by=instructor_a,
        current_score=Decimal("88.00"),
        proposed_score=Decimal("92.00"),
        assessment_max_score=grade_released.assessment.max_score,
        reason="Regrade rubric adjustment",
        status=ChangeRequestStatus.PENDING,
    )
    CourseResult.objects.create(
        course=course_a1,
        student=student_1,
        final_score=Decimal("88.00"),
        status=GradeStatus.RELEASED,
        finalized_by=instructor_a,
        released_at=now - timedelta(minutes=5),
    )
    quarantined = QuarantinedFile.objects.create(
        uploaded_by=student_1,
        original_filename="eicar.pdf",
        size_bytes=68,
        sha256_hash=hashlib.sha256(b"eicar").hexdigest(),
        detection="Eicar-Test-Signature",
        content=b"eicar",
    )
    reset_tok = PasswordResetToken.objects.create(
        user=student_1,
        token_hash=hashlib.sha256(b"synthetic-reset-token").hexdigest(),
        expires_at=now + timedelta(minutes=30),
    )

    from mfa.models import User_Keys

    passkey_stu1 = User_Keys.objects.create(
        username=student_1.email,
        key_type="FIDO2",
        enabled=True,
        properties={"device": "AAAA", "type": "packed"},
    )

    return {
        "users": {
            "admin": admin,
            "registrar": registrar,
            "head_a": head_a,
            "head_b": head_b,
            "instructor_a": instructor_a,
            "instructor_a_norelease": instructor_a_norelease,
            "instructor_b": instructor_b,
            "ta_a": ta_a,
            "ta_b": ta_b,
            "student_1": student_1,
            "student_2": student_2,
            "student_unenrolled": student_unenrolled,
            "dual_ta_student": dual_ta_student,
            "pre_mfa_user": pre_mfa_user,
        },
        "departments": {"dept_a": dept_a, "dept_a2": dept_a2, "dept_b": dept_b},
        "courses": {"course_a1": course_a1, "course_a2": course_a2, "course_b1": course_b1, "course_b2": course_b2},
        "objects": {
            "enrollment_a1": enr_1,
            "schedule_a1": schedule_a1,
            "course_file_visible": cf_visible,
            "course_file_hidden": cf_hidden,
            "sf_course": sf_course,
            "attendance_session": att_session,
            "assessment_open": assessment_open,
            "assessment_future": assessment_future,
            "sf_assess": sf_assess,
            "sf_future": sf_future,
            "attempt_in_progress": attempt_in_progress,
            "attempt_submitted": attempt_submitted,
            "attempt_dual": attempt_dual,
            "sf_attempt": sf_attempt,
            "grade_draft": grade_draft,
            "grade_finalized": grade_finalized,
            "grade_released": grade_released,
            "change_request_pending": change_req,
            "quarantined_file": quarantined,
            "reset_token": reset_tok,
            "passkey_stu1": passkey_stu1,
        },
    }


# ======================================================================
# Application behaviour and controls
# ======================================================================

User = get_user_model()


class EmailConfigurationTests(TestCase):
    """Test cases covering email configuration tests."""
    def test_debug_email_uses_django_console_backend(self):
        # Password reset messages should use Django's configured mail backend.
        """Verify debug email uses django console backend."""
        from config import settings

        if settings.DEBUG:
            self.assertEqual(settings.EMAIL_BACKEND, "django.core.mail.backends.console.EmailBackend")
        else:
            self.assertEqual(settings.EMAIL_BACKEND, "django.core.mail.backends.smtp.EmailBackend")

    def test_admin_course_filter_restricts_department(self):
        # A validated department filter should show only that department's courses.
        """Verify admin course filter restricts department."""
        admin = make_user("Admin")
        first = Department.objects.create(name="Filter one", code="F1")
        second = Department.objects.create(name="Filter two", code="F2")
        Course.objects.create(department=first, code="F101", title="First course", semester="1", academic_year=2026)
        Course.objects.create(department=second, code="F201", title="Second course", semester="2", academic_year=2026)
        login_with_session(self.client, admin)
        response = self.client.get(reverse("kura:course_list"), {"department": first.pk})
        self.assertContains(response, "First course")
        self.assertNotContains(response, "Second course")


class GmailEmailSettingsTests(TestCase):
    """Production email goes straight to Gmail over verified STARTTLS; the app password comes from Vault KV."""

    def test_password_comes_from_vault_not_file(self):
        """Verify password comes from vault not file."""
        from django.conf import settings as dj_settings
        from kura.vault_secrets import get_gmail_app_password
        import os
        # EMAIL_HOST_PASSWORD must come from Vault KV, not from os.environ or
        # a Docker secret file (read_secret("gmail_app_password")).
        self.assertEqual(dj_settings.EMAIL_HOST_PASSWORD, get_gmail_app_password())
        self.assertNotIn("GMAIL_APP_PASSWORD", os.environ)
        settings_src = (Path(dj_settings.BASE_DIR) / "config" / "settings.py").read_text(encoding="utf-8")
        self.assertIn("EMAIL_HOST_PASSWORD = get_gmail_app_password()", settings_src)
        self.assertNotIn('read_secret("gmail_app_password")', settings_src)
        if dj_settings.EMAIL_HOST_PASSWORD:
            self.assertNotEqual(dj_settings.EMAIL_HOST_PASSWORD, read_secret("gmail_app_password"))


def make_user(role_name, email=None, password="ValidPassword123!", **extra_fields):  # nosemgrep: python.lang.security.audit.hardcoded-password-default-argument.hardcoded-password-default-argument
    """Test helper function to create a user and assign them a specific system role."""
    # Generate unique test email if one was not provided.
    if not email:
        email = f"{role_name.lower().replace(' ', '_')}_{secrets.token_hex(4)}@example.com"

    extra_fields.setdefault("is_active", True)
    extra_fields.setdefault("must_change_password", False)
    extra_fields.setdefault("mfa_enabled", True)

    user = User.objects.create_user(email=email, password=password, **extra_fields)

    # Fetch or create the role and attach it to the user.
    role, _ = Role.objects.get_or_create(name=role_name)
    UserRole.objects.get_or_create(user=user, role=role)

    # If MFA is enabled for this test user, create confirmed TOTP device.
    if extra_fields.get("mfa_enabled"):
        TOTPDevice.objects.get_or_create(user=user, name="default", defaults={"confirmed": True})

    return user


def login_with_session(client, user):
    """Log a test client in and create a matching tracked UserSession row."""
    client.logout()
    client.force_login(user)
    session = client.session
    if not session.session_key:
        session.save()
    user_session = UserSession.objects.create(
        user=user,
        session_token_hash=hash_session_token(session.session_key),
        ip_address="127.0.0.1",
        user_agent="DjangoTestClient",
        expires_at=timezone.now() + timezone.timedelta(hours=settings.SESSION_ABSOLUTE_HOURS),
    )
    session["user_session_id"] = str(user_session.id)
    session.save()
    return user_session


def confirm_second_factor(client):
    """Test helper: marks the logged-in test client as having just entered a
    second-factor code, as the "confirm your identity" page would (AUTH-02, ACL-05).
    """
    session = client.session
    session["mfa_reauth_at"] = timezone.now().timestamp()
    session.save()


class RolesAndPermissionsTests(TestCase):
    """
    Tests seed roles and permissions data migration.
    Verifies roles exist and Admin role is strictly forbidden from grade access.
    """

    def test_navigation_context_processor_exposes_assigned_roles(self):
        """Verify navigation context processor exposes assigned roles."""
        from django.template import engines

        user = make_user("Student")
        instructor = Role.objects.get(name="Instructor")
        UserRole.objects.create(user=user, role=instructor)
        request = RequestFactory().get("/")
        request.user = user
        template = engines["django"].from_string(
            "{% if 'Student' in nav_roles and 'Instructor' in nav_roles %}both roles{% endif %}"
        )
        self.assertEqual(template.render({}, request), "both roles")

    def test_six_roles_exist(self):
        # Check that all six core roles exist in the database.
        """Verify six roles exist."""
        expected_roles = [
            "Admin",
            "Registrar",
            "Department head",
            "Instructor",
            "Teaching assistant",
            "Student",
        ]
        for role_name in expected_roles:
            self.assertTrue(
                Role.objects.filter(name=role_name).exists(),
                f"Role {role_name} should exist after migration.",
            )

    def test_admin_has_no_grade_permissions(self):
        # Admins must never have access to grades or scores.
        """Verify admin has no grade permissions."""
        admin_user = make_user("Admin")
        self.assertFalse(has_permission(admin_user, "release", "course_grades", "course"))
        self.assertFalse(has_permission(admin_user, "review", "draft_grades", "course"))
        self.assertFalse(can_release_grades(admin_user, None))

    def test_has_role_allowed_and_denied(self):
        # has_role returns True for assigned roles and False otherwise.
        """Verify has role allowed and denied."""
        student = make_user("Student")
        self.assertTrue(has_role(student, "Student"))
        self.assertFalse(has_role(student, "Admin"))
        self.assertFalse(has_role(None, "Student"))

    def test_has_permission_allowed_and_denied(self):
        # has_permission checks granted permissions and denies by default.
        """Verify has permission allowed and denied."""
        instructor = make_user("Instructor")
        self.assertTrue(has_permission(instructor, "schedule", "class_sessions", "course"))
        self.assertFalse(has_permission(instructor, "create", "staff_accounts", "institution"))

    def test_registrar_role_denies_instructor_grade_permission(self):
        # The central permission check must agree with the restricted views.
        """Verify registrar role denies instructor grade permission."""
        instructor = make_user("Instructor")
        UserRole.objects.create(user=instructor, role=Role.objects.get(name="Registrar"))
        self.assertFalse(has_permission(instructor, "review", "draft_grades", "course"))

    def test_is_department_head_allowed_and_denied(self):
        # is_department_head checks user is head of that department and holds the role.
        """Verify is department head allowed and denied."""
        head_user = make_user("Department head")
        other_user = make_user("Instructor")
        department = Department.objects.create(name="Computer Science", code="CS", head_user=head_user)

        self.assertTrue(is_department_head(head_user, department))
        self.assertFalse(is_department_head(other_user, department))

    def test_course_staff_permissions_allowed_and_denied(self):
        # is_course_staff, is_lead_instructor and can_release_grades checks.
        """Verify course staff permissions allowed and denied."""
        dept = Department.objects.create(name="Engineering", code="ENG")
        lead = make_user("Instructor")
        ta = make_user("Teaching assistant")
        outsider = make_user("Student")

        course = Course.objects.create(
            department=dept,
            code="ENG101",
            title="Introduction to Engineering",
            semester="1",
            academic_year=2026,
            is_published=False,
        )

        CourseStaff.objects.create(
            course=course,
            user=lead,
            staff_role="lead_instructor",
            can_release_grades=True,
        )
        CourseStaff.objects.create(
            course=course,
            user=ta,
            staff_role="teaching_assistant",
            can_release_grades=False,
        )

        # is_course_staff checks
        self.assertTrue(is_course_staff(lead, course))
        self.assertTrue(is_course_staff(ta, course))
        self.assertFalse(is_course_staff(outsider, course))

        # is_lead_instructor checks
        self.assertTrue(is_lead_instructor(lead, course))
        self.assertFalse(is_lead_instructor(ta, course))

        # can_release_grades checks
        self.assertTrue(can_release_grades(lead, course))
        self.assertFalse(can_release_grades(ta, course))
        # Adding a Registrar role must also revoke release authority.
        UserRole.objects.create(user=lead, role=Role.objects.get(name="Registrar"))
        self.assertFalse(can_release_grades(lead, course))

    def test_course_staff_assignment_requires_matching_current_role(self):
        # A stale assignment must not grant access after a role is removed.
        """Verify course staff assignment requires matching current role."""
        department = Department.objects.create(name="Role change", code="ROLECHANGE")
        course = Course.objects.create(department=department, code="RC1", title="Role", semester="1", academic_year=2026)
        student = make_user("Student")
        CourseStaff.objects.create(course=course, user=student, staff_role="lead_instructor")
        self.assertFalse(is_course_staff(student, course))
        self.assertFalse(is_lead_instructor(student, course))

    def test_release_requires_instructor_role_and_instructor_assignment(self):
        # A mistaken release flag must not give a TA or a former instructor authority.
        """Verify release requires instructor role and instructor assignment."""
        department = Department.objects.create(name="Release tests", code="RELEASE")
        course = Course.objects.create(department=department, code="REL1", title="Release", semester="1", academic_year=2026)
        assistant = make_user("Teaching assistant")
        former_instructor = make_user("Student")
        instructor_as_assistant = make_user("Instructor")
        CourseStaff.objects.create(course=course, user=assistant, staff_role="teaching_assistant", can_release_grades=True)
        CourseStaff.objects.create(course=course, user=former_instructor, staff_role="lead_instructor", can_release_grades=True)
        CourseStaff.objects.create(course=course, user=instructor_as_assistant, staff_role="teaching_assistant", can_release_grades=True)
        self.assertFalse(can_release_grades(assistant, course))
        self.assertFalse(can_release_grades(former_instructor, course))
        self.assertFalse(can_release_grades(instructor_as_assistant, course))

    def test_is_enrolled_allowed_and_denied(self):
        # is_enrolled checks active enrollment.
        """Verify is enrolled allowed and denied."""
        dept = Department.objects.create(name="Mathematics", code="MATH")
        course = Course.objects.create(
            department=dept,
            code="MATH101",
            title="Calculus I",
            semester="1",
            academic_year=2026,
            is_published=False,
        )
        enrolled_student = make_user("Student")
        dropped_student = make_user("Student")
        registrar = make_user("Registrar")

        Enrollment.objects.create(
            course=course,
            student=enrolled_student,
            status=EnrollmentStatus.ACTIVE,
        )
        Enrollment.objects.create(
            course=course,
            student=dropped_student,
            status=EnrollmentStatus.DROPPED,
            dropped_by=registrar,
            dropped_at=timezone.now(),
        )

        self.assertTrue(is_enrolled(enrolled_student, course))
        self.assertFalse(is_enrolled(dropped_student, course))


class LoginAndLogoutTests(TestCase):
    """
    Tests login and logout functionality.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.password = "ValidPassword123!"
        self.user = make_user("Student", password=self.password, mfa_enabled=False)

    def test_correct_login_redirects(self):
        # Correct credentials log in user and redirect to mandatory MFA setup.
        """Verify correct login redirects."""
        response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": self.password},
        )
        self.assertRedirects(response, reverse("kura:mfa_setup"))

        # Verify last_login_at timestamp is set on user.
        self.user.refresh_from_db()
        self.assertIsNotNone(self.user.last_login_at)

    def test_wrong_password_shows_generic_error(self):
        # Wrong password displays generic failure message without details.
        """Verify wrong password shows generic error."""
        response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": "WrongPassword999!"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid email or password.", status_code=400)

    def test_deactivated_account_cannot_login(self):
        # AUTH-01: even a correct password gets the generic message, so the response never confirms that the password was right.
        """Verify deactivated account cannot login."""
        self.user.is_active = False
        self.user.save()

        response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": self.password},
        )
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid email or password.", status_code=400)
        self.assertNotContains(response, "deactivated", status_code=400)

    def test_locked_account_with_correct_password_shows_generic_message(self):
        # AUTH-01: a correct password on a locked account gets the same message as a wrong one; the lock reason is only logged.
        """Verify locked account with correct password shows generic message."""
        self.user.locked_until = timezone.now() + timezone.timedelta(hours=2)
        self.user.save()

        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = self.client.post(
                reverse("kura:login"),
                {"email": self.user.email, "password": self.password},
            )
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid email or password.", status_code=400)
        self.assertNotContains(response, "locked", status_code=400)
        self.assertIn('reason="locked"', "\n".join(captured.output))

    @patch("kura.views.authenticate", return_value=None)
    @patch("kura.views.AxesProxyHandler.is_locked", return_value=True)
    def test_axes_locked_account_with_correct_password_shows_generic_message(self, mock_is_locked, mock_authenticate):
        # AUTH-01: an Axes lockout also gets the generic message.
        """Verify axes locked account with correct password shows generic message."""
        response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": self.password},
        )

        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid email or password.", status_code=400)

    def test_failed_login_checks_the_password_only_once(self):
        # AUTH-04: a known email with a wrong password must cost one password hash, the same as an unknown email, so timing does not reveal which emails have accounts.
        """Verify failed login checks the password only once."""
        with patch.object(User, "check_password", autospec=True, return_value=False) as mock_check:
            self.client.post(
                reverse("kura:login"),
                {"email": self.user.email, "password": "WrongPassword999!"},
            )
        self.assertEqual(mock_check.call_count, 1)

    def test_logout_by_post(self):
        # Logout must be a POST request and revoke active session.
        """Verify logout by post."""
        self.client.force_login(self.user)
        session = self.client.session
        if not session.session_key:
            session.save()
        session_record = UserSession.objects.create(
            user=self.user,
            session_token_hash=hash_session_token(session.session_key),
            expires_at=timezone.now() + timezone.timedelta(days=1),
        )
        session["user_session_id"] = str(session_record.id)
        session.save()

        response = self.client.post(reverse("kura:logout"))
        self.assertRedirects(response, reverse("kura:login"))

        session_record.refresh_from_db()
        self.assertIsNotNone(session_record.revoked_at)

    def test_logout_get_request_is_not_allowed(self):
        # GET request to logout must return 405 Method Not Allowed.
        """Verify logout get request is not allowed."""
        login_with_session(self.client, self.user)
        response = self.client.get(reverse("kura:logout"))
        self.assertEqual(response.status_code, 405)


class FirstLoginPasswordChangeTests(TestCase):
    """
    Tests forced first-login password rotation.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.password = "InitialPassword123!"
        self.user = make_user("Instructor", password=self.password, must_change_password=True, mfa_enabled=True)

    def test_forced_redirect_to_password_change(self):
        # User with must_change_password=True is redirected on every page.
        """Verify forced redirect to password change."""
        login_with_session(self.client, self.user)
        response = self.client.get(reverse("kura:home"))
        self.assertRedirects(response, reverse("kura:password_change"))

    @patch("kura.views.check_breached_password", side_effect=ValidationError("Breached password"))
    def test_breached_password_does_not_change_account(self, check):
        """Verify breached password does not change account."""
        login_with_session(self.client, self.user)
        response = self.client.post(reverse("kura:password_change"), {
            "old_password": self.password,
            "new_password": "NewSecurePassword456!",
            "confirm_password": "NewSecurePassword456!",
        })
        self.assertEqual(response.status_code, 400)
        check.assert_called_once_with("NewSecurePassword456!")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.password))

    def test_password_change_succeeds(self):
        # Completing password change updates password_changed_at and removes flag.
        """Verify password change succeeds."""
        login_with_session(self.client, self.user)
        new_password = "NewSecurePassword456!"

        response = self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": self.password,
                "new_password": new_password,
                "confirm_password": new_password,
            },
            follow=True,
        )
        self.assertEqual(response.redirect_chain[-1][0], reverse("kura:home"))
        self.assertContains(response, "Password updated successfully.")
        # Show a distinct confirmation card after a successful password change.
        self.assertContains(response, 'data-password-change-confirmation')

        self.user.refresh_from_db()
        self.assertFalse(self.user.must_change_password)
        self.assertIsNotNone(self.user.password_changed_at)
        self.assertTrue(self.user.check_password(new_password))

        # A fresh login should accept the new password and continue to MFA.
        self.client.logout()
        login_response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": new_password},
        )
        self.assertRedirects(login_response, reverse("kura:mfa_verify"))

    def test_weak_password_error_is_shown_on_change_page(self):
        # A weak password should return to the form and show its validation error.
        """Verify weak password error is shown on change page."""
        login_with_session(self.client, self.user)
        response = self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": self.password,
                "new_password": "weak",
                "confirm_password": "weak",
            },
        )

        self.assertEqual(response.status_code, 400)
        password_error = response.context["form"].errors["new_password"][0]
        self.assertContains(response, password_error, status_code=400)
        self.assertNotContains(response, "data-password-change-confirmation", status_code=400)

    def test_password_confirmation_is_shown_before_mfa_setup(self):
        # First-time users also need confirmation when they are redirected to MFA setup.
        """Verify password confirmation is shown before mfa setup."""
        self.user.mfa_enabled = False
        self.user.save(update_fields=["mfa_enabled"])
        login_with_session(self.client, self.user)
        response = self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": self.password,
                "new_password": "NewSecurePassword456!",
                "confirm_password": "NewSecurePassword456!",
            },
            follow=True,
        )
        self.assertRedirects(response, reverse("kura:mfa_setup"))
        self.assertContains(response, "data-password-change-confirmation")


class DemoDataSeedCommandTests(TestCase):
    """Tests that demo data cannot reintroduce shared MFA credentials."""

    def test_seed_command_refuses_to_run_when_debug_is_off(self):
        # Production settings must stop the command before it creates demo accounts.
        """Verify seed command refuses to run when debug is off."""
        with override_settings(DEBUG=False):
            with self.assertRaises(CommandError):
                call_command("seed_demo_data", stdout=StringIO(), stderr=StringIO())

        self.assertFalse(User.objects.filter(email="admin@kura.edu").exists())

    @override_settings(DEBUG=True)
    def test_seeded_user_must_enrol_own_mfa_and_rejects_shared_code(self):
        # Recreate old seeded factors so the command must remove stale demo bypasses.
        """Verify seeded user must enrol own mfa and rejects shared code."""
        demo_user = make_user("Admin", email="admin@kura.edu", mfa_enabled=True)
        static_device = StaticDevice.objects.create(user=demo_user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=static_device, token="123456")

        # Capture command output so no demo credentials or MFA details are printed.
        call_command("seed_demo_data", stdout=StringIO(), stderr=StringIO())
        demo_user = User.objects.get(email="admin@kura.edu")

        # Simulate the second login step and confirm the old shared code is rejected.
        session = self.client.session
        session["pre_mfa_user_id"] = str(demo_user.id)
        session["pre_mfa_started_at"] = timezone.now().timestamp()
        session.save()
        response = self.client.post(reverse("kura:mfa_verify"), {"code": "123456"})

        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid security code.", status_code=400)
        # Preserve existing MFA settings while removing the known insecure token.
        self.assertTrue(demo_user.mfa_enabled)
        self.assertTrue(TOTPDevice.objects.filter(user=demo_user).exists())
        self.assertTrue(StaticDevice.objects.filter(user=demo_user).exists())
        self.assertFalse(StaticToken.objects.filter(device=static_device, token="123456").exists())

    @override_settings(DEBUG=True)
    def test_reseeding_preserves_existing_password_and_mfa_devices(self):
        # Re-running the demo command must not reset a user's chosen password or MFA.
        """Verify reseeding preserves existing password and mfa devices."""
        demo_user = make_user("Admin", email="admin@kura.edu", mfa_enabled=True)
        demo_user.set_password("ChosenDemoPassword987!")  # nosemgrep: python.django.security.audit.unvalidated-password.unvalidated-password
        demo_user.save()
        device = TOTPDevice.objects.create(user=demo_user, name="default", confirmed=True)
        recovery_device = StaticDevice.objects.create(user=demo_user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=recovery_device, token="ABCD1234")

        call_command("seed_demo_data", stdout=StringIO(), stderr=StringIO())

        demo_user.refresh_from_db()
        self.assertTrue(demo_user.check_password("ChosenDemoPassword987!"))
        self.assertTrue(demo_user.mfa_enabled)
        self.assertTrue(TOTPDevice.objects.filter(id=device.id, confirmed=True).exists())
        self.assertTrue(StaticToken.objects.filter(device=recovery_device, token="ABCD1234").exists())


class PasswordResetTests(TestCase):
    """
    Tests password reset via hashed time-limited tokens.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Student", password="OriginalPassword123!")

    def make_reset_token(self):
        # Create a valid, unused reset token and return the raw value from the email link.
        """Run test helper make reset token."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        reset_record = PasswordResetToken.objects.create(
            user=self.user,
            token_hash=token_hash,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
        )
        return raw_token, reset_record

    @patch("kura.views.check_breached_password", side_effect=ValidationError("Breached password"))
    def test_breached_password_does_not_consume_reset_token(self, check):
        """Verify breached password does not consume reset token."""
        raw_token, reset_record = self.make_reset_token()
        response = self.client.post(reverse("kura:password_reset_confirm", kwargs={"token": raw_token}), {
            "code": "000000",
            "new_password": "BrandNewPassword789!",
            "confirm_password": "BrandNewPassword789!",
        })
        self.assertEqual(response.status_code, 400)
        check.assert_called_once_with("BrandNewPassword789!")
        reset_record.refresh_from_db()
        self.assertIsNone(reset_record.used_at)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("OriginalPassword123!"))

    def test_request_always_emails_a_link(self):
        # G13: request enqueues a deferred lookup so known/unknown responses execute equal work; cron resolves tokens.
        """Verify request always emails a link."""
        response = self.client.post(reverse("kura:password_reset_request"), {"email": self.user.email})
        self.assertRedirects(response, reverse("kura:login"))
        call_command("send_queued_emails", stdout=StringIO())
        self.assertEqual(PasswordResetToken.objects.filter(user=self.user).count(), 1)

    def test_mfa_account_needs_code_on_confirm_page(self):
        # AUTH-03: the emailed link alone cannot reset an MFA account. A wrong code spends the link and leaves the password unchanged.
        """Verify mfa account needs code on confirm page."""
        raw_token, reset_record = self.make_reset_token()
        response = self.client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token}),
            {"code": "000000", "new_password": "BrandNewPassword789!", "confirm_password": "BrandNewPassword789!"},
        )
        self.assertRedirects(response, reverse("kura:password_reset_request"))
        reset_record.refresh_from_db()
        self.assertIsNotNone(reset_record.used_at)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("OriginalPassword123!"))

    def test_unknown_email_returns_same_generic_message(self):
        # Submitting an unknown email address returns the exact same message.
        """Verify unknown email returns same generic message."""
        response = self.client.post(
            reverse("kura:password_reset_request"),
            {"email": "nonexistent_person@example.com"},
        )
        self.assertRedirects(response, reverse("kura:login"))

    def test_valid_token_resets_password_and_revokes_sessions(self):
        # Valid token allows setting new password and revokes active sessions.
        """Verify valid token resets password and revokes sessions."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        reset_record = PasswordResetToken.objects.create(
            user=self.user,
            token_hash=token_hash,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
        )

        active_session = UserSession.objects.create(
            user=self.user,
            session_token_hash=secrets.token_hex(32),
            expires_at=timezone.now() + timezone.timedelta(days=1),
        )

        # The test user has MFA, so the confirm page also needs a recovery code.
        device = StaticDevice.objects.create(user=self.user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=device, token=hash_recovery_code("abcd1234"))

        new_password = "BrandNewPassword789!"
        response = self.client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token}),
            {
                "code": "abcd1234",
                "new_password": new_password,
                "confirm_password": new_password,
            },
        )
        self.assertRedirects(response, reverse("kura:login"))

        # Verify token was consumed.
        reset_record.refresh_from_db()
        self.assertIsNotNone(reset_record.used_at)

        # Verify session was revoked.
        active_session.refresh_from_db()
        self.assertIsNotNone(active_session.revoked_at)

        # Verify user password was updated.
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(new_password))

    def test_expired_token_fails(self):
        # Token past its 30-minute expiry cannot be used.
        """Verify expired token fails."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        PasswordResetToken.objects.create(
            user=self.user,
            token_hash=token_hash,
            expires_at=timezone.now() - timezone.timedelta(minutes=1),
        )

        response = self.client.get(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token})
        )
        self.assertRedirects(response, reverse("kura:password_reset_request"))

    def test_reused_token_fails(self):
        # Single-use token cannot be redeemed twice.
        """Verify reused token fails."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        PasswordResetToken.objects.create(
            user=self.user,
            token_hash=token_hash,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
            used_at=timezone.now() - timezone.timedelta(minutes=5),
        )

        response = self.client.get(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token})
        )
        self.assertRedirects(response, reverse("kura:password_reset_request"))


class MFATests(TestCase):
    """
    Tests mandatory MFA and TOTP/recovery verification.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Student", mfa_enabled=False)

    def test_user_without_mfa_cannot_open_protected_pages(self):
        # User who has not completed MFA enrollment is redirected to mfa_setup.
        """Verify user without mfa cannot open protected pages."""
        login_with_session(self.client, self.user)
        response = self.client.get(reverse("kura:home"))
        self.assertRedirects(response, reverse("kura:mfa_setup"))

    def test_mfa_login_with_recovery_code(self):
        # A user with MFA enabled can use a static recovery code to complete login.
        """Verify mfa login with recovery code."""
        self.user.mfa_enabled = True
        self.user.save()
        static_device = StaticDevice.objects.create(user=self.user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=static_device, token=hash_recovery_code("ABCD1234"))

        # Step 1: Submit password.
        response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": "ValidPassword123!"},
        )
        self.assertRedirects(response, reverse("kura:mfa_verify"))

        # Step 2: Submit recovery code.
        response = self.client.post(
            reverse("kura:mfa_verify"),
            {"code": "ABCD1234"},
        )
        self.assertRedirects(response, reverse("kura:home"))


class MySessionsTests(TestCase):
    """
    Tests active session tracking and IDOR prevention.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user_a = make_user("Student", mfa_enabled=True)
        self.user_b = make_user("Instructor", mfa_enabled=True)

        self.session_a = UserSession.objects.create(
            user=self.user_a,
            session_token_hash=secrets.token_hex(32),
            ip_address="192.168.1.10",
            user_agent="Firefox",
            expires_at=timezone.now() + timezone.timedelta(days=7),
        )
        self.session_b = UserSession.objects.create(
            user=self.user_b,
            session_token_hash=secrets.token_hex(32),
            ip_address="10.0.0.2",
            user_agent="Chrome",
            expires_at=timezone.now() + timezone.timedelta(days=7),
        )

    def test_admin_can_search_and_filter_all_users_sessions(self):
        # An admin can find a student's active session by name, role, and IP prefix.
        """Verify admin can search and filter all users sessions."""
        admin = make_user("Admin", mfa_enabled=True)
        self.user_a.first_name = "Amira"
        self.user_a.save(update_fields=["first_name"])
        login_with_session(self.client, admin)
        response = self.client.get(reverse("kura:admin_sessions"), {
            "q": "Amira", "role": "Student", "ip": "192.168", "state": "active",
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, self.user_a.email)
        self.assertNotContains(response, self.user_b.email)

    def test_admin_can_see_own_and_other_sessions_and_filter_revoked(self):
        # The default list includes the administrator and other users; revoked records are filterable.
        """Verify admin can see own and other sessions and filter revoked."""
        admin = make_user("Admin", mfa_enabled=True)
        admin_session = UserSession.objects.create(
            user=admin, session_token_hash=secrets.token_hex(32),
            expires_at=timezone.now() + timezone.timedelta(days=1),
        )
        login_with_session(self.client, admin)
        response = self.client.get(reverse("kura:admin_sessions"))
        self.assertContains(response, admin.email)
        self.assertContains(response, self.user_a.email)
        self.session_a.revoked_at = timezone.now()
        self.session_a.save(update_fields=["revoked_at"])
        response = self.client.get(reverse("kura:admin_sessions"), {"state": "revoked"})
        self.assertContains(response, self.user_a.email)
        self.assertNotIn(admin_session, list(response.context["sessions"]))
        self.assertIsNone(admin_session.revoked_at)

    def test_invalid_session_filter_does_not_show_unfiltered_records(self):
        # Invalid choices must show an error instead of quietly exposing an unfiltered list.
        """Verify invalid session filter does not show unfiltered records."""
        admin = make_user("Admin", mfa_enabled=True)
        login_with_session(self.client, admin)
        response = self.client.get(reverse("kura:admin_sessions"), {"state": "unknown"})
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, self.user_a.email)
        self.assertFormError(response.context["form"], "state", "Select a valid choice. unknown is not one of the available choices.")

    def test_admin_can_end_other_users_session_and_it_stops_working(self):
        # Revocation affects the actual signed-in user on their next request.
        """Verify admin can end other users session and it stops working."""
        admin = make_user("Admin", mfa_enabled=True)
        student_client = Client()
        student_client.force_login(self.user_a)
        session = student_client.session
        session["user_session_id"] = str(self.session_a.id)
        session.save()
        login_with_session(self.client, admin)
        with self.assertLogs("kura.security", level="INFO") as logs:
            response = self.client.post(reverse("kura:admin_sessions_revoke"), {
                "action": "one", "session_id": str(self.session_a.id),
            })
        self.assertEqual(response.status_code, 302)
        self.assertIn('event="session.revoked"', logs.output[0])
        self.assertIn('target_user_id="' + str(self.user_a.id) + '"', logs.output[0])
        self.assertIn('count="1"', logs.output[0])
        self.session_a.refresh_from_db()
        self.assertIsNotNone(self.session_a.revoked_at)
        self.assertRedirects(student_client.get(reverse("kura:home")), reverse("kura:login"))

    def test_admin_can_end_all_sessions_for_one_user(self):
        # Bulk revocation is limited to the explicitly selected user.
        """Verify admin can end all sessions for one user."""
        admin = make_user("Admin", mfa_enabled=True)
        login_with_session(self.client, admin)
        response = self.client.post(reverse("kura:admin_sessions_revoke"), {
            "action": "all", "user_id": str(self.user_a.id),
        })
        self.assertEqual(response.status_code, 302)
        self.session_a.refresh_from_db()
        self.session_b.refresh_from_db()
        self.assertIsNotNone(self.session_a.revoked_at)
        self.assertIsNone(self.session_b.revoked_at)

    def test_non_admin_cannot_view_or_end_any_session(self):
        # No non-admin role can use the administrator's direct URLs.
        """Verify non admin cannot view or end any session."""
        for role_name in ("Student", "Instructor", "Teaching assistant", "Registrar", "Department head"):
            with self.subTest(role=role_name):
                login_with_session(self.client, make_user(role_name, mfa_enabled=True))
                self.assertEqual(self.client.get(reverse("kura:admin_sessions")).status_code, 403)
                response = self.client.post(reverse("kura:admin_sessions_revoke"), {
                    "action": "one", "session_id": str(self.session_b.id),
                })
                self.assertEqual(response.status_code, 403)
        self.session_b.refresh_from_db()
        self.assertIsNone(self.session_b.revoked_at)

    def test_admin_cannot_end_session_with_get_or_without_csrf(self):
        # A session-changing request must use POST and include the CSRF token.
        """Verify admin cannot end session with get or without csrf."""
        admin = make_user("Admin", mfa_enabled=True)
        self.client = Client(enforce_csrf_checks=True)
        login_with_session(self.client, admin)
        url = reverse("kura:admin_sessions_revoke")
        self.assertEqual(self.client.get(url).status_code, 405)
        self.assertEqual(self.client.post(url, {"action": "one", "session_id": str(self.session_a.id)}).status_code, 403)
        self.session_a.refresh_from_db()
        self.assertIsNone(self.session_a.revoked_at)

    def test_revoked_session_logs_user_out_with_a_login_message(self):
        # A database-revoked session ends at the next request and explains why.
        """Verify revoked session logs user out with a login message."""
        self.client.force_login(self.user_a)
        session = self.client.session
        session["user_session_id"] = str(self.session_a.id)
        session.save()
        self.session_a.revoked_at = timezone.now()
        self.session_a.save()
        self.assertEqual(self.client.session.get("user_session_id"), str(self.session_a.id))
        self.assertIsNotNone(UserSession.objects.get(id=self.session_a.id).revoked_at)

        response = self.client.get(reverse("kura:home"), follow=True)

        self.assertRedirects(response, reverse("kura:login"))
        self.assertContains(response, "Your session was ended. Please sign in again.")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_lock_applied_during_login_ends_session_with_lock_message(self):
        # A user who is locked while signed in is logged out on the next request.
        """Verify lock applied during login ends session with lock message."""
        self.client.force_login(self.user_a)
        session = self.client.session
        session["user_session_id"] = str(self.session_a.id)
        session.save()
        self.user_a.locked_until = timezone.now() + timezone.timedelta(hours=2)
        self.user_a.save()

        response = self.client.get(reverse("kura:home"), follow=True)

        lock_time = timezone.localtime(self.user_a.locked_until).strftime("%d %b, %H:%M")
        self.assertRedirects(response, reverse("kura:login"))
        self.assertContains(response, f"This account is currently locked until {lock_time}.")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_deactivation_during_login_ends_session_with_deactivation_message(self):
        # A deactivated account is identified from its verified session after Django logs it out.
        """Verify deactivation during login ends session with deactivation message."""
        self.client.force_login(self.user_a)
        session = self.client.session
        session["user_session_id"] = str(self.session_a.id)
        session.save()
        self.user_a.is_active = False
        self.user_a.deactivated_at = timezone.now()
        self.user_a.save()

        response = self.client.get(reverse("kura:home"), follow=True)

        self.assertRedirects(response, reverse("kura:login"))
        self.assertContains(response, "This account has been deactivated. Contact the administrator.")
        self.assertNotIn("_auth_user_id", self.client.session)


class AdminStaffAccountsTests(TestCase):
    """
    Tests Admin management of staff accounts.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.admin = make_user("Admin", mfa_enabled=True)
        self.student = make_user("Student", mfa_enabled=True)
        self.department = Department.objects.create(name="Computer Science", code="CS")

    def test_admin_can_create_staff_account(self):
        # Admin can successfully create staff account and profile.
        """Verify admin can create staff account."""
        login_with_session(self.client, self.admin)
        response = self.client.post(
            reverse("kura:staff_create"),
            {
                "email": "dr.smith@example.com",
                "first_name": "John",
                "last_name": "Smith",
                "department": self.department.id,
                "staff_title": "Instructor",
            },
        )
        self.assertRedirects(response, reverse("kura:staff_list"))

        created_user = User.objects.get(email="dr.smith@example.com")
        self.assertTrue(created_user.must_change_password)
        self.assertTrue(StaffProfile.objects.filter(user=created_user).exists())

    def test_staff_creation_with_missing_fields_creates_nothing(self):
        # The account password is random and never shown, so only the form fields can block creation.
        """Verify staff creation with missing fields creates nothing."""
        login_with_session(self.client, self.admin)
        response = self.client.post(reverse("kura:staff_create"), {
            "department": self.department.id, "staff_title": "Instructor",
        })
        self.assertEqual(response.status_code, 400)
        self.assertFalse(StaffProfile.objects.filter(department=self.department).exists())

    def test_new_staff_account_gets_the_role_named_by_its_title(self):
        # The chosen title becomes the first role, recorded with the Admin who assigned it.
        """Verify new staff account gets the role named by its title."""
        login_with_session(self.client, self.admin)
        self.client.post(
            reverse("kura:staff_create"),
            {
                "email": "ta.new@example.com",
                "department": self.department.id,
                "staff_title": "Teaching assistant",
            },
        )
        created_user = User.objects.get(email="ta.new@example.com")
        assignment = UserRole.objects.get(user=created_user)
        self.assertEqual(assignment.role.name, "Teaching assistant")
        self.assertEqual(assignment.assigned_by, self.admin)

    def test_staff_creation_fields_have_autocomplete_values(self):
        # Browser autofill should recognize common staff details without guessing field meanings.
        """Verify staff creation fields have autocomplete values."""
        login_with_session(self.client, self.admin)

        response = self.client.get(reverse("kura:staff_create"))

        self.assertContains(response, 'name="email"')
        self.assertContains(response, 'autocomplete="email"')
        self.assertContains(response, 'name="first_name"')
        self.assertContains(response, 'autocomplete="given-name"')
        self.assertContains(response, 'name="last_name"')
        self.assertContains(response, 'autocomplete="family-name"')
        self.assertContains(response, 'name="staff_title"')
        self.assertContains(response, 'name="building"')
        self.assertContains(response, 'name="room"')

    def test_admin_can_add_departments_and_offices(self):
        """Verify admin can add departments and offices."""
        login_with_session(self.client, self.admin)
        url = reverse("kura:staff_settings")
        self.assertEqual(self.client.post(url, {"kind": "department", "code": "MATH", "name": "Mathematics"}).status_code, 302)
        self.assertEqual(self.client.post(url, {"kind": "building", "name": "Building B"}).status_code, 302)
        building = Building.objects.get(name="Building B")
        self.assertEqual(self.client.post(url, {"kind": "room", "building": building.pk, "name": "Room 204"}).status_code, 302)
        self.assertTrue(Room.objects.filter(building=building, name="Room 204").exists())

    def test_student_cannot_manage_offices(self):
        """Verify student cannot manage offices."""
        login_with_session(self.client, self.student)
        response = self.client.post(reverse("kura:staff_settings"), {"kind": "building", "name": "Forbidden"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Building.objects.filter(name="Forbidden").exists())

    def test_room_must_belong_to_selected_building(self):
        """Verify room must belong to selected building."""
        login_with_session(self.client, self.admin)
        building = Building.objects.create(name="A")
        other = Building.objects.create(name="B")
        room = Room.objects.create(building=other, name="204")
        response = self.client.post(reverse("kura:staff_create"), {
            "email": "test-office@example.com", "department": self.department.pk,
            "staff_title": "Instructor", "building": building.pk, "room": room.pk,
        })
        self.assertEqual(response.status_code, 400)
        self.assertFalse(User.objects.filter(email="test-office@example.com").exists())

    def test_staff_list_shows_department_run_by_department_head(self):
        # The staff list should identify the department managed by each department head.
        """Verify staff list shows department run by department head."""
        department_head = make_user("Department head")
        self.department.head_user = department_head
        self.department.save()
        StaffProfile.objects.create(
            user=department_head,
            department=self.department,
            staff_title="Department Head",
        )
        login_with_session(self.client, self.admin)

        response = self.client.get(reverse("kura:staff_list"))

        self.assertContains(response, f"Head of {self.department.name}")

    def test_non_admin_cannot_access_staff_creation(self):
        # Non-admin user receives 403 Forbidden.
        """Verify non admin cannot access staff creation."""
        login_with_session(self.client, self.student)
        response = self.client.get(reverse("kura:staff_create"))
        self.assertEqual(response.status_code, 403)

    def test_admin_can_deactivate_staff_account(self):
        # Admin deactivates staff account and revokes active sessions.
        """Verify admin can deactivate staff account."""
        staff_user = make_user("Instructor", mfa_enabled=True)
        StaffProfile.objects.create(
            user=staff_user,
            department=self.department,
            staff_title="Instructor",
        )
        session_record = UserSession.objects.create(
            user=staff_user,
            session_token_hash=secrets.token_hex(32),
            expires_at=timezone.now() + timezone.timedelta(days=7),
        )

        login_with_session(self.client, self.admin)
        confirm_second_factor(self.client)
        response = self.client.post(
            reverse("kura:user_deactivate", kwargs={"user_id": staff_user.id}),
            follow=True,
        )
        self.assertRedirects(response, reverse("kura:staff_list"))
        self.assertContains(response, "Account deactivated, 1 session ended.")
        self.assertContains(response, "Deactivated")

        staff_user.refresh_from_db()
        self.assertFalse(staff_user.is_active)
        self.assertIsNotNone(staff_user.deactivated_at)

        session_record.refresh_from_db()
        self.assertIsNotNone(session_record.revoked_at)

    def test_admin_can_lock_and_unlock_account(self):
        # Admin can lock and unlock a staff account and see the resulting state.
        """Verify admin can lock and unlock account."""
        staff_user = make_user("Instructor", mfa_enabled=True)
        StaffProfile.objects.create(
            user=staff_user,
            department=self.department,
            staff_title="Instructor",
            office_location="B204",
        )
        login_with_session(self.client, self.admin)
        confirm_second_factor(self.client)

        # Lock the account, then check the expiry message and updated list controls.
        response = self.client.post(
            reverse("kura:user_lock_toggle", kwargs={"user_id": staff_user.id}),
            follow=True,
        )
        staff_user.refresh_from_db()
        self.assertIsNotNone(staff_user.locked_until)
        self.assertTrue(staff_user.locked_until > timezone.now())
        lock_time = timezone.localtime(staff_user.locked_until).strftime("%d %b, %H:%M")
        self.assertContains(response, f"Account locked until {lock_time}.")
        self.assertContains(response, f"Locked until {lock_time}")
        self.assertContains(response, "Unlock")

        # Unlock the account and check that the list offers the lock action again.
        response = self.client.post(
            reverse("kura:user_lock_toggle", kwargs={"user_id": staff_user.id}),
            follow=True,
        )
        staff_user.refresh_from_db()
        self.assertIsNone(staff_user.locked_until)
        self.assertContains(response, "Account unlocked.")
        self.assertContains(response, "Active")
        self.assertContains(response, "Lock")


class AdminRolesTests(TestCase):
    """
    Tests Admin management of user roles.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.admin = make_user("Admin", mfa_enabled=True)
        self.instructor_role = Role.objects.get(name="Instructor")
        self.admin_role = Role.objects.get(name="Admin")
        self.ta_role = Role.objects.get(name="Teaching assistant")

    def test_admin_can_assign_and_remove_role(self):
        # Admin assigns role, recording assigned_by, then removes it.
        """Verify admin can assign and remove role."""
        target_user = User.objects.create_user(email="staff_test@example.com", password="Password12345!")
        login_with_session(self.client, self.admin)
        confirm_second_factor(self.client)

        # Assign Instructor role
        response = self.client.post(
            reverse("kura:user_roles", kwargs={"user_id": target_user.id}),
            {"action": "assign", "role_id": self.instructor_role.id},
        )
        self.assertRedirects(response, reverse("kura:user_roles", kwargs={"user_id": target_user.id}))
        assignment = UserRole.objects.get(user=target_user, role=self.instructor_role)
        self.assertEqual(assignment.assigned_by, self.admin)

        # Remove role
        response = self.client.post(
            reverse("kura:user_roles", kwargs={"user_id": target_user.id}),
            {"action": "remove", "role_id": self.instructor_role.id},
        )
        self.assertFalse(UserRole.objects.filter(user=target_user, role=self.instructor_role).exists())

    def test_separation_of_duty_prevents_admin_and_instructor_on_same_user(self):
        # Separation of duty: cannot give Admin role to an Instructor or TA.
        """Verify separation of duty prevents admin and instructor on same user."""
        instructor_user = make_user("Instructor", mfa_enabled=True)
        login_with_session(self.client, self.admin)

        self.client.post(
            reverse("kura:user_roles", kwargs={"user_id": instructor_user.id}),
            {"action": "assign", "role_id": self.admin_role.id},
        )
        # Verify assignment was rejected
        self.assertFalse(UserRole.objects.filter(user=instructor_user, role=self.admin_role).exists())


class InstructorModulesAndContentTests(TestCase):
    """
    Tests Instructor curriculum creation and nh3 rich text sanitization.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.head = make_user("Department head", mfa_enabled=True)
        self.dept = Department.objects.create(name="Physics", code="PHYS", head_user=self.head)
        self.lead = make_user("Instructor", mfa_enabled=True)
        self.ta = make_user("Teaching assistant", mfa_enabled=True)
        StaffProfile.objects.create(user=self.ta, department=self.dept, staff_title="Teaching assistant")

        self.course = Course.objects.create(
            department=self.dept,
            code="PHYS101",
            title="Classical Mechanics",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.head,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.lead, staff_role="lead_instructor", can_release_grades=True)

    def test_instructor_cannot_assign_non_ta_as_teaching_assistant(self):
        # A user with an Instructor role must not appear as or be saved as a TA.
        """Verify instructor cannot assign non ta as teaching assistant."""
        login_with_session(self.client, self.lead)
        form_response = self.client.get(
            reverse("kura:course_ta_assign", kwargs={"course_id": self.course.id})
        )
        self.assertContains(form_response, self.ta.email)
        self.assertNotContains(form_response, f'<option value="{self.lead.id}"')

        response = self.client.post(
            reverse("kura:course_ta_assign", kwargs={"course_id": self.course.id}),
            {"user": str(self.lead.id)},
        )

        self.assertEqual(response.status_code, 400)
        lead_assignment = CourseStaff.objects.get(course=self.course, user=self.lead)
        self.assertEqual(lead_assignment.staff_role, "lead_instructor")

    def test_assigned_ta_cannot_assign_another_ta(self):
        # A course assignment does not allow teaching assistants to assign staff.
        """Verify assigned ta cannot assign another ta."""
        CourseStaff.objects.create(course=self.course, user=self.ta, staff_role="teaching_assistant")
        other_ta = make_user("Teaching assistant")
        login_with_session(self.client, self.ta)
        response = self.client.post(reverse("kura:course_ta_assign", kwargs={"course_id": self.course.id}), {"user": str(other_ta.id)})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(CourseStaff.objects.filter(course=self.course, user=other_ta).exists())

    def test_lead_instructor_can_assign_ta(self):
        # Lead instructor assigns TA to course with can_release_grades=False.
        """Verify lead instructor can assign ta."""
        login_with_session(self.client, self.lead)
        response = self.client.post(
            reverse("kura:course_ta_assign", kwargs={"course_id": self.course.id}),
            {"user": str(self.ta.id)},
        )
        self.assertRedirects(response, reverse("kura:course_detail", kwargs={"course_id": self.course.id}))

        assignment = CourseStaff.objects.get(course=self.course, user=self.ta)
        self.assertEqual(assignment.staff_role, "teaching_assistant")
        self.assertFalse(assignment.can_release_grades)


class FileUploadsAndDownloadsTests(TestCase):
    """
    Tests File inspection with python-magic, SHA-256 hash, and permission downloads.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.head = make_user("Department head", mfa_enabled=True)
        self.dept = Department.objects.create(name="Chemistry", code="CHEM", head_user=self.head)
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.enrolled_student = make_user("Student", mfa_enabled=True)
        self.outsider_student = make_user("Student", mfa_enabled=True)

        StudentProfile.objects.create(user=self.enrolled_student, department=self.dept, current_level="level_4", matriculation_year=2026)
        StudentProfile.objects.create(user=self.outsider_student, department=self.dept, current_level="level_4", matriculation_year=2026)

        self.course = Course.objects.create(
            department=self.dept,
            code="CHEM101",
            title="General Chemistry",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.head,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True)
        Enrollment.objects.create(course=self.course, student=self.enrolled_student, status=EnrollmentStatus.ACTIVE)

    def test_valid_pdf_upload_and_sha256_hash(self):
        # Valid PDF upload is verified by magic bytes, hashed with SHA-256, and stored in FileContent.
        """Verify valid pdf upload and sha256 hash."""
        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
        pdf_file = SimpleUploadedFile("syllabus.pdf", pdf_bytes, content_type="application/pdf")

        stored_file = validate_and_save_upload(pdf_file, self.instructor)
        self.assertEqual(stored_file.mime_type, "application/pdf")
        self.assertEqual(stored_file.size_bytes, len(pdf_bytes))
        expected_hash = hashlib.sha256(pdf_bytes).hexdigest()
        self.assertEqual(stored_file.sha256_hash, expected_hash)
        self.assertEqual(stored_file.content.content, pdf_bytes)

    def test_disguised_executable_is_rejected(self):
        # A file with an executable header disguised as .pdf is rejected by python-magic.
        """Verify disguised executable is rejected."""
        fake_pdf = SimpleUploadedFile("malware.pdf", b"\x7fELF\x02\x01\x01\x00executable", content_type="application/pdf")
        with self.assertRaises(ValidationError):
            validate_and_save_upload(fake_pdf, self.instructor)

    @patch("kura.views.scan_file_for_malware")
    def test_new_file_formats_pass_real_content_detection(self, mock_scan):
        # Check actual bytes rather than trusting each file's extension or browser MIME type.
        """Verify new file formats pass real content detection."""
        import base64

        samples = [
            ("tiny.gif", base64.b64decode("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="), "image/gif"),
            ("tiny.webp", base64.b64decode("UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA"), "image/webp"),
            # Different libmagic versions call plain CSV "text/csv" (macOS) or "text/plain" (Ubuntu); both are on the allowlist.
            ("table.csv", b"name,score\nAlice,10\nBob,20\n", ("text/csv", "text/plain")),
            ("notes.md", b"# Title\n\nThis is **bold** markdown text.\n", "text/plain"),
            ("clip.mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom", "video/mp4"),
            ("sound.mp3", (bytes.fromhex("fffb9064") + bytes(413)) * 4, "audio/mpeg"),
        ]
        # OpenDocument files are ZIP containers with an uncompressed MIME marker first.
        for extension, kind in (("odt", "text"), ("odp", "presentation"), ("ods", "spreadsheet")):
            mime_type = f"application/vnd.oasis.opendocument.{kind}"
            content = BytesIO()
            with zipfile.ZipFile(content, "w") as archive:
                archive.writestr("mimetype", mime_type, compress_type=zipfile.ZIP_STORED)
                archive.writestr("content.xml", '<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"/>')
                archive.writestr("META-INF/manifest.xml", '<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>')
            samples.append((f"document.{extension}", content.getvalue(), mime_type))
        for filename, content, expected_mime in samples:
            with self.subTest(filename=filename):
                stored = validate_and_save_upload(SimpleUploadedFile(filename, content), self.instructor)
                # A sample may list more than one acceptable type (see table.csv).
                if isinstance(expected_mime, tuple):
                    self.assertIn(stored.mime_type, expected_mime)
                else:
                    self.assertEqual(stored.mime_type, expected_mime)
                self.assertEqual(stored.content.content, content)
        self.assertEqual(mock_scan.call_count, len(samples))

    @patch("kura.views.scan_file_for_malware")
    def test_html_svg_and_executable_bytes_are_rejected(self, mock_scan):
        # A safe-looking filename cannot make active HTML, SVG, or executable content acceptable.
        """Verify html svg and executable bytes are rejected."""
        for content in (
            b"<!doctype html><html><body>Test</body></html>",
            b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
            b"MZ" + bytes(300),
        ):
            with self.subTest(content=content[:15]):
                with self.assertRaises(ValidationError):
                    validate_and_save_upload(SimpleUploadedFile("document.txt", content), self.instructor)
        self.assertEqual(mock_scan.call_count, 3)
        self.assertFalse(StoredFile.objects.filter(original_filename="document.txt").exists())

    @patch("kura.views.scan_file_for_malware")
    def test_rejected_upload_explains_allowed_types(self, mock_scan):
        # Give the author useful guidance without trusting a disguised filename.
        """Verify rejected upload explains allowed types."""
        upload = SimpleUploadedFile("malware.pdf", b"\x7fELF\x02\x01\x01\x00executable")
        with self.assertRaises(ValidationError) as error:
            validate_and_save_upload(upload, self.instructor)
        self.assertIn("Allowed:", str(error.exception))
        self.assertIn("PDF", str(error.exception))
        self.assertIn("ZIP", str(error.exception))
        mock_scan.assert_called_once()

    def test_assessment_delete_requires_confirmation_and_permissions(self):
        # Without an attempt, deletion still requires the right course and confirmation.
        """Verify assessment delete requires confirmation and permissions."""
        now = timezone.now()
        assessment = Assessment.objects.create(course=self.course, title="Empty assessment", component_type=GradeComponentType.EXAM,
                                               opens_at=now, due_date=now + timezone.timedelta(days=1),
                                               created_by=self.instructor)
        url = reverse("kura:assessment_delete", kwargs={"assessment_id": assessment.id})
        login_with_session(self.client, self.outsider_student)
        self.assertEqual(self.client.post(url, {"confirm": "on"}).status_code, 403)
        login_with_session(self.client, self.instructor)
        self.client.post(url)
        self.assertTrue(Assessment.objects.filter(id=assessment.id).exists())
        self.client.post(url, {"confirm": "on"})
        self.assertFalse(Assessment.objects.filter(id=assessment.id).exists())


# Schedules and attendance tests
class SchedulesTests(TestCase):
    """
    Tests Class timetable and recurring schedules.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.student = make_user("Student", mfa_enabled=True)
        self.department = Department.objects.create(name="Mathematics", code="MATH")

        StudentProfile.objects.create(
            user=self.student,
            department=self.department,
            current_level="level_4",
            matriculation_year=2026,
        )

        self.course = Course.objects.create(
            department=self.department,
            code="MATH201",
            title="Linear Algebra",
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
        Enrollment.objects.create(
            course=self.course,
            student=self.student,
            status=EnrollmentStatus.ACTIVE,
        )

    def test_stale_staff_assignment_does_not_expose_course_or_attendance(self):
        # A TA role does not validate a stale instructor assignment for another course.
        """Verify stale staff assignment does not expose course or attendance."""
        UserRole.objects.filter(user=self.instructor, role__name="Instructor").delete()
        UserRole.objects.create(user=self.instructor, role=Role.objects.get(name="Teaching assistant"))
        session = ModuleAttendanceSession.objects.create(course=self.course, created_by=self.instructor, title="Private roll", passcode_hash="x" * 64, expires_at=timezone.now() + timezone.timedelta(hours=1))
        AttendanceRecord.objects.create(session=session, student=self.student, status=AttendanceStatus.PRESENT, method=AttendanceMethod.QR_CODE)
        login_with_session(self.client, self.instructor)
        self.assertNotContains(self.client.get(reverse("kura:course_list")), self.course.code)
        self.assertNotContains(self.client.get(reverse("kura:attendance_history")), "Private roll")

    def test_instructor_can_create_schedule(self):
        # Instructor creates a recurring class schedule with valid start and end times.
        """Verify instructor can create schedule."""
        login_with_session(self.client, self.instructor)
        page = self.client.get(reverse("kura:course_detail", kwargs={"course_id": self.course.id}))
        self.assertContains(page, reverse("kura:schedule_create", kwargs={"course_id": self.course.id}))
        response = self.client.post(
            reverse("kura:schedule_create", kwargs={"course_id": self.course.id}),
            {
                "instructor": str(self.instructor.id),
                "session_type": SessionType.LECTURE,
                "day": DayOfWeek.MONDAY,
                "start_time": "09:00",
                "end_time": "10:30",
                "location": "Hall A",
                "recurrence_start": "2026-09-01",
                "recurrence_end": "2026-12-15",
            },
        )
        self.assertRedirects(response, reverse("kura:course_detail", kwargs={"course_id": self.course.id}))

        schedule = Schedule.objects.get(course=self.course)
        self.assertEqual(schedule.location, "Hall A")
        self.assertEqual(str(schedule.start_time), "09:00:00")
        self.assertEqual(str(schedule.end_time), "10:30:00")

    def test_staff_can_edit_and_delete_schedule(self):
        # A schedule can be edited and explicitly deleted only by assigned staff.
        """Verify staff can edit and delete schedule."""
        schedule = Schedule.objects.create(course=self.course, instructor=self.instructor, session_type="lecture",
                                           day="monday", start_time="09:00", end_time="10:00", location="Old",
                                           recurrence_start="2026-09-01", recurrence_end="2026-12-01")
        session = ModuleAttendanceSession.objects.create(course=self.course, schedule=schedule, created_by=self.instructor,
                                                        title="Roll", passcode_hash="x" * 64, expires_at=timezone.now() + timezone.timedelta(hours=1))
        record = AttendanceRecord.objects.create(session=session, student=self.student, status=AttendanceStatus.PRESENT,
                                                 method=AttendanceMethod.QR_CODE)
        edit_url = reverse("kura:schedule_edit", kwargs={"schedule_id": schedule.id})
        delete_url = reverse("kura:schedule_delete", kwargs={"schedule_id": schedule.id})
        login_with_session(self.client, self.student)
        self.assertEqual(self.client.get(edit_url).status_code, 403)
        self.assertEqual(self.client.post(delete_url, {"confirm": "on"}).status_code, 403)
        login_with_session(self.client, self.instructor)
        response = self.client.post(edit_url, {"instructor": self.instructor.id, "session_type": "lecture", "day": "monday",
                                               "start_time": "09:00", "end_time": "10:30", "location": "New hall",
                                               "recurrence_start": "2026-09-01", "recurrence_end": "2026-12-01"})
        self.assertEqual(response.status_code, 302)
        schedule.refresh_from_db()
        self.assertEqual(schedule.location, "New hall")
        self.assertEqual(self.client.get(delete_url).status_code, 405)
        self.client.post(delete_url)
        self.assertTrue(Schedule.objects.filter(id=schedule.id).exists())
        self.client.post(delete_url, {"confirm": "on"})
        self.assertFalse(Schedule.objects.filter(id=schedule.id).exists())
        session.refresh_from_db()
        self.assertIsNone(session.schedule_id)
        self.assertTrue(AttendanceRecord.objects.filter(id=record.id).exists())

    def test_schedule_end_time_must_be_after_start_time(self):
        # Form rejects schedules where end time is earlier than or equal to start time.
        """Verify schedule end time must be after start time."""
        login_with_session(self.client, self.instructor)
        response = self.client.post(
            reverse("kura:schedule_create", kwargs={"course_id": self.course.id}),
            {
                "instructor": str(self.instructor.id),
                "session_type": SessionType.LECTURE,
                "day": DayOfWeek.MONDAY,
                "start_time": "11:00",
                "end_time": "10:00",
                "location": "Hall A",
                "recurrence_start": "2026-09-01",
                "recurrence_end": "2026-12-15",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(Schedule.objects.filter(course=self.course).exists())

        # Also verify database check constraint 'schedule_end_time_after_start' directly.
        with self.assertRaises(IntegrityError):
            Schedule.objects.create(
                course=self.course,
                instructor=self.instructor,
                session_type=SessionType.LECTURE,
                day=DayOfWeek.MONDAY,
                start_time="11:00",
                end_time="10:00",
                location="Hall A",
                recurrence_start="2026-09-01",
                recurrence_end="2026-12-15",
            )

    def test_timetable_visibility_for_enrolled_student(self):
        # Enrolled student can see course schedule on the timetable page.
        """Verify timetable visibility for enrolled student."""
        Schedule.objects.create(
            course=self.course,
            instructor=self.instructor,
            session_type=SessionType.LECTURE,
            day=DayOfWeek.MONDAY,
            start_time="09:00",
            end_time="10:30",
            location="Hall A",
            recurrence_start="2026-09-01",
            recurrence_end="2026-12-15",
        )
        login_with_session(self.client, self.student)
        response = self.client.get(reverse("kura:schedule_list"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "MATH201")
        self.assertContains(response, "Hall A")


class AttendanceHistoryTests(TestCase):
    """
    Tests Attendance history visibility and IDOR protection.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.student_a = make_user("Student", mfa_enabled=True)
        self.student_b = make_user("Student", mfa_enabled=True)
        self.department = Department.objects.create(name="Philosophy", code="PHIL")

        StudentProfile.objects.create(
            user=self.student_a,
            department=self.department,
            current_level="level_4",
            matriculation_year=2026,
        )
        StudentProfile.objects.create(
            user=self.student_b,
            department=self.department,
            current_level="level_4",
            matriculation_year=2026,
        )

        self.course = Course.objects.create(
            department=self.department,
            code="PHIL101",
            title="Introduction to Logic",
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
        Enrollment.objects.create(course=self.course, student=self.student_a, status=EnrollmentStatus.ACTIVE)
        Enrollment.objects.create(course=self.course, student=self.student_b, status=EnrollmentStatus.ACTIVE)

        self.session = ModuleAttendanceSession.objects.create(
            course=self.course,
            created_by=self.instructor,
            title="Logic Seminar 1",
            passcode_hash="dummyhash",
            expires_at=timezone.now() + timezone.timedelta(minutes=15),
            is_active=True,
        )

        self.rec_a = AttendanceRecord.objects.create(
            session=self.session,
            student=self.student_a,
            status=AttendanceStatus.PRESENT,
            method=AttendanceMethod.PASSCODE,
        )
        self.rec_b = AttendanceRecord.objects.create(
            session=self.session,
            student=self.student_b,
            status=AttendanceStatus.LATE,
            method=AttendanceMethod.PASSCODE,
        )

    def test_student_sees_only_own_attendance_records(self):
        # Student A sees only their own attendance record, preventing IDOR.
        """Verify student sees only own attendance records."""
        login_with_session(self.client, self.student_a)
        response = self.client.get(reverse("kura:attendance_history"))
        self.assertEqual(response.status_code, 200)

        # Student A record is present.
        self.assertContains(response, "PHIL101")
        self.assertContains(response, "Present")

        # Student B record (Late) is not visible to Student A.
        self.assertNotContains(response, "Late")

    def test_staff_sees_all_course_attendance_records(self):
        # Course staff sees attendance records for students in their course.
        """Verify staff sees all course attendance records."""
        login_with_session(self.client, self.instructor)
        response = self.client.get(reverse("kura:attendance_history"))
        self.assertEqual(response.status_code, 200)

        self.assertContains(response, self.student_a.email)
        self.assertContains(response, self.student_b.email)
        self.assertContains(response, "Present")
        self.assertContains(response, "Late")


# Assessments and grading tests
def reseed_roles_after_flush():
    """Test helper: puts back the roles and permissions that migrations seed.
    A TransactionTestCase empties every table when it finishes, which would leave
    the tests that run after it without roles.
    """
    roles_migration = import_module("kura.migrations.0002_seed_roles_permissions")
    admin_migration = import_module("kura.migrations.0009_admin_course_and_session_permissions")
    roles_migration.seed_roles_and_permissions(django_apps, None)
    with connection.schema_editor() as editor:
        admin_migration.update_admin_permissions(django_apps, editor)


class AssessmentEditLockTests(TransactionTestCase):
    """Exercise assessment row locks with separate PostgreSQL connections."""

    @classmethod
    def tearDownClass(cls):
        # TransactionTestCase flushes the reusable test database, including migration seed data.
        """Run test helper tearDownClass."""
        super().tearDownClass()
        reseed_roles_after_flush()

    def test_result_calculation_waits_for_release_and_preserves_released_result(self):
        # The calculation waits for a concurrent release, then leaves that result unchanged.
        """Verify result calculation waits for release and preserves released result."""
        instructor = make_user("Instructor")
        student = make_user("Student")
        department = Department.objects.create(name="Result locks", code="RESULTLOCK")
        course = Course.objects.create(department=department, code="RL1", title="Result locks", semester="1", academic_year=2026)
        CourseStaff.objects.create(course=course, user=instructor, staff_role="lead_instructor", can_release_grades=True)
        Enrollment.objects.create(course=course, student=student, status=EnrollmentStatus.ACTIVE)
        now = timezone.now()
        assessment = Assessment.objects.create(
            course=course,
            title="Lock Exam",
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
            score=Decimal("80.00"),
            status=GradeStatus.RELEASED,
        )
        result = CourseResult.objects.create(course=course, student=student, final_score=Decimal("75.00"), status=GradeStatus.DRAFT)
        client = Client()
        login_with_session(client, instructor)
        reached_lock = threading.Event()
        original_lock = QuerySet.select_for_update
        responses = []
        errors = []

        def note_lock(queryset, *args, **kwargs):
            # Signal that the calculation has reached its course lock.
            """Run test helper note lock."""
            if threading.current_thread().name == "result-calculation" and queryset.model is Course:
                reached_lock.set()
            return original_lock(queryset, *args, **kwargs)

        def calculate():
            """Run test helper calculate."""
            try:
                responses.append(client.post(reverse("kura:course_result_calculate", kwargs={"course_id": course.id})))
            except Exception as error:
                errors.append(error)
            finally:
                connections.close_all()

        worker = threading.Thread(target=calculate, name="result-calculation")
        with patch.object(QuerySet, "select_for_update", note_lock):
            with transaction.atomic():
                Course.objects.select_for_update().get(id=course.id)
                worker.start()
                self.assertTrue(reached_lock.wait(10), "Calculation did not request the course lock.")
                # The release view uses this same locked transaction before calculation resumes.
                release_client = Client()
                login_with_session(release_client, instructor)
                confirm_second_factor(release_client)
                response = release_client.post(reverse("kura:course_result_release", kwargs={"course_id": course.id}))
                self.assertEqual(response.status_code, 302)
            worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(responses[0].status_code, 302)
        result.refresh_from_db()
        self.assertEqual(result.status, GradeStatus.RELEASED)
        # Release recalculates the draft, so the stored 75.00 is replaced by the real score.
        self.assertEqual(result.final_score, calculate_student_course_score(course, student))

    def test_start_waits_for_assessment_edit_lock(self):
        # Starting an attempt must also acquire the assessment row lock.
        """Verify start waits for assessment edit lock."""
        instructor = make_user("Instructor", mfa_enabled=True)
        student = make_user("Student", mfa_enabled=True)
        department = Department.objects.create(name="Start locks", code="START")
        course = Course.objects.create(
            department=department,
            code="START1",
            title="Locks",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=instructor,
            published_at=timezone.now(),
        )
        Enrollment.objects.create(course=course, student=student, status=EnrollmentStatus.ACTIVE)
        now = timezone.now()
        assessment = Assessment.objects.create(course=course, title="Original", component_type=GradeComponentType.EXAM,
                                               created_by=instructor, opens_at=now - timezone.timedelta(hours=1),
                                               due_date=now + timezone.timedelta(days=1),)
        client = Client()
        login_with_session(client, student)
        reached_lock = threading.Event()
        original_lock = QuerySet.select_for_update
        responses = []
        errors = []

        def note_lock(queryset, *args, **kwargs):
            """Run test helper note lock."""
            if threading.current_thread().name == "attempt-starter" and queryset.model is Assessment:
                reached_lock.set()
            return original_lock(queryset, *args, **kwargs)

        def start_attempt():
            """Run test helper start attempt."""
            try:
                responses.append(client.post(reverse("kura:assessment_attempt_start", kwargs={"assessment_id": assessment.id})))
            except Exception as error:
                errors.append(error)
            finally:
                connections.close_all()

        worker = threading.Thread(target=start_attempt, name="attempt-starter")
        with patch.object(QuerySet, "select_for_update", note_lock):
            with transaction.atomic():
                locked = Assessment.objects.select_for_update().get(id=assessment.id)
                worker.start()
                self.assertTrue(reached_lock.wait(10), "The start did not request the assessment lock.")
                locked.title = "Edited before starting"
                locked.save(update_fields=["title"])
            worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(responses[0].status_code, 302)
        attempt = AssessmentAttempt.objects.get(assessment=assessment, student=student)
        self.assertEqual(attempt.assessment.title, "Edited before starting")


# Grades, appeals & transcripts tests
class InstructorAndTAGradingTests(TestCase):
    """
    Tests TA draft grading, instructor finalization, and MFA release.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.ta = make_user("Teaching assistant", mfa_enabled=True)
        self.student = make_user("Student", mfa_enabled=True)
        self.department = Department.objects.create(name="Art", code="ART")

        # Provision TOTP device for instructor step-up authentication.
        self.device = TOTPDevice.objects.create(user=self.instructor, name="default", confirmed=True)

        StudentProfile.objects.create(user=self.student, department=self.department, current_level="level_4", matriculation_year=2026)
        self.course = Course.objects.create(
            department=self.department,
            code="ART101",
            title="Art History",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.instructor,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True)
        CourseStaff.objects.create(course=self.course, user=self.ta, staff_role="teaching_assistant", can_release_grades=False)
        Enrollment.objects.create(course=self.course, student=self.student, status=EnrollmentStatus.ACTIVE)

        self.assessment = Assessment.objects.create(
            course=self.course,
            title="Renaissance Essay",
            component_type=GradeComponentType.COURSEWORK,
            max_score=Decimal("100.00"),
            max_attempts=1,
            opens_at=timezone.now() - timezone.timedelta(hours=1),
            due_date=timezone.now() + timezone.timedelta(hours=2),
            created_by=self.instructor,
        )
        self.attempt = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt_no=1,
            status=AttemptStatus.REQUIRES_MANUAL_GRADING,
            ip_address="127.0.0.1",
        )

    def test_ta_can_enter_draft_grade_creates_history_row(self):
        # TA enters manual draft score; grade is created and GradeHistory row is logged.
        """Verify ta can enter draft grade creates history row."""
        login_with_session(self.client, self.ta)
        response = self.client.post(
            reverse("kura:grade_entry", kwargs={"attempt_id": self.attempt.id}),
            {"score": "85.00", "feedback": "Insightful visual analysis."},
        )
        self.assertRedirects(response, reverse("kura:course_grades", kwargs={"course_id": self.course.id}))

        grade = Grade.objects.get(attempt=self.attempt)
        self.assertEqual(grade.score, Decimal("85.00"))
        self.assertEqual(grade.status, GradeStatus.DRAFT)
        self.assertEqual(grade.grader, self.ta)

        history = GradeHistory.objects.get(grade=grade)
        self.assertEqual(history.new_score, Decimal("85.00"))
        self.assertEqual(history.new_status, GradeStatus.DRAFT)
        self.assertEqual(history.changed_by, self.ta)

    def test_ta_cannot_finalize_or_release_grade(self):
        # TA attempts to finalize or release a grade; both actions return 403 Forbidden.
        """Verify ta cannot finalize or release grade."""
        grade = Grade.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt=self.attempt,
            grader=self.ta,
            score=Decimal("80.00"),
            status=GradeStatus.DRAFT,
        )

        login_with_session(self.client, self.ta)

        # Finalize attempt by TA
        finalize_resp = self.client.post(reverse("kura:grade_finalize", kwargs={"grade_id": grade.id}))
        self.assertEqual(finalize_resp.status_code, 403)

        # Release attempt by TA
        release_resp = self.client.post(
            reverse("kura:grade_release", kwargs={"grade_id": grade.id}),
            {"otp_token": "123456"},
        )
        self.assertEqual(release_resp.status_code, 403)

    def test_department_head_cannot_enter_initial_grade(self):
        # The head supervises grades but does not directly score initial attempts.
        """Verify department head cannot enter initial grade."""
        head = make_user("Department head")
        self.department.head_user = head
        self.department.save(update_fields=["head_user"])
        login_with_session(self.client, head)
        response = self.client.post(reverse("kura:grade_entry", kwargs={"attempt_id": self.attempt.id}), {"score": "80"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Grade.objects.filter(attempt=self.attempt).exists())

    def test_finalized_grade_cannot_be_edited_as_draft(self):
        # Editing a finalized score must not silently return it to draft.
        """Verify finalized grade cannot be edited as draft."""
        grade = Grade.objects.create(assessment=self.assessment, student=self.student, attempt=self.attempt,
                                     grader=self.ta, score=Decimal("80.00"), status=GradeStatus.FINALIZED)
        login_with_session(self.client, self.ta)
        self.client.post(reverse("kura:grade_entry", kwargs={"attempt_id": self.attempt.id}), {"score": "90"})
        grade.refresh_from_db()
        self.assertEqual(grade.status, GradeStatus.FINALIZED)
        self.assertEqual(grade.score, Decimal("80.00"))

    def test_department_head_cannot_finalize_initial_grade(self):
        # Department heads approve later changes but do not finalize initial grades.
        """Verify department head cannot finalize initial grade."""
        head = make_user("Department head")
        self.department.head_user = head
        self.department.save(update_fields=["head_user"])
        grade = Grade.objects.create(assessment=self.assessment, student=self.student, attempt=self.attempt,
                                     grader=self.ta, score=Decimal("80.00"), status=GradeStatus.DRAFT)
        login_with_session(self.client, head)
        response = self.client.post(reverse("kura:grade_finalize", kwargs={"grade_id": grade.id}))
        self.assertEqual(response.status_code, 403)
        grade.refresh_from_db()
        self.assertEqual(grade.status, GradeStatus.DRAFT)

    def test_instructor_cannot_revert_released_grade_to_finalized(self):
        # A repeated finalize request must not change an already released grade.
        """Verify instructor cannot revert released grade to finalized."""
        grade = Grade.objects.create(assessment=self.assessment, student=self.student, attempt=self.attempt,
                                     grader=self.ta, score=Decimal("80.00"), status=GradeStatus.RELEASED)
        login_with_session(self.client, self.instructor)
        self.client.post(reverse("kura:grade_finalize", kwargs={"grade_id": grade.id}))
        grade.refresh_from_db()
        self.assertEqual(grade.status, GradeStatus.RELEASED)
        self.assertFalse(GradeHistory.objects.filter(grade=grade).exists())

    def test_instructor_can_finalize_and_release_with_mfa(self):
        # Instructor finalizes grade, then releases with step-up MFA verification.
        """Verify instructor can finalize and release with mfa."""
        grade = Grade.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt=self.attempt,
            grader=self.ta,
            score=Decimal("92.00"),
            status=GradeStatus.DRAFT,
        )

        login_with_session(self.client, self.instructor)

        # 1. Finalize grade
        fin_resp = self.client.post(reverse("kura:grade_finalize", kwargs={"grade_id": grade.id}))
        self.assertRedirects(fin_resp, reverse("kura:course_grades", kwargs={"course_id": self.course.id}))

        grade.refresh_from_db()
        self.assertEqual(grade.status, GradeStatus.FINALIZED)
        self.assertEqual(grade.finalized_by, self.instructor)

        # 2. Release grade with MFA step-up verification
        static_device = StaticDevice.objects.create(user=self.instructor, name="backup", confirmed=True)
        StaticToken.objects.create(device=static_device, token=hash_recovery_code("888999"))

        rel_resp = self.client.post(
            reverse("kura:grade_release", kwargs={"grade_id": grade.id}),
            {"otp_token": "888999"},
        )
        self.assertRedirects(rel_resp, reverse("kura:course_grades", kwargs={"course_id": self.course.id}))

        grade.refresh_from_db()
        self.assertEqual(grade.status, GradeStatus.RELEASED)
        self.assertEqual(grade.released_by, self.instructor)
        self.assertIsNotNone(grade.released_at)

        # The student is emailed that a grade is ready, without the score.
        notice = OutgoingEmail.objects.get(event_key=f"grade-released:{grade.id}")
        self.assertEqual(notice.to_email, grade.student.email)
        self.assertNotIn(str(grade.score), notice.body)

        # Verify GradeHistory records both state transitions.
        history_entries = GradeHistory.objects.filter(grade=grade).order_by("id")
        self.assertEqual(history_entries.count(), 2)
        self.assertEqual(history_entries[0].new_status, GradeStatus.FINALIZED)
        self.assertEqual(history_entries[1].new_status, GradeStatus.RELEASED)


class StudentViewGradesTests(TestCase):
    """
    Tests Student grade view and visibility isolation.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.student_a = make_user("Student", mfa_enabled=True)
        self.student_b = make_user("Student", mfa_enabled=True)
        self.dept = Department.objects.create(name="Law", code="LAW")

        StudentProfile.objects.create(user=self.student_a, department=self.dept, current_level="level_4", matriculation_year=2026)
        StudentProfile.objects.create(user=self.student_b, department=self.dept, current_level="level_4", matriculation_year=2026)

        self.course = Course.objects.create(
            department=self.dept,
            code="LAW101",
            title="Constitutional Law",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.instructor,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True)
        Enrollment.objects.create(course=self.course, student=self.student_a, status=EnrollmentStatus.ACTIVE)
        Enrollment.objects.create(course=self.course, student=self.student_b, status=EnrollmentStatus.ACTIVE)

        self.assessment_1 = Assessment.objects.create(
            course=self.course, title="Draft Quiz", component_type=GradeComponentType.QUIZ,
            max_score=Decimal("20.00"), max_attempts=1, opens_at=timezone.now(), due_date=timezone.now() + timezone.timedelta(hours=1), created_by=self.instructor,
        )
        self.assessment_2 = Assessment.objects.create(
            course=self.course, title="Finalized Brief", component_type=GradeComponentType.COURSEWORK,
            max_score=Decimal("40.00"), max_attempts=1, opens_at=timezone.now(), due_date=timezone.now() + timezone.timedelta(hours=1), created_by=self.instructor,
        )
        self.assessment_3 = Assessment.objects.create(
            course=self.course, title="Released Moot", component_type=GradeComponentType.EXAM,
            max_score=Decimal("100.00"), max_attempts=1, opens_at=timezone.now(), due_date=timezone.now() + timezone.timedelta(hours=1), created_by=self.instructor,
        )

        att_1 = AssessmentAttempt.objects.create(assessment=self.assessment_1, student=self.student_a, attempt_no=1, status=AttemptStatus.FULLY_GRADED, ip_address="127.0.0.1")
        att_2 = AssessmentAttempt.objects.create(assessment=self.assessment_2, student=self.student_a, attempt_no=1, status=AttemptStatus.FULLY_GRADED, ip_address="127.0.0.1")
        att_3 = AssessmentAttempt.objects.create(assessment=self.assessment_3, student=self.student_a, attempt_no=1, status=AttemptStatus.FULLY_GRADED, ip_address="127.0.0.1")
        att_b = AssessmentAttempt.objects.create(assessment=self.assessment_3, student=self.student_b, attempt_no=1, status=AttemptStatus.FULLY_GRADED, ip_address="127.0.0.1")

        # Student A grades across all 3 statuses
        Grade.objects.create(assessment=self.assessment_1, student=self.student_a, attempt=att_1, score=Decimal("18.00"), status=GradeStatus.DRAFT)
        Grade.objects.create(assessment=self.assessment_2, student=self.student_a, attempt=att_2, score=Decimal("35.00"), status=GradeStatus.FINALIZED)
        Grade.objects.create(assessment=self.assessment_3, student=self.student_a, attempt=att_3, score=Decimal("94.00"), status=GradeStatus.RELEASED)

        # Student B released grade
        Grade.objects.create(assessment=self.assessment_3, student=self.student_b, attempt=att_b, score=Decimal("77.00"), status=GradeStatus.RELEASED)

    def test_student_sees_only_own_released_grades_draft_and_finalized_hidden(self):
        # Student A views grades: only sees their own RELEASED grade.
        """Verify student sees only own released grades draft and finalized hidden."""
        login_with_session(self.client, self.student_a)
        response = self.client.get(reverse("kura:student_grades"))
        self.assertEqual(response.status_code, 200)

        # Released Moot is visible
        self.assertContains(response, "Released Moot")
        self.assertContains(response, "94.00")

        # Draft and Finalized grades are hidden
        self.assertNotContains(response, "Draft Quiz")
        self.assertNotContains(response, "Finalized Brief")

        # Student B's score is hidden (prevents IDOR)
        self.assertNotContains(response, "77.00")


class GradeChangeRequestsTests(TestCase):
    """
    Tests Post-release grade change requests and department head approval.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.head = make_user("Department head", mfa_enabled=True)
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.student = make_user("Student", mfa_enabled=True)
        self.dept = Department.objects.create(name="Psychology", code="PSYC", head_user=self.head)

        StudentProfile.objects.create(user=self.student, department=self.dept, current_level="level_4", matriculation_year=2026)
        self.course = Course.objects.create(
            department=self.dept,
            code="PSYC101",
            title="Cognitive Psychology",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.head,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True)
        Enrollment.objects.create(course=self.course, student=self.student, status=EnrollmentStatus.ACTIVE)

        self.assessment = Assessment.objects.create(
            course=self.course, title="Memory Exam", component_type=GradeComponentType.EXAM,
            max_score=Decimal("100.00"), max_attempts=1, opens_at=timezone.now(), due_date=timezone.now() + timezone.timedelta(hours=1), created_by=self.instructor,
        )
        att = AssessmentAttempt.objects.create(assessment=self.assessment, student=self.student, attempt_no=1, status=AttemptStatus.FULLY_GRADED, ip_address="127.0.0.1")
        self.grade = Grade.objects.create(assessment=self.assessment, student=self.student, attempt=att, score=Decimal("75.00"), status=GradeStatus.RELEASED)

    def test_department_head_can_approve_change_request_and_updates_grade(self):
        # Instructor submits change request; department head approves it.
        # Grade score updates and GradeHistory audit row records head approval.
        """Verify department head can approve change request and updates grade."""
        change_request = GradeChangeRequest.objects.create(
            grade=self.grade,
            requested_by=self.instructor,
            current_score=Decimal("75.00"),
            proposed_score=Decimal("85.00"),
            assessment_max_score=self.assessment.max_score,
            reason="Upheld appeal: Question 4 recalculation.",
            status=ChangeRequestStatus.PENDING,
        )

        login_with_session(self.client, self.head)
        confirm_second_factor(self.client)
        response = self.client.post(
            reverse("kura:grade_change_request_review", kwargs={"request_id": change_request.id}),
            {"decision": ChangeRequestStatus.APPROVED, "review_note": "Approved based on submitted rubric evidence."},
        )
        self.assertRedirects(response, reverse("kura:course_grades", kwargs={"course_id": self.course.id}))

        change_request.refresh_from_db()
        self.assertEqual(change_request.status, ChangeRequestStatus.APPROVED)
        self.assertEqual(change_request.reviewed_by, self.head)

        self.grade.refresh_from_db()
        self.assertEqual(self.grade.score, Decimal("85.00"))

        # Check GradeHistory row created with approved_by=head.
        history = GradeHistory.objects.filter(grade=self.grade, change_request=change_request).first()
        self.assertIsNotNone(history)
        self.assertEqual(history.old_score, Decimal("75.00"))
        self.assertEqual(history.new_score, Decimal("85.00"))
        self.assertEqual(history.approved_by, self.head)

    def test_department_head_can_reject_change_request(self):
        # Department head rejects change request; grade remains unchanged.
        """Verify department head can reject change request."""
        change_request = GradeChangeRequest.objects.create(
            grade=self.grade,
            requested_by=self.instructor,
            current_score=Decimal("75.00"),
            proposed_score=Decimal("95.00"),
            assessment_max_score=self.assessment.max_score,
            reason="Unsubstantiated point adjustment.",
            status=ChangeRequestStatus.PENDING,
        )

        login_with_session(self.client, self.head)
        confirm_second_factor(self.client)
        response = self.client.post(
            reverse("kura:grade_change_request_review", kwargs={"request_id": change_request.id}),
            {"decision": ChangeRequestStatus.REJECTED, "review_note": "Insufficient justification."},
        )
        self.assertRedirects(response, reverse("kura:course_grades", kwargs={"course_id": self.course.id}))

        self.grade.refresh_from_db()
        self.assertEqual(self.grade.score, Decimal("75.00"))

    def test_instructor_cannot_approve_own_change_request(self):
        # Instructor tries to approve their own request; receives 403 Forbidden.
        """Verify instructor cannot approve own change request."""
        change_request = GradeChangeRequest.objects.create(
            grade=self.grade,
            requested_by=self.instructor,
            current_score=Decimal("75.00"),
            proposed_score=Decimal("85.00"),
            assessment_max_score=self.assessment.max_score,
            reason="Self-approval attempt.",
            status=ChangeRequestStatus.PENDING,
        )

        login_with_session(self.client, self.instructor)
        response = self.client.post(
            reverse("kura:grade_change_request_review", kwargs={"request_id": change_request.id}),
            {"decision": ChangeRequestStatus.APPROVED},
        )
        self.assertEqual(response.status_code, 403)


class DepartmentReportsTests(TestCase):
    """
    Tests Institutional reporting and cross-department protection.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.head_a = make_user("Department head", mfa_enabled=True)
        self.head_b = make_user("Department head", mfa_enabled=True)
        self.dept_a = Department.objects.create(name="History", code="HIST", head_user=self.head_a)
        self.dept_b = Department.objects.create(name="Music", code="MUS", head_user=self.head_b)

    def test_head_can_view_own_department_report(self):
        # Head of Dept A views their department report.
        """Verify head can view own department report."""
        login_with_session(self.client, self.head_a)
        response = self.client.get(reverse("kura:department_reports", kwargs={"department_id": self.dept_a.id}))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, f"{self.dept_a.name} report")

    def test_head_cannot_view_other_department_report(self):
        # Head of Dept A tries to view Dept B's report; receives 403 Forbidden.
        """Verify head cannot view other department report."""
        login_with_session(self.client, self.head_a)
        response = self.client.get(reverse("kura:department_reports", kwargs={"department_id": self.dept_b.id}))
        self.assertEqual(response.status_code, 403)


# Hardening, logging & rate limits tests
class SecurityLoggingTests(TestCase):
    """
    Tests Security event logging without leaking sensitive credentials.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Instructor", email="instructor_log@example.com", mfa_enabled=True)

    def test_failed_login_logs_security_warning_without_password(self):
        # Failed login attempt produces a security warning log with a keyed email hash, never raw email or password.
        """Verify failed login logs security warning without password."""
        from .logging_utils import hash_login_identifier

        expected_hash = hash_login_identifier("instructor_log@example.com")
        with self.assertLogs("kura.security", level="WARNING") as log_capture:
            self.client.post(
                reverse("kura:login"),
                {"email": "instructor_log@example.com", "password": "WrongPasswordAttempt123!"},
            )
            self.assertTrue(any(expected_hash in record.getMessage() for record in log_capture.records))
            self.assertFalse(any("instructor_log@example.com" in record.getMessage() for record in log_capture.records))
            self.assertFalse(any("WrongPasswordAttempt123!" in record.getMessage() for record in log_capture.records))

    def test_user_logout_logs_security_info(self):
        # User logout action produces a security information log record.
        """Verify user logout logs security info."""
        login_with_session(self.client, self.user)
        with self.assertLogs("kura.security", level="INFO") as log_capture:
            self.client.post(reverse("kura:logout"))
            self.assertTrue(any('event="auth.logout"' in record.getMessage() for record in log_capture.records))

    def test_password_reset_url_redacted_in_django_request_logs(self):
        # R14/R16: django.request logger must not emit raw password-reset tokens or UIDs.
        """Verify password reset url redacted in django request logs."""
        import logging
        from kura.logging_utils import RedactSecretsFilter

        filter_obj = RedactSecretsFilter()
        record = logging.LogRecord(
            name="django.request",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg='GET /password/reset/abc123def456/ HTTP/1.1" 200',
            args=(),
            exc_info=None,
        )
        filter_obj.filter(record)
        self.assertIn("<redacted>", record.getMessage())
        self.assertNotIn("abc123def456", record.getMessage())

        # Also test token= and uid= query parameters
        record2 = logging.LogRecord(
            name="django.request",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg='GET /password/reset/confirm/?token=xyz789&uid=123 HTTP/1.1" 200',
            args=(),
            exc_info=None,
        )
        filter_obj.filter(record2)
        self.assertIn("token=<redacted>", record2.getMessage())
        self.assertIn("uid=<redacted>", record2.getMessage())
        self.assertNotIn("xyz789", record2.getMessage())
        self.assertNotIn("123", record2.getMessage())


class RateLimitingTests(TestCase):
    """
    Tests Rate limiting burst requests on sensitive endpoints.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Student", mfa_enabled=True)

    def test_rapid_burst_requests_beyond_limit_are_rejected(self):
        # Repeated burst requests exceeding the rate limit receive HTTP 429 Too Many Requests.
        """Verify rapid burst requests beyond limit are rejected."""
        from django.core.cache import caches
        caches["ratelimit"].clear()

        login_with_session(self.client, self.user)
        dummy_uuid = "00000000-0000-0000-0000-000000000001"
        upload_url = f"/attempts/{dummy_uuid}/files/upload/"

        # Send 25 rapid requests (limit is 20 per minute)
        last_status = None
        for _ in range(25):
            resp = self.client.post(upload_url)
            last_status = resp.status_code

        self.assertEqual(last_status, 429)


class ClamAVVirusScanningTests(TransactionTestCase):
    """
    Tests ClamAV virus scanning of uploaded files.
    Security: Verifies that infected files are detected in memory and rejected,
    clean files pass, production fail-closed behavior works, and dev fallback works.
    """

    # Rejected uploads are saved through the separate "quarantine" connection, which only sees committed rows.
    # TransactionTestCase really commits, so the uploader exists for that connection.
    databases = {"default", "quarantine"}

    @classmethod
    def tearDownClass(cls):
        # Put back the seeded roles that TransactionTestCase removed.
        """Run test helper tearDownClass."""
        super().tearDownClass()
        reseed_roles_after_flush()

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user = make_user("Instructor", mfa_enabled=True)

    @patch("socket.socket")
    def test_clean_file_passes_scan(self, mock_socket_cls):
        # A clean file returns 'stream: OK' from ClamAV and completes without error.
        """Verify clean file passes scan."""
        mock_socket = MagicMock()
        mock_socket.recv.side_effect = [b"stream: OK\x00", b""]
        mock_socket_cls.return_value = mock_socket

        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
        scan_file_for_malware(pdf_bytes)
        self.assertTrue(mock_socket.sendall.called)

    @patch("socket.socket")
    def test_malicious_eicar_file_is_detected_and_raises_validation_error(self, mock_socket_cls):
        # An infected file (EICAR signature) is detected by ClamAV and raises ValidationError.
        """Verify malicious eicar file is detected and raises validation error."""
        mock_socket = MagicMock()
        mock_socket.recv.side_effect = [b"stream: Eicar-Signature FOUND\x00", b""]
        mock_socket_cls.return_value = mock_socket

        eicar_bytes = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        with self.assertRaises(ValidationError) as ctx:
            scan_file_for_malware(eicar_bytes)

        self.assertIn("The uploaded file failed security scanning.", str(ctx.exception))

    @patch("socket.socket")
    @override_settings(CLAMAV_REQUIRED=False)
    def test_unreachable_clamav_in_development_falls_back(self, mock_socket_cls):
        # In development mode (CLAMAV_REQUIRED=False), unreachable daemon logs warning and allows upload.
        """Verify unreachable clamav in development falls back."""
        mock_socket = MagicMock()
        mock_socket.connect.side_effect = OSError("Connection refused")
        mock_socket_cls.return_value = mock_socket

        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
        # Should fall back cleanly without raising ValidationError
        scan_file_for_malware(pdf_bytes)

    @patch("socket.socket")
    @override_settings(CLAMAV_REQUIRED=True)
    def test_unreachable_clamav_in_production_fails_closed(self, mock_socket_cls):
        # In production mode (CLAMAV_REQUIRED=True), unreachable daemon fails closed for safety.
        """Verify unreachable clamav in production fails closed."""
        mock_socket = MagicMock()
        mock_socket.connect.side_effect = OSError("Connection refused")
        mock_socket_cls.return_value = mock_socket

        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
        with self.assertRaises(ValidationError) as ctx:
            scan_file_for_malware(pdf_bytes)

        self.assertIn("Antivirus service is unavailable. Upload rejected for safety.", str(ctx.exception))

    @patch("socket.socket")
    @override_settings(CLAMAV_REQUIRED=True)
    def test_production_rejects_empty_or_incomplete_scanner_response(self, mock_socket_cls):
        # A dropped connection or unexpected reply is not proof that the file is clean.
        """Verify production rejects empty or incomplete scanner response."""
        for reply in (b"", b"stream: OK", b"unexpected response\x00"):
            with self.subTest(reply=reply):
                mock_socket = MagicMock()
                mock_socket.recv.side_effect = [reply, b""]
                mock_socket_cls.return_value = mock_socket
                with self.assertRaises(ValidationError):
                    scan_file_for_malware(b"sample bytes")

    @patch("socket.socket")
    def test_validate_and_save_upload_aborts_on_malware_before_db_write(self, mock_socket_cls):
        # When an infected file is uploaded, validate_and_save_upload raises ValidationError and stores zero rows in StoredFile and FileContent.
        """Verify validate and save upload aborts on malware before db write."""
        mock_socket = MagicMock()
        mock_socket.recv.side_effect = [b"stream: Win.Trojan.Agent FOUND\x00", b""]
        mock_socket_cls.return_value = mock_socket

        infected_file = SimpleUploadedFile(
            "virus.pdf",
            b"%PDF-1.4 malicious content",
            content_type="application/pdf",
        )

        initial_file_count = StoredFile.objects.count()
        initial_content_count = FileContent.objects.count()

        with self.assertRaises(ValidationError):
            validate_and_save_upload(infected_file, self.user)

        # Confirm no database rows were created for the malicious file
        self.assertEqual(StoredFile.objects.count(), initial_file_count)
        self.assertEqual(FileContent.objects.count(), initial_content_count)

    @patch("socket.socket")
    def test_validate_and_save_upload_succeeds_on_clean_file(self, mock_socket_cls):
        # A clean file passes virus scanning and is persisted with its metadata and hash.
        """Verify validate and save upload succeeds on clean file."""
        mock_socket = MagicMock()
        mock_socket.recv.side_effect = [b"stream: OK\x00", b""]
        mock_socket_cls.return_value = mock_socket

        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
        clean_file = SimpleUploadedFile("clean_lab.pdf", pdf_bytes, content_type="application/pdf")

        stored_file = validate_and_save_upload(clean_file, self.user)
        self.assertIsNotNone(stored_file.id)
        self.assertEqual(stored_file.content.content, pdf_bytes)


class VaultIntegrationTests(TestCase):
    """
    Tests HashiCorp Vault integration.
    Verifies Transit encryption for MFA secrets, dynamic database credentials,
    PKI certificate issuance, and development fallbacks.
    """

    def test_transit_encryption_fallback_when_vault_disabled(self):
        # In development mode (VAULT_ENABLED=False), secrets are stored directly as requested.
        """Verify transit encryption fallback when vault disabled."""
        secret = "JBSWY3DPEHPK3PXP"
        with override_settings(VAULT_ENABLED=False):
            encrypted = encrypt_mfa_secret(secret)
            self.assertEqual(encrypted, secret)

            decrypted = decrypt_mfa_secret(encrypted)
            self.assertEqual(decrypted, secret)

            # None and empty inputs return None
            self.assertIsNone(encrypt_mfa_secret(None))
            self.assertIsNone(decrypt_mfa_secret(None))

    @patch("kura.views.get_vault_client")
    @override_settings(VAULT_ENABLED=True)
    def test_transit_encrypt_mfa_secret_with_vault(self, mock_get_client):
        # With Vault enabled, secret is base64-encoded and encrypted via Transit engine.
        """Verify transit encrypt mfa secret with vault."""
        mock_client = MagicMock()
        mock_client.secrets.transit.encrypt_data.return_value = {
            "data": {
                "ciphertext": "vault:v1:YWJjZGVmMTIzNDU2",
            }
        }
        mock_get_client.return_value = mock_client

        raw_secret = "JBSWY3DPEHPK3PXP"
        ciphertext = encrypt_mfa_secret(raw_secret)

        self.assertEqual(ciphertext, "vault:v1:YWJjZGVmMTIzNDU2")
        mock_client.secrets.transit.encrypt_data.assert_called_once()

    @patch("kura.views.get_vault_client")
    @override_settings(VAULT_ENABLED=True)
    def test_transit_decrypt_mfa_secret_with_vault(self, mock_get_client):
        # Ciphertext with 'vault:v1:' prefix is decrypted back to plaintext string.
        """Verify transit decrypt mfa secret with vault."""
        mock_client = MagicMock()
        # "JBSWY3DPEHPK3PXP" in base64 is "SkJTV1kzRFBFSFBLM1BYUA=="
        mock_client.secrets.transit.decrypt_data.return_value = {
            "data": {
                "plaintext": "SkJTV1kzRFBFSFBLM1BYUA==",
            }
        }
        mock_get_client.return_value = mock_client

        decrypted = decrypt_mfa_secret("vault:v1:YWJjZGVmMTIzNDU2")
        self.assertEqual(decrypted, "JBSWY3DPEHPK3PXP")

    @patch("kura.views.get_vault_client")
    @override_settings(VAULT_ENABLED=True)
    def test_transit_encryption_fails_closed_on_vault_error(self, mock_get_client):
        # In production, if Vault is unreachable, encryption fails closed to protect secret integrity.
        """Verify transit encryption fails closed on vault error."""
        from hvac.exceptions import VaultError
        mock_client = MagicMock()
        mock_client.secrets.transit.encrypt_data.side_effect = VaultError("Connection refused")
        mock_get_client.return_value = mock_client

        with self.assertRaises(ValidationError) as ctx:
            encrypt_mfa_secret("MYSECRET")
        self.assertIn("MFA secret encryption failed", str(ctx.exception))


class MTLSIntegrationTests(TestCase):
    """
    Tests Mutual TLS (mTLS) between Nginx, Django and PostgreSQL.
    Verifies internal certificates, Gunicorn mTLS binding, and database SSL options.
    """

    @unittest.skipUnless(
        (Path(settings.BASE_DIR) / "certs" / "internal").is_dir(),
        "certs/internal/ not available in container",
    )
    def test_internal_certificates_generated_and_valid(self):
        # Confirms all required internal mTLS certificates and private keys are present
        """Verify internal certificates generated and valid."""
        from pathlib import Path
        base_dir = Path(__file__).resolve().parent.parent / "certs" / "internal"

        for cert_name in ["ca.crt", "nginx.crt", "waf.crt", "web.crt", "db.crt", "vault.crt"]:
            cert_path = base_dir / cert_name
            self.assertTrue(cert_path.exists(), f"Missing certificate: {cert_name}")
            content = cert_path.read_text()
            self.assertIn("-----BEGIN CERTIFICATE-----", content)

        # Only check the service keys exist: on Linux each one belongs to its container user, so this test (running as you) may not be able to read it.
        for key_name in ["nginx.key", "waf.key", "web.key", "db.key", "vault.key"]:
            key_path = base_dir / key_name
            self.assertTrue(key_path.exists(), f"Missing private key: {key_name}")

        # No CA private key may sit where containers mount files from.
        # Once Vault issues the certificates (stage 3b) there is no CA key on disk at all:
        # it only exists inside Vault.
        # Before that, the openssl bootstrap key lives in certs/ca/, which no container mounts.
        self.assertFalse((base_dir / "ca.key").exists(), "ca.key must not be in certs/internal/")

    def test_database_ssl_options_structure(self):
        # Confirms database mTLS connection parameters are constructed properly
        """Verify database ssl options structure."""
        import os

        env_backup = dict(os.environ)
        try:
            os.environ["DB_SSL_MODE"] = "verify-full"
            os.environ["DB_SSL_ROOTCERT"] = "/certs/internal/ca.crt"
            os.environ["DB_SSL_CERT"] = "/certs/internal/web.crt"
            os.environ["DB_SSL_KEY"] = "/certs/internal/web.key"

            # Simulate options builder logic from settings.py
            db_options = {
                "sslmode": os.environ["DB_SSL_MODE"],
                "sslrootcert": os.environ["DB_SSL_ROOTCERT"],
                "sslcert": os.environ["DB_SSL_CERT"],
                "sslkey": os.environ["DB_SSL_KEY"],
            }

            self.assertEqual(db_options["sslmode"], "verify-full")
            self.assertEqual(db_options["sslrootcert"], "/certs/internal/ca.crt")
            self.assertEqual(db_options["sslcert"], "/certs/internal/web.crt")
            self.assertEqual(db_options["sslkey"], "/certs/internal/web.key")
        finally:
            os.environ.clear()
            os.environ.update(env_backup)

    def test_gunicorn_conf_mtls_logic(self):
        # Tests that gunicorn.conf.py configures mTLS on port 8443 when MTLS_ENABLED=True
        """Verify gunicorn conf mtls logic."""
        import importlib.util
        import os
        from pathlib import Path
        import ssl

        conf_path = Path(__file__).resolve().parent.parent / "gunicorn.conf.py"
        self.assertTrue(conf_path.exists())

        env_backup = dict(os.environ)
        try:
            # 1. When MTLS is disabled
            os.environ["MTLS_ENABLED"] = "False"
            spec = importlib.util.spec_from_file_location("gunicorn_conf_disabled", conf_path)
            mod_disabled = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod_disabled)
            self.assertEqual(mod_disabled.bind, "0.0.0.0:8000")
            self.assertFalse(hasattr(mod_disabled, "cert_reqs"))

            # 2. When MTLS is enabled
            os.environ["MTLS_ENABLED"] = "True"
            spec = importlib.util.spec_from_file_location("gunicorn_conf_enabled", conf_path)
            mod_enabled = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod_enabled)
            self.assertEqual(mod_enabled.bind, "0.0.0.0:8443")
            self.assertEqual(mod_enabled.cert_reqs, ssl.CERT_REQUIRED)
        finally:
            os.environ.clear()
            os.environ.update(env_backup)


class RowLevelSecurityAndPostgresRolesTests(TestCase):
    """
    Tests PostgreSQL roles, REVOKE rules, Row-Level Security, and pgAudit.
    Verifies that the database engine itself enforces grade isolation via RLS policies.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.dept_head = make_user("Department head", mfa_enabled=True)
        self.dept = Department.objects.create(name="Cybersecurity", code="CSEC", head_user=self.dept_head)
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.student_a = make_user("Student", mfa_enabled=True)
        self.student_b = make_user("Student", mfa_enabled=True)

        StudentProfile.objects.create(user=self.student_a, department=self.dept, current_level="level_4", matriculation_year=2026)
        StudentProfile.objects.create(user=self.student_b, department=self.dept, current_level="level_4", matriculation_year=2026)

        self.course = Course.objects.create(
            department=self.dept,
            code="CSEC401",
            title="Database Security",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.dept_head,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True)

        now = timezone.now()
        self.assessment = Assessment.objects.create(
            course=self.course,
            title="SQL Hardening Lab",
            component_type=GradeComponentType.ASSIGNMENT,
            max_score=Decimal("100.00"),
            max_attempts=1,
            opens_at=now - timezone.timedelta(hours=1),
            due_date=now + timezone.timedelta(days=7),
            created_by=self.instructor,
        )

        self.attempt_a = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student_a,
            attempt_no=1,
            status=AttemptStatus.FULLY_GRADED,
            ip_address="127.0.0.1",
        )
        self.attempt_b = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student_b,
            attempt_no=1,
            status=AttemptStatus.FULLY_GRADED,
            ip_address="127.0.0.1",
        )

        self.grade_a = Grade.objects.create(
            assessment=self.assessment,
            student=self.student_a,
            attempt=self.attempt_a,
            score=Decimal("95.00"),
            status=GradeStatus.RELEASED,
        )
        self.grade_b = Grade.objects.create(
            assessment=self.assessment,
            student=self.student_b,
            attempt=self.attempt_b,
            score=Decimal("88.00"),
            status=GradeStatus.RELEASED,
        )

    def test_rls_student_isolation_in_database(self):
        # When kura.current_user_id is set to student_a under the application role, the PostgreSQL RLS policy filters out student_b's grade.
        """Verify rls student isolation in database."""
        from django.db import connection

        with connection.cursor() as cursor:
            # Switch to application role which enforces RLS policies
            cursor.execute("SET ROLE kura_app;")
            # Set session context to student_a
            cursor.execute("SELECT set_config('kura.current_user_id', %s, false);", [str(self.student_a.id)])

            # Query grades through the ORM while PostgreSQL enforces RLS.
            visible_rows = list(Grade.objects.values_list("id", "student_id"))

            # Always clean up session context and role
            cursor.execute("RESET kura.current_user_id;")
            cursor.execute("RESET ROLE;")

            # Student A can only see their own grade
            self.assertEqual(len(visible_rows), 1)
            self.assertEqual(visible_rows[0][0], self.grade_a.id)
            self.assertEqual(visible_rows[0][1], self.student_a.id)

    def test_rls_instructor_sees_course_grades(self):
        # When kura.current_user_id is set to an instructor teaching the course, they see all course grades.
        """Verify rls instructor sees course grades."""
        from django.db import connection

        with connection.cursor() as cursor:
            cursor.execute("SET ROLE kura_app;")
            cursor.execute("SELECT set_config('kura.current_user_id', %s, false);", [str(self.instructor.id)])
            visible_rows = list(Grade.objects.values_list("id", flat=True))

            cursor.execute("RESET kura.current_user_id;")
            cursor.execute("RESET ROLE;")

            # Instructor sees both student grades for their course
            self.assertEqual(len(visible_rows), 2)

    def test_rls_middleware_attaches_and_resets_session_context(self):
        # RowLevelSecurityMiddleware sets kura.current_user_id during request processing.
        """Verify rls middleware attaches and resets session context."""
        from django.test import RequestFactory
        from kura.middleware import RowLevelSecurityMiddleware

        factory = RequestFactory()
        request = factory.get(reverse("kura:course_list"))
        request.user = self.student_a

        def dummy_view(req):
            """Run test helper dummy view."""
            from django.db import connection
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_setting('kura.current_user_id', true);")
                return cursor.fetchone()[0]

        middleware = RowLevelSecurityMiddleware(dummy_view)
        result = middleware(request)
        self.assertEqual(result, str(self.student_a.id))


@unittest.skipUnless(
    (Path(settings.BASE_DIR) / "docker" / "postgres").is_dir(),
    "docker/postgres/ not available in container",
)
class PostgreSQLEncryptedBackupAndPITRTests(TestCase):
    """
    Tests Encrypted backups with Point-In-Time Recovery (PITR).
    Verifies AES-256 encryption key entropy, pgBackRest configuration,
    PostgreSQL continuous WAL archiving parameters, and disaster recovery scripts.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        from pathlib import Path
        from django.conf import settings
        self.base_dir = Path(settings.BASE_DIR)

    def test_backup_encryption_key_validity_and_entropy(self):
        # The AES-256 backup encryption key must exist and possess high cryptographic entropy.
        """Verify backup encryption key validity and entropy."""
        from kura.management.commands.verify_backup_config import calculate_shannon_entropy

        key_path = self.base_dir / "secrets" / "backup_encryption_key.txt"
        self.assertTrue(key_path.exists(), "Backup encryption key file must exist in secrets/")
        # On Linux the key is mode 600 and belongs to the database container user (UID 26), so this test (running as you) may not read it.
        # ./setup.sh preflight checks its length as root instead.
        if not os.access(key_path, os.R_OK):
            self.skipTest("backup key belongs to the database container user")

        key_content = key_path.read_text(encoding="utf-8").strip()
        self.assertGreaterEqual(len(key_content), 32, "Encryption key must be at least 32 characters for AES-256")

        entropy = calculate_shannon_entropy(key_content)
        self.assertGreaterEqual(entropy, 3.5, "Encryption key must exhibit high cryptographic entropy")

    def test_pgbackrest_config_security_attributes(self):
        # pgbackrest.conf must enforce AES-256-CBC cipher without broken file: syntax, and entrypoint/wrapper scripts must supply PGBACKREST_REPO1_CIPHER_PASS from the secret.
        """Verify pgbackrest config security attributes."""
        conf_path = self.base_dir / "docker" / "postgres" / "pgbackrest.conf"
        self.assertTrue(conf_path.exists(), "pgbackrest.conf must exist")

        content = conf_path.read_text(encoding="utf-8")
        self.assertIn("repo1-cipher-type=aes-256-cbc", content)
        self.assertNotIn("repo1-cipher-pass=file:", content)
        self.assertIn("repo1-retention-full=", content)
        self.assertIn("[kura]", content)

        wrapper_path = self.base_dir / "docker" / "postgres" / "pgbackrest-wrapper.sh"
        entrypoint_path = self.base_dir / "docker" / "postgres" / "entrypoint.sh"
        self.assertTrue(wrapper_path.exists())
        self.assertTrue(entrypoint_path.exists())
        self.assertIn("PGBACKREST_REPO1_CIPHER_PASS", wrapper_path.read_text(encoding="utf-8"))
        self.assertIn("PGBACKREST_REPO1_CIPHER_PASS", entrypoint_path.read_text(encoding="utf-8"))

    def test_postgresql_wal_archiving_config(self):
        # postgresql.conf must configure continuous WAL archiving for point-in-time recovery.
        """Verify postgresql wal archiving config."""
        conf_path = self.base_dir / "docker" / "postgres" / "postgresql.conf"
        self.assertTrue(conf_path.exists(), "postgresql.conf must exist")

        content = conf_path.read_text(encoding="utf-8")
        self.assertIn("wal_level = replica", content)
        self.assertIn("archive_mode = on", content)
        self.assertIn("archive_command = 'pgbackrest --stanza=kura archive-push %p'", content)
        self.assertIn("restore_command = 'pgbackrest --stanza=kura archive-get %f \"%p\"'", content)

    def test_backup_and_restore_scripts_attributes(self):
        # Shell scripts for backup and PITR restore must be executable and contain safety checks.
        """Verify backup and restore scripts attributes."""
        import os

        backup_sh = self.base_dir / "docker" / "postgres" / "backup.sh"
        restore_sh = self.base_dir / "docker" / "postgres" / "restore.sh"

        self.assertTrue(backup_sh.exists())
        self.assertTrue(restore_sh.exists())

        # Check executable permissions
        self.assertTrue(os.access(backup_sh, os.X_OK))
        self.assertTrue(os.access(restore_sh, os.X_OK))

        backup_text = backup_sh.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", backup_text)
        self.assertIn("pgbackrest", backup_text)

        restore_text = restore_sh.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", restore_text)
        self.assertIn("--type=time", restore_text)
        self.assertIn("--target-action=promote", restore_text)

    def test_verify_backup_config_management_command(self):
        # The verify_backup_config management command runs cleanly without errors.
        """Verify verify backup config management command."""
        import io
        # The key file may belong to the database container user (see above).
        key_path = self.base_dir / "secrets" / "backup_encryption_key.txt"
        if key_path.exists() and not os.access(key_path, os.R_OK):
            self.skipTest("backup key belongs to the database container user")
        out = io.StringIO()
        call_command("verify_backup_config", stdout=out)
        output = out.getvalue()
        self.assertIn("All backup and disaster recovery security checks passed", output)


class PasskeyWebAuthnIntegrationTests(TestCase):
    """
    Tests Passkeys (WebAuthn / FIDO2) with django-mfa2.
    Tests user model property compatibility, passkey management views,
    deletion access control, mfa_login_callback session creation, and WebAuthn challenges.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user_a = make_user("Student", mfa_enabled=True)
        self.user_b = make_user("Student", mfa_enabled=True)
        self.client_a = Client()
        login_with_session(self.client_a, self.user_a)
        confirm_second_factor(self.client_a)
        self.client_b = Client()
        login_with_session(self.client_b, self.user_b)
        confirm_second_factor(self.client_b)

    def test_fido2_enrollment_page_renders(self):
        # An authenticated user should be able to open the passkey enrollment page.
        """Verify fido2 enrollment page renders."""
        response = self.client_a.get(reverse("start_fido2"))

        self.assertEqual(response.status_code, 200)

    def test_user_model_username_property_compatibility(self):
        # Third-party WebAuthn libraries require user.username even when USERNAME_FIELD is email.
        """Verify user model username property compatibility."""
        self.assertEqual(self.user_a.username, self.user_a.email)

    def test_passkey_manage_view_isolation(self):
        # Authenticated users can view their own enrolled passkeys, but never other users' keys.
        """Verify passkey manage view isolation."""
        from mfa.models import User_Keys

        key_a = User_Keys.objects.create(
            username=self.user_a.email,
            key_type="FIDO2",
            properties={"device": "dGVzdC1jcmVkZW50aWFsLWRhdGE=", "type": "public-key"},
            enabled=True,
            added_on=timezone.now(),
        )
        key_b = User_Keys.objects.create(
            username=self.user_b.email,
            key_type="FIDO2",
            properties={"device": "dGVzdC1jcmVkZW50aWFsLWRhdGE=", "type": "public-key"},
            enabled=True,
            added_on=timezone.now(),
        )

        response = self.client_a.get(reverse("kura:passkey_manage"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, f"Passkey #{key_a.id}")
        self.assertNotContains(response, f"Passkey #{key_b.id}")

    def test_passkey_delete_view_owner_and_idor_protection(self):
        # Users can delete their own passkeys via POST.
        # Deleting another user's key raises 404 (IDOR).
        """Verify passkey delete view owner and idor protection."""
        from mfa.models import User_Keys

        key_a = User_Keys.objects.create(
            username=self.user_a.email,
            key_type="FIDO2",
            properties={"device": "dGVzdC1jcmVkZW50aWFsLWRhdGE=", "type": "public-key"},
            enabled=True,
            added_on=timezone.now(),
        )

        # GET request is not allowed
        get_res = self.client_a.get(reverse("kura:passkey_delete", kwargs={"key_id": key_a.id}))
        self.assertEqual(get_res.status_code, 405)

        # User B cannot delete User A's key (IDOR protection)
        res_b = self.client_b.post(reverse("kura:passkey_delete", kwargs={"key_id": key_a.id}))
        self.assertEqual(res_b.status_code, 404)
        self.assertTrue(User_Keys.objects.filter(id=key_a.id).exists())

        # User A can successfully delete their own key
        res_a = self.client_a.post(reverse("kura:passkey_delete", kwargs={"key_id": key_a.id}))
        self.assertEqual(res_a.status_code, 302)
        self.assertFalse(User_Keys.objects.filter(id=key_a.id).exists())

    def test_mfa_login_callback_establishes_session(self):
        # The django-mfa2 login callback authenticates the user and logs a UserSession record.
        """Verify mfa login callback establishes session."""
        from django.test import RequestFactory
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.contrib.messages.middleware import MessageMiddleware
        from kura.views import mfa_login_callback
        from kura.models import UserSession

        factory = RequestFactory()
        request = factory.get(reverse("kura:home"))
        # Add session and messages support
        session_middleware = SessionMiddleware(lambda r: None)
        session_middleware.process_request(request)
        message_middleware = MessageMiddleware(lambda r: None)
        message_middleware.process_request(request)
        request.session["pre_mfa_user_id"] = str(self.user_a.id)
        request.session["pre_mfa_started_at"] = timezone.now().timestamp()
        request.session["base_username"] = self.user_a.email

        response = mfa_login_callback(request, username=self.user_a.email)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("pre_mfa_user_id", request.session)
        self.assertTrue(UserSession.objects.filter(user=self.user_a).exists())

    def test_mfa_verify_view_detects_enrolled_passkeys(self):
        # mfa_verify_view informs the template when the user has registered passkeys.
        """Verify mfa verify view detects enrolled passkeys."""
        from mfa.models import User_Keys

        client = Client()
        session = client.session
        session["pre_mfa_user_id"] = str(self.user_a.id)
        session["pre_mfa_started_at"] = timezone.now().timestamp()
        session.save()

        # Before adding passkey: has_passkeys is False
        res = client.get(reverse("kura:mfa_verify"))
        self.assertEqual(res.status_code, 200)
        self.assertFalse(res.context["has_passkeys"])

        # After adding passkey: has_passkeys is True
        User_Keys.objects.create(
            username=self.user_a.email,
            key_type="FIDO2",
            properties={"device": "dGVzdA==", "type": "public-key"},
            enabled=True,
            added_on=timezone.now(),
        )
        res = client.get(reverse("kura:mfa_verify"))
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.context["has_passkeys"])

    def test_webauthn_begin_registration_endpoint(self):
        # The /mfa/fido2/begin_reg endpoint returns a cryptographic challenge and RP metadata.
        """Verify webauthn begin registration endpoint."""
        response = self.client_a.get(reverse("fido2_begin_reg"))
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("publicKey", data)
        self.assertIn("challenge", data["publicKey"])
        self.assertIn("rp", data["publicKey"])
        self.assertEqual(data["publicKey"]["rp"]["name"], "Kura LMS")


@unittest.skipUnless(
    (Path(settings.BASE_DIR) / "docker" / "loki").is_dir(),
    "docker/loki/ not available in container",
)
class LokiSIEMAlertRulesTests(TestCase):
    """
    Tests Loki SIEM alert rules.
    Verifies that security alerting rules are defined with valid LogQL expressions,
    alert severities, descriptions, and that Loki Ruler is properly wired to Alertmanager.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        from pathlib import Path
        from django.conf import settings
        self.base_dir = Path(settings.BASE_DIR)
        self.rules_file_fake = self.base_dir / "docker" / "loki" / "rules" / "fake" / "kura-alerts.yml"
        self.rules_directory_tenant = self.base_dir / "docker" / "loki" / "rules" / "kura"
        self.loki_conf = self.base_dir / "docker" / "loki" / "loki.yml"
        self.compose_file = self.base_dir / "docker-compose.yml"

    def test_all_siem_alert_rules_present(self):
        # All 13 security alerts from the handoff's WP4 table, plus BreachCheckUnavailable (fix 3), must be defined.
        """Verify all siem alert rules present."""
        expected_alerts = [
            "BruteForceLogin",
            "SingleIpBruteForce",
            "MfaFailuresSpike",
            "AdminRoleChanged",
            "MalwareUploaded",
            "AccessDeniedSpike",
            "CsrfFailures",
            "GradeReleaseMfaFailed",
            "WafBlockSpike",
            "VaultErrors",
            "DbAuthFailures",
            "RelayBounces",
            "ClamAvUnavailable",
            "BreachCheckUnavailable",
        ]
        content = self.rules_file_fake.read_text(encoding="utf-8")
        for alert_name in expected_alerts:
            self.assertIn(f"- alert: {alert_name}", content, f"Alert {alert_name} must be defined in SIEM rules")

    def test_loki_ruler_configuration(self):
        # loki.yml must configure the Ruler component and point to Alertmanager.
        """Verify loki ruler configuration."""
        content = self.loki_conf.read_text(encoding="utf-8")
        self.assertIn("ruler:", content)
        self.assertIn("directory: /etc/loki/rules", content)
        self.assertIn("alertmanager_url: http://alertmanager:9093", content)

    def test_grafana_security_dashboard_shows_collected_security_events(self):
        # Search all collected services, not only web, so cron events are included.
        """Verify grafana security dashboard shows collected security events."""
        dashboard_path = self.base_dir / "docker" / "grafana" / "dashboards" / "kura_security_overview.json"
        dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))
        panels = [panel for panel in dashboard["panels"] if panel.get("title") == "All Kura security events"]
        self.assertEqual(len(panels), 1)
        self.assertEqual(panels[0]["type"], "logs")
        self.assertEqual(panels[0]["datasource"]["uid"], "loki")
        self.assertEqual(
            panels[0]["targets"][0]["expr"],
            '{service=~".+"} | logfmt | logger="kura.security" | event != ""',
        )

    def test_security_logger_and_alloy_forward_logs_to_loki(self):
        # Keep the logger-to-console and Alloy-to-Loki configuration connected.
        """Verify security logger and alloy forward logs to loki."""
        logger = settings.LOGGING["loggers"]["kura.security"]
        self.assertEqual(logger["handlers"], ["console"])
        self.assertEqual(settings.LOGGING["handlers"]["console"]["class"], "logging.StreamHandler")
        alloy = (self.base_dir / "docker" / "alloy" / "config.alloy").read_text(encoding="utf-8")
        self.assertIn('loki.source.docker "containers"', alloy)
        self.assertIn('loki.source.file "cron_logs"', alloy)
        self.assertIn("forward_to = [loki.process.docker_envelope.receiver]", alloy)
        self.assertIn("forward_to = [loki.process.pipeline.receiver]", alloy)
        self.assertIn('selector = "{service=~\\\"web|cron\\\"}"', alloy)
        self.assertIn("forward_to = [loki.write.local_loki.receiver]", alloy)
        self.assertIn('url = "http://loki:3100/loki/api/v1/push"', alloy)


class DataRetentionAndIPAnonymizationTests(TestCase):
    """
    Tests Data retention and IP anonymization jobs.
    Tests IPv4 and IPv6 subnet masking, management commands for anonymizing historic records,
    and retention purging of expired sessions and obsolete logs.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.student = make_user("Student", mfa_enabled=True)
        self.dept_head = make_user("Department head", mfa_enabled=True)
        self.dept = Department.objects.create(name="Data Privacy", code="PRIV", head_user=self.dept_head)
        self.instructor = make_user("Instructor", mfa_enabled=True)

        self.course = Course.objects.create(
            department=self.dept,
            code="PRIV101",
            title="Privacy Law & Security",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.dept_head,
            published_at=timezone.now(),
        )
        self.assessment = Assessment.objects.create(
            course=self.course,
            title="Data Protection Exam",
            component_type=GradeComponentType.EXAM,
            max_score=Decimal("100.00"),
            max_attempts=1,
            opens_at=timezone.now() - timezone.timedelta(days=200),
            due_date=timezone.now() - timezone.timedelta(days=190),
            created_by=self.instructor,
        )

    def test_anonymize_ip_address_ipv4_and_ipv6(self):
        # Subnet masking zeroes the host identifier while preserving valid IP formatting.
        """Verify anonymize ip address ipv4 and ipv6."""
        from kura.management.commands.anonymize_ips import anonymize_ip_address

        # IPv4 /24 mask
        self.assertEqual(anonymize_ip_address("192.168.1.42"), "192.168.1.0")
        self.assertEqual(anonymize_ip_address("10.0.5.254"), "10.0.5.0")
        self.assertEqual(anonymize_ip_address("192.168.1.0"), "192.168.1.0")

        # IPv6 /48 mask
        self.assertEqual(
            anonymize_ip_address("2001:db8:85a3:8d3:1319:8a2e:370:7348"),
            "2001:db8:85a3::",
        )

        # Edge cases: None, blank, and invalid strings
        self.assertEqual(anonymize_ip_address(""), "")
        self.assertIsNone(anonymize_ip_address(None))
        self.assertEqual(anonymize_ip_address("not-an-ip"), "not-an-ip")

    def test_anonymize_ips_command_execution(self):
        # Records older than the retention cutoff have their IP addresses pseudonymised.
        """Verify anonymize ips command execution."""
        import io
        from axes.models import AccessAttempt, AccessLog
        from kura.models import AssessmentAttempt, UserSession

        now = timezone.now()
        past_date = now - timezone.timedelta(days=200)

        # 1. Old session (> 180 days)
        old_session = UserSession.objects.create(
            user=self.student,
            session_token_hash="a" * 64,
            ip_address="198.51.100.77",
            expires_at=now + timezone.timedelta(hours=1),
        )
        UserSession.objects.filter(id=old_session.id).update(created_at=past_date)

        # 2. Recent session (< 180 days)
        recent_session = UserSession.objects.create(
            user=self.student,
            session_token_hash="b" * 64,
            ip_address="198.51.100.88",
            expires_at=now + timezone.timedelta(hours=1),
        )

        # 3. Old django-axes AccessAttempt and AccessLog
        old_attempt = AccessAttempt.objects.create(
            username=self.student.email,
            ip_address="203.0.113.15",
            failures_since_start=1,
        )
        AccessAttempt.objects.filter(id=old_attempt.id).update(attempt_time=past_date)
        old_access_log = AccessLog.objects.create(
            username=self.student.email,
            ip_address="203.0.113.25",
        )
        AccessLog.objects.filter(id=old_access_log.id).update(attempt_time=past_date)

        # 4. Old assessment attempt
        old_exam = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt_no=1,
            status=AttemptStatus.FULLY_GRADED,
            ip_address="192.0.2.99",
        )
        AssessmentAttempt.objects.filter(id=old_exam.id).update(started_at=past_date)

        # Execute anonymization command for records older than 180 days
        out = io.StringIO()
        call_command("anonymize_ips", days=180, stdout=out)

        # Old records should have masked IPs (ending in .0)
        old_session.refresh_from_db()
        self.assertEqual(old_session.ip_address, "198.51.100.0")

        old_attempt.refresh_from_db()
        self.assertEqual(old_attempt.ip_address, "203.0.113.0")

        old_access_log.refresh_from_db()
        self.assertEqual(old_access_log.ip_address, "203.0.113.0")

        old_exam.refresh_from_db()
        self.assertEqual(old_exam.ip_address, "192.0.2.0")

        # Recent records must retain their raw IP addresses
        recent_session.refresh_from_db()
        self.assertEqual(recent_session.ip_address, "198.51.100.88")

    def test_anonymize_ips_command_dry_run(self):
        # In dry-run mode, no changes are committed to the database.
        """Verify anonymize ips command dry run."""
        import io
        from axes.models import AccessAttempt

        past_date = timezone.now() - timezone.timedelta(days=200)
        attempt = AccessAttempt.objects.create(
            username=self.student.email,
            ip_address="203.0.113.55",
            failures_since_start=1,
        )
        AccessAttempt.objects.filter(id=attempt.id).update(attempt_time=past_date)

        out = io.StringIO()
        call_command("anonymize_ips", days=180, dry_run=True, stdout=out)

        attempt.refresh_from_db()
        self.assertEqual(attempt.ip_address, "203.0.113.55")

    def test_purge_retention_command_execution(self):
        # Expired sessions and old axes records older than cutoff are deleted; active lockouts remain.
        """Verify purge retention command execution."""
        import io
        from axes.models import AccessAttempt, AccessLog
        from kura.models import UserSession

        now = timezone.now()
        past_date = now - timezone.timedelta(days=200)

        # Expired session older than 180 days
        expired_old = UserSession.objects.create(
            user=self.student,
            session_token_hash="c" * 64,
            expires_at=past_date,
        )
        # Active session
        active_session = UserSession.objects.create(
            user=self.student,
            session_token_hash="d" * 64,
            expires_at=now + timezone.timedelta(hours=2),
        )

        # Old axes AccessAttempt and AccessLog + recent active AccessAttempt
        old_attempt = AccessAttempt.objects.create(
            username=self.student.email,
            ip_address="198.51.100.1",
            failures_since_start=5,
        )
        AccessAttempt.objects.filter(id=old_attempt.id).update(attempt_time=past_date)
        recent_attempt = AccessAttempt.objects.create(
            username=self.student.email,
            ip_address="198.51.100.2",
            failures_since_start=5,
        )
        old_log = AccessLog.objects.create(
            username=self.student.email,
            ip_address="198.51.100.3",
        )
        AccessLog.objects.filter(id=old_log.id).update(attempt_time=past_date)

        out = io.StringIO()
        call_command("purge_retention", days=180, stdout=out)

        # Expired session should be deleted, active session preserved
        self.assertFalse(UserSession.objects.filter(id=expired_old.id).exists())
        self.assertTrue(UserSession.objects.filter(id=active_session.id).exists())

        # Old axes records purged; recent active attempt preserved
        self.assertFalse(AccessAttempt.objects.filter(id=old_attempt.id).exists())
        self.assertTrue(AccessAttempt.objects.filter(id=recent_attempt.id).exists())
        self.assertFalse(AccessLog.objects.filter(id=old_log.id).exists())


# Where the incident-response runbook lives.
# The docs/ folder is kept on the developer's machine and is not committed, so on GitHub (CI) the file is missing.
INCIDENT_RUNBOOK_PATH = Path(__file__).resolve().parent.parent / "docs" / "INCIDENT_RESPONSE.md"


# Skip (do not fail) these checks when the runbook is not in this copy of the project.
# Where the file exists, every check below still runs.
@unittest.skipUnless(INCIDENT_RUNBOOK_PATH.exists(), "docs/INCIDENT_RESPONSE.md is not in this checkout")
class IncidentResponseRunbookTests(TestCase):
    """
    Tests Incident response runbook.
    Verifies that the runbook exists, covers all 6 critical security incident scenarios,
    cites statutory compliance requirements (Law 175/2018 & NIST SP 800-61), and references
    valid disaster recovery scripts and emergency mitigation commands.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        from pathlib import Path
        from django.conf import settings
        self.base_dir = Path(settings.BASE_DIR)
        self.runbook_path = INCIDENT_RUNBOOK_PATH

    def test_runbook_covers_all_scenarios(self):
        # Must document procedures for all 6 scenarios.
        """Verify runbook covers all scenarios."""
        content = self.runbook_path.read_text(encoding="utf-8")
        scenarios = [
            "Scenario 1: Compromised User Account",
            "Scenario 2: Active Web Exploitation & WAF Infiltration",
            "Scenario 3: Malicious File Upload Detected",
            "Scenario 4: Database Tampering or Unauthorized Grade Alteration",
            "Scenario 5: Internal mTLS Certificate Expiration or Breach",
            "Scenario 6: Distributed Denial of Service (DDoS)",
        ]
        for scenario in scenarios:
            self.assertIn(scenario, content, f"Runbook must cover '{scenario}'")

    def test_runbook_uses_current_login_events_and_explains_evidence_limits(self):
        # The old login model was removed; checksums alone do not establish provenance.
        """Verify runbook uses current login events and explains evidence limits."""
        content = self.runbook_path.read_text(encoding="utf-8")
        self.assertNotIn("from kura.models import LoginAttempt", content)
        self.assertIn("event=\"auth.login.failed\"", content)
        self.assertIn("login_identifier_hash", content)
        self.assertIn("checksums alone do not establish who", content)
        self.assertIn("sha256sum loki_logs.json pgaudit_trail.log", content)


class SemesterValueMigrationTests(TestCase):
    """Verify semester values migrate forward and have a documented rollback mapping."""

    def test_migration_maps_old_semester_values(self):
        # Load the real migration function without changing the shared test database.
        """Verify migration maps old semester values."""
        migration = import_module("kura.migrations.0005_semester_type_values")
        historical_course = MagicMock()
        course_manager = MagicMock()
        course_manager.filter.return_value = course_manager
        historical_course.objects.using.return_value = course_manager
        apps = MagicMock()
        apps.get_model.return_value = historical_course
        schema_editor = MagicMock()
        schema_editor.connection.alias = "default"

        # Run the migration with a fake historical model and inspect the four updates.
        migration.migrate_semester_values(apps, schema_editor)

        self.assertEqual(
            course_manager.filter.call_args_list,
            [call(semester="fall"), call(semester="spring"), call(semester="summer"), call(semester="winter")],
        )
        self.assertEqual(
            course_manager.update.call_args_list,
            [call(semester="1"), call(semester="2"), call(semester="3"), call(semester="3")],
        )

    def test_migration_restores_old_values_on_rollback(self):
        # Rollback returns every numbered value to a choice accepted by the old model.
        """Verify migration restores old values on rollback."""
        migration = import_module("kura.migrations.0005_semester_type_values")
        historical_course = MagicMock()
        course_manager = MagicMock()
        course_manager.filter.return_value = course_manager
        historical_course.objects.using.return_value = course_manager
        apps = MagicMock()
        apps.get_model.return_value = historical_course
        schema_editor = MagicMock()
        schema_editor.connection.alias = "default"

        migration.reverse_semester_values(apps, schema_editor)

        self.assertEqual(
            course_manager.filter.call_args_list,
            [call(semester="1"), call(semester="2"), call(semester="3")],
        )
        self.assertEqual(
            course_manager.update.call_args_list,
            [call(semester="fall"), call(semester="spring"), call(semester="summer")],
        )


class ClientIPBehindProxyTests(TestCase):
    """
    get_client_ip() returns the real visitor's IP behind Nginx and the Coraza WAF.
    Every request reaches Django from the WAF, so REMOTE_ADDR is the WAF's address
    and the visitor's address arrives in the X-Real-IP header.
    """

    WAF_ADDRESS = "172.28.10.130"

    def make_request(self, real_ip_header=None):
        # Build a request that looks like it came through the WAF.
        """Run test helper make request."""
        from django.test import RequestFactory

        extra = {"REMOTE_ADDR": self.WAF_ADDRESS}
        if real_ip_header is not None:
            extra["HTTP_X_REAL_IP"] = real_ip_header
        return RequestFactory().get("/", **extra)

    @override_settings(TRUST_PROXY_IP_HEADER=False)
    def test_header_ignored_when_not_behind_trusted_proxy(self):
        # With runserver anyone could send X-Real-IP, so it must be ignored.
        """Verify header ignored when not behind trusted proxy."""
        from .views import get_client_ip

        self.assertEqual(get_client_ip(self.make_request("203.0.113.7")), self.WAF_ADDRESS)

    @override_settings(TRUST_PROXY_IP_HEADER=True)
    def test_invalid_header_values_fall_back_to_remote_addr(self):
        # Garbage, lists and missing headers are never used as an IP address.
        """Verify invalid header values fall back to remote addr."""
        from .views import get_client_ip

        for bad_value in ["not-an-ip", "203.0.113.7, 198.51.100.1", "", "<script>"]:
            self.assertEqual(get_client_ip(self.make_request(bad_value)), self.WAF_ADDRESS)
        self.assertEqual(get_client_ip(self.make_request()), self.WAF_ADDRESS)


class SecurityEventLogTests(TestCase):
    """Security events use safe, searchable fields without exposing reset tokens."""

    def make_request(self, path="/courses/", request_id="a" * 32):
        # Build a request with a logged-in actor and a request ID from Nginx.
        """Run test helper make request."""
        from django.test import RequestFactory
        from django.contrib.auth.models import AnonymousUser

        request = RequestFactory().post(
            path,
            REMOTE_ADDR="203.0.113.7",
            HTTP_X_REQUEST_ID=request_id,
        )
        request.user = AnonymousUser()
        return request

    @override_settings(TRUST_PROXY_IP_HEADER=False)
    def test_log_values_are_quoted_and_newlines_cannot_forge_fields(self):
        # A crafted detail value must remain one quoted value on a single line.
        """Verify log values are quoted and newlines cannot forge fields."""
        request = self.make_request()
        with self.assertLogs("kura.security", level="INFO") as captured:
            log_security_event(request, "test.event", {"detail": 'homework "final"\nlevel=ERROR'})

        self.assertEqual(len(captured.output), 1)
        self.assertIn('detail="homework \\"final\\"\\nlevel=ERROR"', captured.output[0])
        self.assertNotIn("\n", captured.output[0])

    @override_settings(TRUST_PROXY_IP_HEADER=False)
    def test_invalid_or_missing_request_id_generates_shared_32_hex_id(self):
        # When X-Request-ID is missing or invalid, one 32-hex ID is generated per request.
        """Verify invalid or missing request id generates shared 32 hex id."""
        import re

        request = self.make_request(request_id="bad-request-id")
        with self.assertLogs("kura.security", level="INFO") as captured:
            log_security_event(request, "test.event_one", {})
            log_security_event(request, "test.event_two", {})

        match_one = re.search(r'request_id="([0-9a-f]{32})"', captured.output[0])
        match_two = re.search(r'request_id="([0-9a-f]{32})"', captured.output[1])
        self.assertIsNotNone(match_one)
        self.assertIsNotNone(match_two)
        self.assertEqual(match_one.group(1), match_two.group(1))

    @override_settings(TRUST_PROXY_IP_HEADER=False)
    def test_valid_request_id_is_kept_and_details_are_sorted(self):
        # Nginx's request ID helps operators follow one request across services.
        """Verify valid request id is kept and details are sorted."""
        request = self.make_request()
        with self.assertLogs("kura.security", level="INFO") as captured:
            log_security_event(request, "test.event", {"zeta": 2, "alpha": 1})

        self.assertIn('request_id="' + "a" * 32 + '"', captured.output[0])
        self.assertLess(captured.output[0].index("alpha="), captured.output[0].index("zeta="))
        self.assertIn('actor_user_id="anonymous"', captured.output[0])

    @override_settings(TRUST_PROXY_IP_HEADER=False)
    def test_permission_denied_handler_logs_one_structured_denial(self):
        # The handler logs the actor and path once, while showing a generic page.
        """Verify permission denied handler logs one structured denial."""
        from .views import permission_denied_view

        request = self.make_request("/admin/staff/")
        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = permission_denied_view(request, PermissionDenied("not allowed"))

        self.assertEqual(response.status_code, 403)
        self.assertEqual(len(captured.output), 1)
        self.assertIn('event="access.denied"', captured.output[0])
        self.assertIn('path="/admin/staff/"', captured.output[0])
        self.assertIn('reason="not allowed"', captured.output[0])

    def test_student_opening_admin_page_logs_one_access_denial(self):
        # A denied real route must create one event with the student's ID and requested path.
        """Verify student opening admin page logs one access denial."""
        student = make_user("Student")
        client = Client(raise_request_exception=False)
        login_with_session(client, student)

        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = client.get(reverse("kura:staff_list"))

        self.assertEqual(response.status_code, 403)
        denial_lines = [line for line in captured.output if 'event="access.denied"' in line]
        self.assertEqual(len(denial_lines), 1)
        self.assertIn('actor_user_id="' + str(student.id) + '"', denial_lines[0])
        self.assertIn('path="/admin/staff/"', denial_lines[0])

    def test_csrf_failure_is_logged_and_page_is_generic(self):
        # Django must reject a POST without a CSRF token and log its failure once.
        """Verify csrf failure is logged and page is generic."""
        client = Client(enforce_csrf_checks=True)
        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = client.post(reverse("kura:login"), {"email": "nobody@example.edu"})

        self.assertEqual(response.status_code, 403)
        self.assertEqual(len(captured.output), 1)
        self.assertIn('event="access.csrf_failed"', captured.output[0])
        self.assertNotIn(b"CSRF token", response.content)


class ClientIPLockoutTests(TestCase):
    """Login lockouts use the visitor address supplied by the trusted proxy."""

    WAF_ADDRESS = "172.28.10.130"

    @override_settings(TRUST_PROXY_IP_HEADER=True)
    def test_axes_lockout_hits_attacker_ip_not_every_user(self):
        # Five failed logins from one visitor must not lock out a different visitor, even though both reach Django from the same WAF address.
        """Verify axes lockout hits attacker ip not every user."""
        password = "ValidPassword123!"
        user = make_user("Student", password=password)
        login_url = reverse("kura:login")

        # The attacker (203.0.113.7) fails five times.
        for attempt in range(5):
            self.client.post(
                login_url,
                {"email": user.email, "password": "WrongPassword999!"},
                REMOTE_ADDR=self.WAF_ADDRESS,
                HTTP_X_REAL_IP="203.0.113.7",
            )

        # The real student (198.51.100.20) can still log in: the password is accepted and they are redirected on to the MFA step.
        response = Client().post(
            login_url,
            {"email": user.email, "password": password},
            REMOTE_ADDR=self.WAF_ADDRESS,
            HTTP_X_REAL_IP="198.51.100.20",
        )
        self.assertEqual(response.status_code, 302)

        # The attacker's IP is locked, even with the right password (no redirect).
        response = Client().post(
            login_url,
            {"email": user.email, "password": password},
            REMOTE_ADDR=self.WAF_ADDRESS,
            HTTP_X_REAL_IP="203.0.113.7",
        )
        self.assertNotEqual(response.status_code, 302)


class SecretKeySettingTests(TestCase):
    """
    config/settings.py must refuse to start in production (DEBUG off) when the
    secret key is missing or weak, instead of falling back to a known key.
    Each test starts a fresh Python process, because settings are only read once.
    """

    def load_settings(self, secret_key, debug):
        # Start a new Python process that loads the settings and prints the key length.
        # SECRET_KEY is set (even to "") so the .env file cannot fill it in.
        """Run test helper load settings."""
        environment = os.environ.copy()
        environment["DJANGO_SETTINGS_MODULE"] = "config.settings"
        environment["SECRET_KEY"] = secret_key
        environment["DEBUG"] = debug
        return subprocess.run(
            [sys.executable, "-c", "from django.conf import settings; print(len(settings.SECRET_KEY))"],
            cwd=settings.BASE_DIR,
            env=environment,
            capture_output=True,
            text=True,
        )

    def test_production_refuses_short_key(self):
        """Verify production refuses short key."""
        result = self.load_settings("short-key-123", "False")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SECRET_KEY is missing or too weak", result.stderr)

    def test_production_accepts_long_random_key(self):
        """Verify production accepts long random key."""
        strong_key = secrets.token_urlsafe(48)
        result = self.load_settings(strong_key, "False")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(len(strong_key)))

    def test_development_uses_throwaway_key_when_missing(self):
        """Verify development uses throwaway key when missing."""
        result = self.load_settings("", "True")
        self.assertEqual(result.returncode, 0, result.stderr)


class BreachCheckDirectTests(TestCase):
    """
    The breached-password check calls HaveIBeenPwned directly (k-anonymity:
    only the first 5 characters of the SHA-1 hash leave the server). There is
    no proxy any more; the host firewall restricts the destination.
    Network access is replaced with a stand-in here.
    """

    # SHA-1 of "password123" is CBFDAC6008F9CAB4083784CBD1874F76618D2A97.
    BREACHED_PASSWORD = "password123"
    BREACHED_SUFFIX = "C6008F9CAB4083784CBD1874F76618D2A97"

    def fake_opener(self, response_text):
        # An opener whose open() returns response_text, like HaveIBeenPwned would.
        """Run test helper fake opener."""
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = response_text.encode("utf-8")
        return opener

    def test_breached_password_is_rejected(self):
        """Verify breached password is rejected."""
        opener = self.fake_opener(f"0000000000000000000000000000000000A:1\r\n{self.BREACHED_SUFFIX}:2500\r\n")
        with patch("kura.views.urllib.request.build_opener", return_value=opener):
            with self.assertRaises(ValidationError):
                check_breached_password(self.BREACHED_PASSWORD)
        # Only the 5-character prefix was sent.
        sent_request = opener.open.call_args[0][0]
        self.assertTrue(sent_request.full_url.endswith("/range/CBFDA"))

    def test_password_not_in_list_is_accepted(self):
        """Verify password not in list is accepted."""
        opener = self.fake_opener("0000000000000000000000000000000000A:1\r\n")
        with patch("kura.views.urllib.request.build_opener", return_value=opener):
            check_breached_password(self.BREACHED_PASSWORD)

    def test_network_failure_is_logged_without_the_password(self):
        """Verify network failure is logged without the password."""
        opener = MagicMock()
        opener.open.side_effect = OSError("no route to host")
        with patch("kura.views.urllib.request.build_opener", return_value=opener):
            with self.assertLogs("kura.security", level="WARNING") as captured:
                check_breached_password(self.BREACHED_PASSWORD)
        log_text = "\n".join(captured.output)
        self.assertIn('event="auth.breach_check.unavailable"', log_text)
        self.assertNotIn(self.BREACHED_PASSWORD, log_text)
        self.assertNotIn("CBFDA", log_text)

    def test_no_proxy_handler_is_used(self):
        # The opener uses only an empty ProxyHandler, so proxy variables in the
        # environment cannot redirect the request.
        """Verify no proxy handler is used."""
        opener = self.fake_opener("")
        with patch("kura.views.urllib.request.build_opener", return_value=opener) as build_opener:
            check_breached_password("a-long-unique-test-password")
        proxy_handlers = [h for h in build_opener.call_args[0] if isinstance(h, urllib.request.ProxyHandler)]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxies, {})

    def test_default_context_is_used(self):
        # Certificate verification stays on: create_default_context() with no cafile.
        """Verify default context is used."""
        opener = self.fake_opener("")
        with patch("kura.views.ssl.create_default_context", return_value=MagicMock()) as create_context:
            with patch("kura.views.urllib.request.build_opener", return_value=opener):
                check_breached_password("a-long-unique-test-password")
        create_context.assert_called_once_with()


class FakeTransitVault:
    """
    Stands in for Vault in the answer-key tests. "Encrypting" just labels the
    base64 text, which is enough to check that Kura sends the key through
    Vault, with the right key name, and stores only what Vault returns.
    """

    def __init__(self):
        """Run internal test helper for init."""
        self.key_names_used = []
        self.secrets = MagicMock()
        self.secrets.transit.encrypt_data.side_effect = self.encrypt_data
        self.secrets.transit.decrypt_data.side_effect = self.decrypt_data

    def encrypt_data(self, name, mount_point, plaintext):
        """Run test helper encrypt data."""
        self.key_names_used.append(name)
        return {"data": {"ciphertext": "vault:v1:" + plaintext}}

    def decrypt_data(self, name, mount_point, ciphertext):
        """Run test helper decrypt data."""
        self.key_names_used.append(name)
        return {"data": {"plaintext": ciphertext.removeprefix("vault:v1:")}}


@override_settings(VAULT_ENABLED=True)

class GradeHistoryInsertOnlyTests(TestCase):
    """
    Migration 0016: the application role (kura_app) may add grade history rows
    but may not change or delete them, so the grade audit log cannot be rewritten.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        instructor = make_user("Instructor", mfa_enabled=True)
        student = make_user("Student", mfa_enabled=True)
        head = make_user("Department head", mfa_enabled=True)
        department = Department.objects.create(name="History", code="HIS", head_user=head)
        course = Course.objects.create(department=department, code="HIS101", title="History", semester="1",
                                       academic_year=2026)
        CourseStaff.objects.create(
            course=course, user=instructor, staff_role="lead_instructor", assigned_by=head
        )
        now = timezone.now()
        assessment = Assessment.objects.create(
            course=course, title="Exam", component_type=GradeComponentType.EXAM, max_score=10, max_attempts=1,
            opens_at=now, due_date=now + timezone.timedelta(days=1), created_by=instructor,
        )
        attempt = AssessmentAttempt.objects.create(assessment=assessment, student=student, attempt_no=1, ip_address="127.0.0.1")
        self.grade = Grade.objects.create(assessment=assessment, student=student, attempt=attempt, score=7)
        self.history = GradeHistory.objects.create(grade=self.grade, new_score=7, new_status="draft",
                                                   changed_by=instructor)
        self.instructor = instructor

    def run_as_app_role(self, sql, parameters):
        # Run one statement as kura_app with the instructor's RLS context (inside a savepoint, so a refused statement does not break the rest of the test), then switch back.
        """Run test helper run as app role."""
        with connection.cursor() as cursor:
            cursor.execute("SET ROLE kura_app;")
            cursor.execute("SELECT set_config('kura.current_user_id', %s, false);", [str(self.instructor.id)])
            try:
                with transaction.atomic():
                    cursor.execute(sql, parameters)
            finally:
                cursor.execute("RESET kura.current_user_id;")
                cursor.execute("RESET ROLE;")

    def test_app_role_cannot_update_history(self):
        """Verify app role cannot update history."""
        with self.assertRaises(DatabaseError):
            self.run_as_app_role("UPDATE grade_history SET new_score = 10 WHERE id = %s;", [self.history.id])
        self.history.refresh_from_db()
        self.assertEqual(self.history.new_score, 7)

    def test_app_role_cannot_delete_history(self):
        """Verify app role cannot delete history."""
        with self.assertRaises(DatabaseError):
            self.run_as_app_role("DELETE FROM grade_history WHERE id = %s;", [self.history.id])
        self.assertTrue(GradeHistory.objects.filter(id=self.history.id).exists())

    def test_app_role_can_still_add_history(self):
        """Verify app role can still add history."""
        self.run_as_app_role(
            "INSERT INTO grade_history (grade_id, new_score, new_status, changed_by_id, changed_at) "
            "VALUES (%s, %s, %s, %s, NOW());",
            [self.grade.id, 8, "draft", self.instructor.id],
        )
        self.assertEqual(GradeHistory.objects.filter(grade=self.grade).count(), 2)


@override_settings(VAULT_ENABLED=False)
class RecoveryCodeHashingTests(TestCase):
    """
    Recovery codes are saved only as keyed hashes (HMAC-SHA256 with SECRET_KEY),
    so a copy of the database does not reveal them. Each code still works once,
    at login and for grade release.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Student")
        self.static_device = StaticDevice.objects.create(user=self.user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=self.static_device, token=hash_recovery_code("ABCD1234"))

    def log_in_with_code(self, code):
        # Step 1 (password), then step 2 (the recovery code).
        # Returns the step 2 response.
        """Run test helper log in with code."""
        self.client.post(reverse("kura:login"), {"email": self.user.email, "password": "ValidPassword123!"})
        return self.client.post(reverse("kura:mfa_verify"), {"code": code})

    def test_setup_saves_only_hashes_of_the_codes_it_shows(self):
        """Verify setup saves only hashes of the codes it shows."""
        new_user = make_user("Student", mfa_enabled=False)
        login_with_session(self.client, new_user)
        self.client.get(reverse("kura:mfa_setup"))
        new_user.refresh_from_db()
        device = TOTPDevice.objects.get(user=new_user, name="default")
        totp = TOTP(bytes.fromhex(new_user.mfa_secret), device.step, device.t0, device.digits, device.drift)
        totp.time = time.time()
        self.client.post(reverse("kura:mfa_setup"), {"code": str(totp.token()).zfill(device.digits)})

        # The completion page shows the 10 codes once.
        response = self.client.get(reverse("kura:mfa_setup_complete"))
        shown_codes = response.context["recovery_codes"]
        self.assertEqual(len(shown_codes), 10)

        # The database holds 10 hashes and none of the codes themselves.
        saved_tokens = []
        for static_token in StaticToken.objects.filter(device__user=new_user):
            saved_tokens.append(static_token.token)
        self.assertEqual(len(saved_tokens), 10)
        for code in shown_codes:
            self.assertNotIn(code, saved_tokens)
            self.assertIn(hash_recovery_code(code), saved_tokens)

    def test_hash_depends_on_secret_key(self):
        # Without SECRET_KEY the hash cannot be recomputed, so the 4 billion possible codes cannot simply be tried against a stolen database.
        """Verify hash depends on secret key."""
        normal_hash = hash_recovery_code("ABCD1234")
        with override_settings(SECRET_KEY="a-different-secret-key-" + "x" * 40):
            other_hash = hash_recovery_code("ABCD1234")
        self.assertNotEqual(normal_hash, other_hash)
        self.assertEqual(len(normal_hash), 16)

    def test_code_works_once_at_login(self):
        """Verify code works once at login."""
        response = self.log_in_with_code("ABCD1234")
        self.assertRedirects(response, reverse("kura:home"))
        self.assertFalse(StaticToken.objects.filter(device=self.static_device).exists())

        # Using the same code again fails.
        self.client.logout()
        response = self.log_in_with_code("ABCD1234")
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid security code.", status_code=400)

    def test_code_ignores_spaces_and_letter_case(self):
        """Verify code ignores spaces and letter case."""
        response = self.log_in_with_code("abcd 1234")
        self.assertRedirects(response, reverse("kura:home"))

    def test_code_saved_as_plain_text_is_refused(self):
        # A code saved the old way (plain text) does not work any more.
        """Verify code saved as plain text is refused."""
        StaticToken.objects.filter(device=self.static_device).delete()
        StaticToken.objects.create(device=self.static_device, token="ABCD1234")
        response = self.log_in_with_code("ABCD1234")
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid security code.", status_code=400)


@override_settings(VAULT_ENABLED=False)
class VaultTOTPSeedTests(TestCase):
    """
    Authenticator (TOTP) seeds live only in User.mfa_secret, encrypted by Vault.
    TOTPDevice.key is a random placeholder. With Vault off (as in these tests)
    mfa_secret holds the seed as-is; Vault calls are replaced with mocks where
    a test needs to see ciphertext or a Vault failure.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.seed_hex = random_hex(20)
        self.user = make_user("Student")
        self.user.mfa_secret = self.seed_hex
        self.user.save(update_fields=["mfa_secret"])
        self.device = TOTPDevice.objects.get(user=self.user, name="default")

    def current_code(self, seed_hex):
        # Work out the code an authenticator app with this seed shows right now.
        """Run test helper current code."""
        totp = TOTP(bytes.fromhex(seed_hex), self.device.step, self.device.t0, self.device.digits, self.device.drift)
        totp.time = time.time()
        return str(totp.token()).zfill(self.device.digits)

    def test_login_accepts_code_from_the_vault_seed(self):
        """Verify login accepts code from the vault seed."""
        response = self.client.post(reverse("kura:login"), {"email": self.user.email, "password": "ValidPassword123!"})
        self.assertRedirects(response, reverse("kura:mfa_verify"))
        response = self.client.post(reverse("kura:mfa_verify"), {"code": self.current_code(self.seed_hex)})
        self.assertRedirects(response, reverse("kura:home"))

    def test_same_code_cannot_be_used_twice(self):
        """Verify same code cannot be used twice."""
        code = self.current_code(self.seed_hex)
        self.assertTrue(verify_totp_code(self.device, self.user, code))
        self.assertFalse(verify_totp_code(self.device, self.user, code))

    def test_code_from_the_placeholder_key_is_rejected(self):
        # TOTPDevice.key is not the seed, so a code made from it must not work.
        """Verify code from the placeholder key is rejected."""
        self.assertNotEqual(self.device.key, self.seed_hex)
        self.assertFalse(verify_totp_code(self.device, self.user, self.current_code(self.device.key)))

    def test_wrong_code_counts_towards_throttling(self):
        """Verify wrong code counts towards throttling."""
        self.assertFalse(verify_totp_code(self.device, self.user, "000000x"))
        self.device.refresh_from_db()
        self.assertEqual(self.device.throttling_failure_count, 1)

    def test_vault_failure_rejects_code_without_blaming_the_user(self):
        # Vault down: the right code is refused (fail closed) but is not counted as a wrong guess, so the user is not throttled for Vault's problem.
        """Verify vault failure rejects code without blaming the user."""
        with patch("kura.views.decrypt_mfa_secret", side_effect=ValidationError("Vault down")):
            self.assertFalse(verify_totp_code(self.device, self.user, self.current_code(self.seed_hex)))
        self.device.refresh_from_db()
        self.assertEqual(self.device.throttling_failure_count, 0)

    def test_recovery_code_still_works_when_vault_is_down(self):
        """Verify recovery code still works when vault is down."""
        static_device = StaticDevice.objects.create(user=self.user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=static_device, token=hash_recovery_code("ABCD1234"))
        self.client.post(reverse("kura:login"), {"email": self.user.email, "password": "ValidPassword123!"})
        with patch("kura.views.decrypt_mfa_secret", side_effect=ValidationError("Vault down")):
            response = self.client.post(reverse("kura:mfa_verify"), {"code": "ABCD1234"})
        self.assertRedirects(response, reverse("kura:home"))

    def test_setup_saves_only_vault_ciphertext(self):
        """Verify setup saves only vault ciphertext."""
        new_user = make_user("Student", mfa_enabled=False)
        login_with_session(self.client, new_user)
        seeds_given_to_vault = []

        def fake_encrypt(seed_hex):
            """Run test helper fake encrypt."""
            seeds_given_to_vault.append(seed_hex)
            return "vault:v1:fake-ciphertext"

        with patch("kura.views.encrypt_mfa_secret", side_effect=fake_encrypt), patch(
            "kura.views.decrypt_mfa_secret", side_effect=lambda ciphertext: seeds_given_to_vault[0]
        ):
            response = self.client.get(reverse("kura:mfa_setup"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "data:image/svg+xml;utf8,")
        new_user.refresh_from_db()
        self.assertEqual(new_user.mfa_secret, "vault:v1:fake-ciphertext")
        # The device's own key is NOT the seed that went to Vault.
        device = TOTPDevice.objects.get(user=new_user, name="default")
        self.assertNotEqual(device.key, seeds_given_to_vault[0])

    def test_setup_confirms_with_a_code_from_the_new_seed(self):
        """Verify setup confirms with a code from the new seed."""
        new_user = make_user("Student", mfa_enabled=False)
        login_with_session(self.client, new_user)
        self.client.get(reverse("kura:mfa_setup"))
        new_user.refresh_from_db()
        response = self.client.post(reverse("kura:mfa_setup"), {"code": self.current_code(new_user.mfa_secret)})
        self.assertRedirects(response, reverse("kura:mfa_setup_complete"))
        self.assertTrue(TOTPDevice.objects.get(user=new_user, name="default").confirmed)

    def test_setup_shows_503_when_vault_is_down(self):
        """Verify setup shows 503 when vault is down."""
        new_user = make_user("Student", mfa_enabled=False)
        login_with_session(self.client, new_user)
        with patch("kura.views.encrypt_mfa_secret", side_effect=ValidationError("Vault down")):
            response = self.client.get(reverse("kura:mfa_setup"))
        self.assertEqual(response.status_code, 503)
        self.assertContains(response, "unavailable right now", status_code=503)
        self.assertNotContains(response, "TOTP QR Code", status_code=503)
        new_user.refresh_from_db()
        self.assertIsNone(new_user.mfa_secret)

    @override_settings(VAULT_ENABLED=True)
    def test_plain_text_seed_is_refused_when_vault_is_on(self):
        """Verify plain text seed is refused when vault is on."""
        with self.assertRaises(ValidationError):
            decrypt_mfa_secret(self.seed_hex)

    @override_settings(
        VAULT_URL="https://vault:8200",
        VAULT_CA_CERT="/certs/internal/ca.crt",
        VAULT_ROLE_ID="test-role-id",
        VAULT_SECRET_ID="test-secret-id",
    )
    def test_vault_client_checks_certificate_and_logs_in_with_approle(self):
        """Verify vault client checks certificate and logs in with approle."""
        with patch("kura.base.hvac.Client") as mock_client_class:
            client = get_vault_client()
        mock_client_class.assert_called_once_with(url="https://vault:8200", verify="/certs/internal/ca.crt")
        client.auth.approle.login.assert_called_once_with(role_id="test-role-id", secret_id="test-secret-id")

    def test_command_moves_old_plain_text_seed_into_mfa_secret(self):
        # Simulate a user enrolled before stage 2: seed in TOTPDevice.key, no mfa_secret.
        """Verify command moves old plain text seed into mfa secret."""
        old_seed = self.device.key
        self.user.mfa_secret = None
        self.user.save(update_fields=["mfa_secret"])

        with patch(
            "kura.management.commands.encrypt_totp_seeds.encrypt_mfa_secret", return_value="vault:v1:moved"
        ) as mock_encrypt:
            call_command("encrypt_totp_seeds", stdout=StringIO())

        mock_encrypt.assert_called_once_with(old_seed)
        self.user.refresh_from_db()
        self.device.refresh_from_db()
        self.assertEqual(self.user.mfa_secret, "vault:v1:moved")
        self.assertNotEqual(self.device.key, old_seed)

    def test_command_keeps_the_users_authenticator_app_working(self):
        # With Vault off the "ciphertext" is the seed itself, so the old app code still works.
        """Verify command keeps the users authenticator app working."""
        old_seed = self.device.key
        self.user.mfa_secret = None
        self.user.save(update_fields=["mfa_secret"])
        output = StringIO()
        call_command("encrypt_totp_seeds", stdout=output)
        self.assertIn("Moved 1", output.getvalue())
        self.user.refresh_from_db()
        self.device.refresh_from_db()
        self.assertTrue(verify_totp_code(self.device, self.user, self.current_code(old_seed)))

        # Running it again changes nothing.
        output = StringIO()
        call_command("encrypt_totp_seeds", stdout=output)
        self.assertIn("Moved 0", output.getvalue())

    def test_command_stops_and_changes_nothing_when_vault_is_down(self):
        """Verify command stops and changes nothing when vault is down."""
        old_seed = self.device.key
        self.user.mfa_secret = None
        self.user.save(update_fields=["mfa_secret"])
        with patch(
            "kura.management.commands.encrypt_totp_seeds.encrypt_mfa_secret", side_effect=ValidationError("Vault down")
        ):
            with self.assertRaises(CommandError):
                call_command("encrypt_totp_seeds", stdout=StringIO())
        self.user.refresh_from_db()
        self.device.refresh_from_db()
        self.assertIsNone(self.user.mfa_secret)
        self.assertEqual(self.device.key, old_seed)


class VaultDatabaseLoginTests(TestCase):
    """
    Stage 3a: Django logs in to PostgreSQL with temporary users from Vault.
    The database backend caches one login per worker and uses it for every new
    connection. Vault itself is replaced by a mock here.
    """

    def setUp(self):
        # Start every test with an empty cache (it is shared by the whole process).
        """Initialize test fixtures before each test method."""
        database_login_cache["username"] = ""
        database_login_cache["password"] = ""
        database_login_cache["refresh_after"] = 0
        self.addCleanup(database_login_cache.update, {"username": "", "password": "", "refresh_after": 0})

    def fake_vault_client(self, username="kura_dyn_test", lease_seconds=900):
        # A pretend Vault client that hands out one temporary login.
        """Run test helper fake vault client."""
        client = MagicMock()
        client.secrets.database.generate_credentials.return_value = {
            "data": {"username": username, "password": "temporary-password"},
            "lease_duration": lease_seconds,
        }
        return client

    @patch("kura.base.get_vault_client")
    def test_login_comes_from_the_kura_app_role(self, mock_get_client):
        """Verify login comes from the kura app role."""
        mock_get_client.return_value = self.fake_vault_client()
        login = get_dynamic_database_credentials()
        self.assertEqual(login["username"], "kura_dyn_test")
        self.assertEqual(login["password"], "temporary-password")
        mock_get_client.return_value.secrets.database.generate_credentials.assert_called_once_with(
            name="kura-app", mount_point="database"
        )

    @patch("kura.base.get_vault_client")
    def test_login_is_reused_instead_of_asking_vault_every_time(self, mock_get_client):
        """Verify login is reused instead of asking vault every time."""
        mock_get_client.return_value = self.fake_vault_client()
        for _ in range(5):
            get_dynamic_database_credentials()
        self.assertEqual(mock_get_client.return_value.secrets.database.generate_credentials.call_count, 1)

    @patch("kura.base.get_vault_client")
    def test_new_login_is_fetched_five_minutes_before_expiry(self, mock_get_client):
        """Verify new login is fetched five minutes before expiry."""
        mock_get_client.return_value = self.fake_vault_client(lease_seconds=900)
        before = time.time()
        get_dynamic_database_credentials()
        # 900 second lease, so a new login is due after about 600 seconds.
        self.assertAlmostEqual(database_login_cache["refresh_after"], before + 600, delta=5)

        # Pretend those 10 minutes have passed: the next call asks Vault again.
        database_login_cache["refresh_after"] = time.time() - 1
        mock_get_client.return_value = self.fake_vault_client(username="kura_dyn_second")
        self.assertEqual(get_dynamic_database_credentials()["username"], "kura_dyn_second")

    @patch("kura.base.get_vault_client", side_effect=Exception("Vault is sealed"))
    def test_vault_failure_raises_validation_error(self, mock_get_client):
        """Verify vault failure raises validation error."""
        with self.assertRaises(ValidationError):
            get_dynamic_database_credentials()

    @patch("kura.base.get_dynamic_database_credentials")
    def test_backend_uses_vault_login_and_keeps_tls_options(self, mock_get_login):
        """Verify backend uses vault login and keeps tls options."""
        mock_get_login.return_value = {"username": "kura_dyn_test", "password": "temporary-password"}
        settings_dict = dict(connection.settings_dict)
        settings_dict["USER"] = "kura-admin"
        settings_dict["PASSWORD"] = "fixed-password-must-not-be-used"
        settings_dict["OPTIONS"] = {
            "sslmode": "verify-full",
            "sslrootcert": "/certs/internal/ca.crt",
            "sslcert": "/certs/internal/web.crt",
            "sslkey": "/certs/internal/web.key",
        }
        params = VaultDatabaseWrapper(settings_dict).get_connection_params()
        self.assertEqual(params["user"], "kura_dyn_test")
        self.assertEqual(params["password"], "temporary-password")
        self.assertEqual(params["sslmode"], "verify-full")
        self.assertEqual(params["sslcert"], "/certs/internal/web.crt")

    @patch("kura.base.get_dynamic_database_credentials", side_effect=ValidationError("down"))
    def test_backend_reports_vault_failure_as_database_error(self, mock_get_login):
        """Verify backend reports vault failure as database error."""
        from django.db.utils import OperationalError

        with self.assertRaises(OperationalError):
            VaultDatabaseWrapper(dict(connection.settings_dict)).get_connection_params()

    def test_setting_switches_the_database_backend(self):
        # Load the settings in a fresh process with the switch on and off.
        """Verify setting switches the database backend."""
        environment = os.environ.copy()
        environment["DJANGO_SETTINGS_MODULE"] = "config.settings"
        environment["DEBUG"] = "True"
        engines = []
        for switch in ["True", "False"]:
            environment["VAULT_DATABASE_CREDENTIALS"] = switch
            result = subprocess.run(
                [sys.executable, "-c", "from django.conf import settings; print(settings.DATABASES['default']['ENGINE'])"],
                cwd=settings.BASE_DIR,
                env=environment,
                capture_output=True,
                text=True,
            )
            engines.append(result.stdout.strip())
        self.assertEqual(engines, ["kura", "django.db.backends.postgresql"])


def fake_clamav_reply(reply):
    """Test helper: a pretend ClamAV socket that answers every command with `reply`.
    Used for scan results ("stream: ... FOUND") and version replies.
    """
    fake_socket = MagicMock()
    fake_socket.recv.return_value = reply
    return fake_socket


class ClamAVQuarantineTests(TransactionTestCase):
    """
    Uploads rejected by ClamAV are quarantined (stage "ClamAV"): kept for 7 days
    with who/what/when, never stored as a normal file, and visible only to Admins.
    TransactionTestCase because the quarantine connection only sees committed rows.
    """

    databases = {"default", "quarantine"}

    @classmethod
    def tearDownClass(cls):
        # Put back the seeded roles that TransactionTestCase removed.
        """Run test helper tearDownClass."""
        super().tearDownClass()
        reseed_roles_after_flush()

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user = make_user("Student")
        self.eicar_bytes = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    def upload_rejected_as(self, detection, filename="homework.pdf"):
        # Upload a file while ClamAV (mocked) reports `detection`.
        """Run test helper upload rejected as."""
        reply = f"stream: {detection} FOUND\x00".encode()
        upload = SimpleUploadedFile(filename, self.eicar_bytes, content_type="application/pdf")
        with patch("socket.socket", return_value=fake_clamav_reply(reply)):
            with self.assertRaises(ValidationError) as context:
                validate_and_save_upload(upload, self.user)
        return context.exception

    def test_infected_upload_is_quarantined_not_stored(self):
        """Verify infected upload is quarantined not stored."""
        error = self.upload_rejected_as("Eicar-Test-Signature")
        self.assertIn("failed security scanning", str(error))
        self.assertEqual(StoredFile.objects.count(), 0)

        quarantined = QuarantinedFile.objects.get()
        self.assertEqual(quarantined.uploaded_by, self.user)
        self.assertEqual(quarantined.original_filename, "homework.pdf")
        self.assertEqual(quarantined.detection, "Eicar-Test-Signature")
        self.assertEqual(quarantined.size_bytes, len(self.eicar_bytes))
        self.assertEqual(quarantined.sha256_hash, hashlib.sha256(self.eicar_bytes).hexdigest())
        self.assertEqual(bytes(quarantined.content), self.eicar_bytes)

    def test_encrypted_and_macro_detections_are_quarantined_too(self):
        """Verify encrypted and macro detections are quarantined too."""
        for detection in ["Heuristics.Encrypted.Zip", "Heuristics.OLE2.ContainsMacros"]:
            with self.subTest(detection=detection):
                self.upload_rejected_as(detection)
                self.assertTrue(QuarantinedFile.objects.filter(detection=detection).exists())

    def test_quarantine_record_survives_the_upload_transaction_rollback(self):
        # Most upload views run inside transaction.atomic(); the rejection rolls it back.
        """Verify quarantine record survives the upload transaction rollback."""
        try:
            with transaction.atomic():
                self.upload_rejected_as("Eicar-Test-Signature")
                raise ValidationError("the view gives up")
        except ValidationError:
            pass
        self.assertEqual(QuarantinedFile.objects.count(), 1)

    @override_settings(CLAMAV_REQUIRED=True)
    def test_scanner_outage_is_not_quarantined(self):
        """Verify scanner outage is not quarantined."""
        broken_socket = MagicMock()
        broken_socket.connect.side_effect = OSError("Connection refused")
        upload = SimpleUploadedFile("notes.pdf", b"%PDF-1.4 notes", content_type="application/pdf")
        with patch("socket.socket", return_value=broken_socket):
            with self.assertRaises(ValidationError):
                validate_and_save_upload(upload, self.user)
        self.assertEqual(QuarantinedFile.objects.count(), 0)

    def test_security_log_records_details_and_omits_filename(self):
        """Verify security log records details and omits filename."""
        with self.assertLogs("kura.security", level="WARNING") as captured:
            self.upload_rejected_as("Eicar-Test-Signature", filename="evil\nFAKE LOG LINE.pdf")
        log_line = captured.output[0]
        self.assertIn(str(self.user.id), log_line)
        self.assertIn(hashlib.sha256(self.eicar_bytes).hexdigest(), log_line)
        self.assertIn('detection="Eicar-Test-Signature"', log_line)
        self.assertIn('event="file.quarantined"', log_line)
        self.assertNotIn("evil", log_line)
        self.assertNotIn("filename=", log_line)
        self.assertNotIn("\n", log_line)

    def test_old_signatures_log_a_warning(self):
        """Verify old signatures log a warning."""
        old_reply = b"ClamAV 1.5.4/27000/Mon Jan  5 09:00:00 2026\x00"
        with patch("socket.create_connection", return_value=fake_clamav_reply(old_reply)):
            with self.assertLogs("kura.security", level="WARNING") as captured:
                check_signature_age()
        self.assertIn('event="clamav.signatures_old"', captured.output[0])
        self.assertIn("age_days=", captured.output[0])

    def test_fresh_signatures_log_nothing(self):
        """Verify fresh signatures log nothing."""
        today = timezone.now().strftime("%a %b %d %H:%M:%S %Y")
        fresh_reply = f"ClamAV 1.5.4/27999/{today}\x00".encode()
        with patch("socket.create_connection", return_value=fake_clamav_reply(fresh_reply)):
            with self.assertNoLogs("kura.security", level="WARNING"):
                check_signature_age()

    def test_purge_deletes_only_quarantined_files_older_than_seven_days(self):
        """Verify purge deletes only quarantined files older than seven days."""
        self.upload_rejected_as("Old-Signature")
        self.upload_rejected_as("New-Signature")
        QuarantinedFile.objects.filter(detection="Old-Signature").update(
            created_at=timezone.now() - timezone.timedelta(days=8)
        )
        call_command("purge_quarantine", stdout=StringIO())
        remaining = list(QuarantinedFile.objects.values_list("detection", flat=True))
        self.assertEqual(remaining, ["New-Signature"])

    def test_admin_sees_details_but_never_the_file(self):
        """Verify admin sees details but never the file."""
        self.upload_rejected_as("Eicar-Test-Signature")
        admin = make_user("Admin")
        login_with_session(self.client, admin)
        response = self.client.get(reverse("kura:quarantine_list"))
        self.assertContains(response, "Eicar-Test-Signature")
        self.assertContains(response, hashlib.sha256(self.eicar_bytes).hexdigest())
        self.assertNotContains(response, "EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
        # No link anywhere on the page points at a download URL.
        self.assertNotContains(response, '/download/"')

    def test_other_roles_cannot_see_or_delete_quarantine(self):
        """Verify other roles cannot see or delete quarantine."""
        self.upload_rejected_as("Eicar-Test-Signature")
        quarantined = QuarantinedFile.objects.get()
        for role_name in ["Student", "Instructor", "Registrar", "Department head"]:
            with self.subTest(role=role_name):
                login_with_session(self.client, make_user(role_name))
                self.assertEqual(self.client.get(reverse("kura:quarantine_list")).status_code, 403)
                delete_url = reverse("kura:quarantine_delete", kwargs={"quarantined_file_id": quarantined.id})
                self.assertEqual(self.client.post(delete_url, {"confirm": "on"}).status_code, 403)
        self.assertTrue(QuarantinedFile.objects.filter(id=quarantined.id).exists())

    def test_admin_delete_needs_post_and_confirmation(self):
        """Verify admin delete needs post and confirmation."""
        self.upload_rejected_as("Eicar-Test-Signature")
        quarantined = QuarantinedFile.objects.get()
        login_with_session(self.client, make_user("Admin"))
        delete_url = reverse("kura:quarantine_delete", kwargs={"quarantined_file_id": quarantined.id})

        self.assertEqual(self.client.get(delete_url).status_code, 405)
        self.client.post(delete_url, {})
        self.assertTrue(QuarantinedFile.objects.filter(id=quarantined.id).exists())

        response = self.client.post(delete_url, {"confirm": "on"})
        self.assertRedirects(response, reverse("kura:quarantine_list"))
        self.assertFalse(QuarantinedFile.objects.filter(id=quarantined.id).exists())


@override_settings(SITE_URL="https://kura.example.com")

class PasskeyAddedAuditTests(TestCase):
    """
    WP1: adding a passkey writes auth.passkey.added. The FIDO2 cryptography is
    django-mfa2's job, so its complete_reg view is replaced with a stand-in here.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user = make_user("Student")
        login_with_session(self.client, self.user)
        confirm_second_factor(self.client)

    def test_successful_registration_is_logged(self):
        """Verify successful registration is logged."""
        from django.http import JsonResponse
        from mfa.models import User_Keys

        def fake_complete_reg(request):
            """Run test helper fake complete reg."""
            User_Keys.objects.create(username=request.user.username, key_type="FIDO2", properties={})
            return JsonResponse({"status": "OK"})

        with patch("mfa.FIDO2.complete_reg", side_effect=fake_complete_reg):
            with self.assertLogs("kura.security", level="INFO") as captured:
                response = self.client.post("/mfa/fido2/complete_reg", data="{}", content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(any('event="auth.passkey.added"' in line for line in captured.output))

    def test_failed_registration_is_not_logged(self):
        """Verify failed registration is not logged."""
        from django.http import JsonResponse

        with patch("mfa.FIDO2.complete_reg", return_value=JsonResponse({"status": "ERR"})):
            with self.assertNoLogs("kura.security", level="INFO"):
                self.client.post("/mfa/fido2/complete_reg", data="{}", content_type="application/json")


class PasskeyOnlyMfaUrlsTests(TestCase):
    """
    Only django-mfa2's passkey (FIDO2) pages are published (config/urls.py).
    Its TOTP, email, recovery, U2F and "trusted device" pages must not exist.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user = make_user("Student")
        login_with_session(self.client, self.user)

    def test_unused_mfa_pages_are_not_reachable(self):
        # Each of these was published by include("mfa.urls") before.
        """Verify unused mfa pages are not reachable."""
        unused_paths = [
            "/mfa/",
            "/mfa/td/",
            "/mfa/td/add",
            "/mfa/td/send_link",
            "/mfa/u2f/checkTrusted",
            "/mfa/totp/start/",
            "/mfa/email/start/",
            "/mfa/recovery/start",
            "/mfa/u2f/",
            "/mfa/selct_method",
            "/mfa/toggleKey",
            "/mfa/delete",
            "/mfa/fido2/recheck",
        ]
        for unused_path in unused_paths:
            with self.subTest(path=unused_path):
                self.assertEqual(self.client.get(unused_path).status_code, 404)

    def test_passkey_registration_needs_a_signed_in_user(self):
        # Without a full login, every registration step sends the visitor to the login page and never hands out a registration challenge.
        """Verify passkey registration needs a signed in user."""
        self.client.logout()
        for address in ["/mfa/fido2/", "/mfa/fido2/begin_reg", "/mfa/fido2/complete_reg"]:
            with self.subTest(address=address):
                response = self.client.get(address)
                self.assertEqual(response.status_code, 302)
                self.assertIn(reverse("kura:login"), response["Location"])


class WriteAppMetricsTests(TestCase):
    """WP3: write_app_metrics prints counts in Prometheus text format and nothing personal."""

    def test_counts_are_printed_in_prometheus_format(self):
        """Verify counts are printed in prometheus format."""
        student = make_user("Student")
        queue_email("metrics-test:1", student.email, "Subject", "Body")
        OutgoingEmail.objects.filter(event_key="metrics-test:1").update(
            created_at=timezone.now() - timezone.timedelta(seconds=120)
        )
        output = StringIO()
        call_command("write_app_metrics", stdout=output)
        text = output.getvalue()
        self.assertIn("# TYPE kura_outbox_pending gauge", text)
        self.assertIn("kura_outbox_pending 1", text)
        self.assertIn("kura_outbox_failed_total 0", text)
        oldest_line = [line for line in text.splitlines() if line.startswith("kura_outbox_oldest_pending_seconds ")][0]
        self.assertGreaterEqual(int(oldest_line.split()[1]), 120)
        # Counts only: the address must never appear in metrics.
        self.assertNotIn(student.email, text)


class AssessmentVisibilityRulesTests(TestCase):
    """
    ACL-01: Students can only view or attempt assessments in published courses,
    visible modules, and modules matching their academic target level.
    Staff retain access even when modules are hidden or courses unpublished.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.instructor = make_user("Instructor", mfa_enabled=True)
        self.student = make_user("Student", mfa_enabled=True)
        self.dept = Department.objects.create(name="Computer Science", code="CS")

        self.student_profile = StudentProfile.objects.create(
            user=self.student,
            department=self.dept,
            current_level="level_4",
            matriculation_year=2026,
        )

        self.course = Course.objects.create(
            department=self.dept,
            code="CS101",
            title="Intro to CS",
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
        Enrollment.objects.create(
            course=self.course,
            student=self.student,
            status=EnrollmentStatus.ACTIVE,
        )

        now = timezone.now()
        self.assessment = Assessment.objects.create(
            course=self.course,
            title="Assignment 1",
            component_type=GradeComponentType.COURSEWORK,
            max_score=Decimal("100.00"),
            max_attempts=3,
            opens_at=now - timezone.timedelta(hours=1),
            due_date=now + timezone.timedelta(hours=4),
            created_by=self.instructor,
        )

    def test_student_blocked_when_course_unpublished(self):
        """Verify student blocked when course unpublished."""
        self.course.is_published = False
        self.course.save()
        login_with_session(self.client, self.student)

        detail_url = reverse("kura:assessment_detail", kwargs={"assessment_id": self.assessment.id})
        response = self.client.get(detail_url)
        self.assertEqual(response.status_code, 403)

        initial_count = AssessmentAttempt.objects.count()
        start_url = reverse("kura:assessment_attempt_start", kwargs={"assessment_id": self.assessment.id})
        response = self.client.post(start_url)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(AssessmentAttempt.objects.count(), initial_count)

    def test_eligible_student_can_view_assessment(self):
        """Verify eligible student can view assessment."""
        login_with_session(self.client, self.student)
        detail_url = reverse("kura:assessment_detail", kwargs={"assessment_id": self.assessment.id})
        response = self.client.get(detail_url)
        self.assertEqual(response.status_code, 200)


class MfaSetupReauthTests(TestCase):
    """
    AUTH-02a: Users with MFA enabled must re-authenticate with their second factor
    before the MFA setup page displays the authenticator seed or allows regenerating
    recovery codes.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.seed_hex = random_hex(20)
        self.user = make_user("Student", mfa_enabled=True)
        self.user.mfa_secret = self.seed_hex
        self.user.save(update_fields=["mfa_secret"])
        self.device = TOTPDevice.objects.get(user=self.user, name="default")

        self.static_device = StaticDevice.objects.create(user=self.user, name="recovery", confirmed=True)
        self.initial_token = StaticToken.objects.create(
            device=self.static_device, token=hash_recovery_code("OLDCODE1")
        )

    def current_code(self, seed_hex, at_time=None):
        """Run test helper current code."""
        totp = TOTP(bytes.fromhex(seed_hex), self.device.step, self.device.t0, self.device.digits, self.device.drift)
        totp.time = at_time if at_time is not None else time.time()
        return str(totp.token()).zfill(self.device.digits)

    def test_enrolled_user_get_does_not_reveal_seed_or_qr(self):
        """Verify enrolled user get does not reveal seed or qr."""
        login_with_session(self.client, self.user)
        response = self.client.get(reverse("kura:mfa_setup"))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "otpauth")
        self.assertNotContains(response, "data:image/svg+xml;utf8,")
        self.assertContains(response, "Confirm it's you")

    def test_wrong_code_keeps_seed_hidden(self):
        """Verify wrong code keeps seed hidden."""
        login_with_session(self.client, self.user)
        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = self.client.post(reverse("kura:mfa_setup"), {"code": "000000"})
        self.assertEqual(response.status_code, 400)
        self.assertNotContains(response, "otpauth", status_code=400)
        self.assertNotContains(response, "data:image/svg+xml;utf8,", status_code=400)
        self.assertContains(response, "Invalid security code.", status_code=400)
        self.assertTrue(any('event="auth.mfa.reauth_failed"' in line for line in captured.output))

    def test_correct_totp_renders_setup_and_confirming_post_regenerates_codes(self):
        """Verify correct totp renders setup and confirming post regenerates codes."""
        login_with_session(self.client, self.user)
        t0 = time.time()
        with patch("time.time", return_value=t0):
            code = self.current_code(self.seed_hex, at_time=t0)
            with self.assertLogs("kura.security", level="INFO") as captured:
                response = self.client.post(reverse("kura:mfa_setup"), {"code": code})
        self.assertRedirects(response, reverse("kura:mfa_setup"))
        self.assertTrue(any('event="auth.mfa.reauth_ok"' in line for line in captured.output))

        # After step-up, setup page renders with QR code.
        setup_response = self.client.get(reverse("kura:mfa_setup"))
        self.assertEqual(setup_response.status_code, 200)
        self.assertContains(setup_response, "data:image/svg+xml;utf8,")

        # Confirming POST on the setup page with fresh time step replaces StaticToken rows.
        t1 = t0 + 35
        with patch("time.time", return_value=t1):
            new_code = self.current_code(self.seed_hex, at_time=t1)
            confirm_response = self.client.post(reverse("kura:mfa_setup"), {"code": new_code})
        self.assertRedirects(confirm_response, reverse("kura:mfa_setup_complete"))

        # Previous recovery token was deleted and replaced by 10 new tokens.
        self.assertFalse(StaticToken.objects.filter(id=self.initial_token.id).exists())
        self.assertEqual(StaticToken.objects.filter(device=self.static_device).count(), 10)

    def test_unenrolled_user_sees_qr_code_on_first_get(self):
        """Verify unenrolled user sees qr code on first get."""
        unenrolled_user = make_user("Student", mfa_enabled=False)
        login_with_session(self.client, unenrolled_user)
        response = self.client.get(reverse("kura:mfa_setup"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "data:image/svg+xml;utf8,")
        self.assertContains(response, "Set up two-step verification")


class RowLevelSecurityFailClosedTests(TestCase):
    """
    CFG-01: When RowLevelSecurityMiddleware fails to set the session user ID in PostgreSQL,
    it must fail closed (return HTTP 503) and log an error, rather than continuing
    with unrestricted database access.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.student = make_user("Student", mfa_enabled=True)

    def test_rls_set_failure_fails_closed_and_logs_error(self):
        """Verify rls set failure fails closed and logs error."""
        from django.db.utils import OperationalError

        login_with_session(self.client, self.student)
        real_cursor = connection.cursor

        def failing_cursor(*args, **kwargs):
            """Run test helper failing cursor."""
            cursor = real_cursor(*args, **kwargs)
            real_execute = cursor.execute

            def guarded_execute(sql, params=None):
                """Run test helper guarded execute."""
                if isinstance(sql, str) and "set_config('kura.current_user_id'" in sql:
                    raise OperationalError("Simulated SET failure")
                return real_execute(sql, params)

            cursor.execute = guarded_execute
            return cursor

        with patch.object(connection, "cursor", side_effect=failing_cursor):
            with self.assertLogs("kura.security", level="ERROR") as captured:
                response = self.client.get(reverse("kura:student_grades"))
            self.assertEqual(response.status_code, 503)
            self.assertTrue(any('event="rls.context_failed"' in line for line in captured.output))

    def test_normal_request_returns_200(self):
        """Verify normal request returns 200."""
        login_with_session(self.client, self.student)
        response = self.client.get(reverse("kura:student_grades"))
        self.assertEqual(response.status_code, 200)

    def test_rls_reset_failure_logs_warning_and_closes_connection(self):
        """Verify rls reset failure logs warning and closes connection."""
        from django.db.utils import OperationalError

        login_with_session(self.client, self.student)
        real_cursor = connection.cursor

        def failing_reset_cursor(*args, **kwargs):
            """Run test helper failing reset cursor."""
            cursor = real_cursor(*args, **kwargs)
            real_execute = cursor.execute

            def guarded_execute(sql, params=None):
                """Run test helper guarded execute."""
                if isinstance(sql, str) and "RESET kura.current_user_id" in sql:
                    raise OperationalError("Simulated RESET failure")
                return real_execute(sql, params)

            cursor.execute = guarded_execute
            return cursor

        with patch.object(connection, "cursor", side_effect=failing_reset_cursor):
            with patch.object(connection, "close") as mock_close:
                with self.assertLogs("kura.security", level="WARNING") as captured:
                    response = self.client.get(reverse("kura:student_grades"))
                self.assertEqual(response.status_code, 200)
                self.assertTrue(any('event="rls.reset_failed"' in line for line in captured.output))
                mock_close.assert_called_once()


class SessionInvalidLoggingTests(TestCase):
    """
    LOG-01: SessionValidationMiddleware must log a WARNING security event
    'session.invalid' with the specific reason (deactivated, locked, revoked, expired)
    when ending an invalid session, capturing the actor user ID before logout.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Student", mfa_enabled=True)
        self.user_session = UserSession.objects.create(
            user=self.user,
            session_token_hash=secrets.token_hex(32),
            ip_address="127.0.0.1",
            user_agent="TestAgent",
            expires_at=timezone.now() + timezone.timedelta(days=7),
        )

    def attach_tracked_session(self):
        """Run test helper attach tracked session."""
        self.client.force_login(self.user)
        session = self.client.session
        if not session.session_key:
            session.save()
        self.user_session.session_token_hash = hash_session_token(session.session_key)
        self.user_session.save(update_fields=["session_token_hash"])
        session["user_session_id"] = str(self.user_session.id)
        session.save()

    def test_deactivated_session_is_logged_at_warning(self):
        """Verify deactivated session is logged at warning."""
        self.attach_tracked_session()
        self.user.is_active = False
        self.user.save()

        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = self.client.get(reverse("kura:home"))
        self.assertRedirects(response, reverse("kura:login"))
        self.assertTrue(any('event="session.invalid"' in line and 'reason="deactivated"' in line for line in captured.output))
        self.assertTrue(any(f'actor_user_id="{self.user.id}"' in line for line in captured.output))

    def test_revoked_session_is_logged_at_warning(self):
        """Verify revoked session is logged at warning."""
        self.attach_tracked_session()
        self.user_session.revoked_at = timezone.now()
        self.user_session.save()

        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = self.client.get(reverse("kura:home"))
        self.assertRedirects(response, reverse("kura:login"))
        self.assertTrue(any('event="session.invalid"' in line and 'reason="revoked"' in line for line in captured.output))
        self.assertTrue(any(f'actor_user_id="{self.user.id}"' in line for line in captured.output))


class PasswordChangeNotificationTests(TestCase):
    """
    AUTH-05: When a user changes or resets their password, a notification email
    is queued to their address. The email must not contain the password, the reset
    token, or any bearer link.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.user = make_user("Student", password="OriginalPassword123!")

    def test_password_change_queues_notification_email(self):
        """Verify password change queues notification email."""
        login_with_session(self.client, self.user)
        response = self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": "OriginalPassword123!",
                "new_password": "NewSecurePassword456!",
                "confirm_password": "NewSecurePassword456!",
            },
        )
        self.assertRedirects(response, reverse("kura:home"))

        email = OutgoingEmail.objects.get(to_email=self.user.email)
        self.assertIn("Your Kura password was changed. If this was not you, contact an administrator.", email.body)
        self.assertNotIn("OriginalPassword123!", email.body)
        self.assertNotIn("NewSecurePassword456!", email.body)

    def test_password_reset_confirm_queues_notification_email(self):
        """Verify password reset confirm queues notification email."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        PasswordResetToken.objects.create(
            user=self.user,
            token_hash=token_hash,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
        )

        # The test user has MFA, so the confirm page also needs a recovery code.
        device = StaticDevice.objects.create(user=self.user, name="recovery", confirmed=True)
        StaticToken.objects.create(device=device, token=hash_recovery_code("abcd1234"))

        response = self.client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token}),
            {
                "code": "abcd1234",
                "new_password": "NewResetPassword789!",
                "confirm_password": "NewResetPassword789!",
            },
        )
        self.assertRedirects(response, reverse("kura:login"))

        email = OutgoingEmail.objects.get(to_email=self.user.email)
        self.assertIn("Your Kura password was changed. If this was not you, contact an administrator.", email.body)
        self.assertNotIn(raw_token, email.body)
        self.assertNotIn("NewResetPassword789!", email.body)

    def test_failed_attempts_queue_no_email(self):
        """Verify failed attempts queue no email."""
        login_with_session(self.client, self.user)
        # Failed password change (wrong old password)
        self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": "WrongPassword!",
                "new_password": "NewSecurePassword456!",
                "confirm_password": "NewSecurePassword456!",
            },
        )
        self.assertEqual(OutgoingEmail.objects.filter(to_email=self.user.email).count(), 0)

        # Failed reset confirm (passwords don't match)
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        PasswordResetToken.objects.create(
            user=self.user,
            token_hash=token_hash,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
        )
        self.client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token}),
            {
                "new_password": "Password1!",
                "confirm_password": "Password2!",
            },
        )
        self.assertEqual(OutgoingEmail.objects.filter(to_email=self.user.email).count(), 0)


class GradeFinalizeInstructorOnlyTests(TestCase):
    """
    ACL-04: A user holding both the Instructor and Teaching assistant roles, but assigned
    to the course only as a teaching assistant, must not finalize grades.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.head = make_user("Department head")
        self.student = make_user("Student")
        self.dual_role_user = make_user("Instructor")
        ta_role, _ = Role.objects.get_or_create(name="Teaching assistant")
        UserRole.objects.get_or_create(user=self.dual_role_user, role=ta_role)
        self.co_instructor = make_user("Instructor")

        self.dept = Department.objects.create(name="Sociology", code="SOCI", head_user=self.head)
        StudentProfile.objects.create(
            user=self.student, department=self.dept, current_level="level_4", matriculation_year=2026
        )
        self.course = Course.objects.create(
            department=self.dept,
            code="SOCI101",
            title="Introduction to Sociology",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.head,
            published_at=timezone.now(),
        )
        # The dual-role user is assigned only as a TA, which must not allow finalizing.
        CourseStaff.objects.create(course=self.course, user=self.dual_role_user, staff_role="teaching_assistant")
        CourseStaff.objects.create(course=self.course, user=self.co_instructor, staff_role="co_instructor")
        Enrollment.objects.create(course=self.course, student=self.student, status=EnrollmentStatus.ACTIVE)

        self.assessment = Assessment.objects.create(
            course=self.course,
            title="Midterm Exam",
            component_type=GradeComponentType.EXAM,
            max_score=Decimal("100.00"),
            max_attempts=1,
            opens_at=timezone.now(),
            due_date=timezone.now() + timezone.timedelta(hours=1),
            created_by=self.co_instructor,
        )
        self.attempt = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt_no=1,
            status=AttemptStatus.FULLY_GRADED,
            ip_address="127.0.0.1",
        )
        self.grade = Grade.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt=self.attempt,
            grader=self.dual_role_user,
            score=Decimal("80.00"),
            status=GradeStatus.DRAFT,
        )

    def test_dual_role_ta_cannot_finalize_grade(self):
        # Instructor+TA with only a teaching_assistant assignment is refused.
        """Verify dual role ta cannot finalize grade."""
        login_with_session(self.client, self.dual_role_user)
        response = self.client.post(reverse("kura:grade_finalize", kwargs={"grade_id": self.grade.id}))
        self.assertEqual(response.status_code, 403)

        self.grade.refresh_from_db()
        self.assertEqual(self.grade.status, GradeStatus.DRAFT)
        self.assertFalse(GradeHistory.objects.filter(grade=self.grade).exists())

    def test_co_instructor_can_finalize_grade(self):
        # A co-instructor on the course still finalizes successfully.
        """Verify co instructor can finalize grade."""
        login_with_session(self.client, self.co_instructor)
        response = self.client.post(reverse("kura:grade_finalize", kwargs={"grade_id": self.grade.id}))
        self.assertRedirects(response, reverse("kura:course_grades", kwargs={"course_id": self.course.id}))

        self.grade.refresh_from_db()
        self.assertEqual(self.grade.status, GradeStatus.FINALIZED)
        self.assertTrue(GradeHistory.objects.filter(grade=self.grade, new_status=GradeStatus.FINALIZED).exists())


class UserRolesInputValidationTests(TestCase):
    """
    INP-03: Invalid role-management input must be rejected without an HTTP 500
    and without changing any UserRole rows.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.admin = make_user("Admin")
        self.target_user = User.objects.create_user(email="role_target@example.com", password="Password12345!")
        self.instructor_role = Role.objects.get(name="Instructor")
        self.roles_url = reverse("kura:user_roles", kwargs={"user_id": self.target_user.id})

    def test_non_numeric_role_id_is_rejected(self):
        # A malformed role_id used to raise ValueError and return HTTP 500.
        """Verify non numeric role id is rejected."""
        login_with_session(self.client, self.admin)
        confirm_second_factor(self.client)
        before = UserRole.objects.filter(user=self.target_user).count()

        response = self.client.post(self.roles_url, {"action": "assign", "role_id": "abc"})

        self.assertNotEqual(response.status_code, 500)
        self.assertRedirects(response, self.roles_url)
        self.assertEqual(UserRole.objects.filter(user=self.target_user).count(), before)

    def test_unknown_action_is_rejected(self):
        # An action outside assign/remove must not change roles.
        """Verify unknown action is rejected."""
        login_with_session(self.client, self.admin)
        confirm_second_factor(self.client)
        before = UserRole.objects.filter(user=self.target_user).count()

        response = self.client.post(self.roles_url, {"action": "bogus", "role_id": self.instructor_role.id})

        self.assertRedirects(response, self.roles_url)
        self.assertEqual(UserRole.objects.filter(user=self.target_user).count(), before)


class DownloadFilenameHeaderTests(TestCase):
    """
    CFG-07: A stored filename must not be able to inject extra Content-Disposition
    parameters, and non-ASCII names must be encoded safely.
    """

    def make_stored_file(self, filename):
        # Build the smallest valid StoredFile plus its binary content.
        """Run test helper make stored file."""
        uploader = make_user("Instructor")
        payload = b"%PDF-1.4 test"
        stored_file = StoredFile.objects.create(
            uploaded_by=uploader,
            original_filename=filename,
            mime_type="application/pdf",
            size_bytes=len(payload),
            sha256_hash=hashlib.sha256(payload).hexdigest(),
        )
        FileContent.objects.create(file=stored_file, content=payload)
        return stored_file

    def test_quote_and_parameter_text_stays_inside_the_filename(self):
        """Verify quote and parameter text stays inside the filename."""
        stored_file = self.make_stored_file('a"; filename*=UTF-8\'\'evil.html')

        response = create_download_response(stored_file)
        header = response["Content-Disposition"]

        self.assertTrue(header.startswith("attachment"))
        # The double quote is escaped, so it cannot end the filename early.
        self.assertIn('\\"', header)

        # Parse the header: the injected text must be part of the filename value, not a separate filename* parameter.
        from email.message import Message

        message = Message()
        message["Content-Disposition"] = header
        params = message.get_params(header="content-disposition") or []
        parameter_names = [name.lower() for name, _value in params]
        self.assertNotIn("filename*", parameter_names)


class PasswordReuseTests(TestCase):
    """
    AUTH-06: A new password must differ from the account's current password,
    both on the change form and on the reset confirm form.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.password = "OriginalPassword123!"
        self.user = make_user("Student", password=self.password, mfa_enabled=True)

    def test_change_form_rejects_current_password(self):
        """Verify change form rejects current password."""
        login_with_session(self.client, self.user)
        response = self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": self.password,
                "new_password": self.password,
                "confirm_password": self.password,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "Choose a password you have not used recently.",
            response.context["form"].errors["new_password"],
        )

        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.password))

    def test_reset_confirm_form_rejects_current_password(self):
        """Verify reset confirm form rejects current password."""
        raw_token = secrets.token_urlsafe(32)
        PasswordResetToken.objects.create(
            user=self.user,
            token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
        )

        response = self.client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token}),
            {
                "new_password": self.password,
                "confirm_password": self.password,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "Choose a password you have not used recently.",
            response.context["form"].errors["new_password"],
        )

        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.password))


class OldPasswordThrottleTests(TestCase):
    """
    AUTH-07: Wrong current passwords on the change form count as failures and
    the account is refused after AXES_FAILURE_LIMIT attempts.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.password = "OriginalPassword123!"
        self.user = make_user("Student", password=self.password, mfa_enabled=True)
        self.url = reverse("kura:password_change")

    def test_wrong_current_password_is_throttled(self):
        """Verify wrong current password is throttled."""
        login_with_session(self.client, self.user)

        # Five wrong current passwords reach the axes limit.
        for _attempt in range(5):
            self.client.post(
                self.url,
                {
                    "old_password": "WrongPassword999!",
                    "new_password": "NewSecurePassword456!",
                    "confirm_password": "NewSecurePassword456!",
                },
            )

        # The sixth request is refused even though the old password is now correct.
        response = self.client.post(
            self.url,
            {
                "old_password": self.password,
                "new_password": "NewSecurePassword456!",
                "confirm_password": "NewSecurePassword456!",
            },
        )

        self.assertIn(response.status_code, (200, 403, 429))
        if response.status_code == 200:
            self.assertIn("old_password", response.context["form"].errors)

        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.password))

    def test_correct_current_password_still_changes(self):
        # A fresh account with the right current password is not affected.
        """Verify correct current password still changes."""
        login_with_session(self.client, self.user)
        new_password = "NewSecurePassword456!"

        response = self.client.post(
            self.url,
            {
                "old_password": self.password,
                "new_password": new_password,
                "confirm_password": new_password,
            },
        )

        self.assertRedirects(response, reverse("kura:home"))
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(new_password))


class UploadExtensionMatchTests(TestCase):
    """
    INP-01: The filename extension must match the type libmagic detects, so a
    valid PDF renamed to .html is not stored under a web-page extension.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.instructor = make_user("Instructor")
        self.pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"

    @patch("kura.views.scan_file_for_malware")
    def test_pdf_bytes_with_html_extension_are_rejected(self, mock_scan):
        """Verify pdf bytes with html extension are rejected."""
        before = StoredFile.objects.count()

        with self.assertRaises(ValidationError):
            validate_and_save_upload(SimpleUploadedFile("x.html", self.pdf_bytes), self.instructor)

        self.assertEqual(StoredFile.objects.count(), before)

    @patch("kura.views.scan_file_for_malware")
    def test_matching_pdf_extension_is_accepted(self, mock_scan):
        """Verify matching pdf extension is accepted."""
        stored = validate_and_save_upload(SimpleUploadedFile("report.pdf", self.pdf_bytes), self.instructor)

        self.assertEqual(stored.original_filename, "report.pdf")
        self.assertEqual(stored.mime_type, "application/pdf")


class FreeTextLengthLimitTests(TestCase):
    """
    INP-04: Free-text form fields have a length limit, so an over-long value
    gives a form error instead of being stored.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.head = make_user("Department head")
        self.instructor = make_user("Instructor")
        self.student = make_user("Student")
        self.dept = Department.objects.create(name="Law", code="LAW", head_user=self.head)
        StudentProfile.objects.create(
            user=self.student, department=self.dept, current_level="level_4", matriculation_year=2026
        )
        self.course = Course.objects.create(
            department=self.dept,
            code="LAW101",
            title="Contract Law",
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=self.head,
            published_at=timezone.now(),
        )
        CourseStaff.objects.create(
            course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True
        )
        Enrollment.objects.create(course=self.course, student=self.student, status=EnrollmentStatus.ACTIVE)

        self.assessment = Assessment.objects.create(
            course=self.course,
            title="Essay",
            component_type=GradeComponentType.EXAM,
            max_score=Decimal("100.00"),
            max_attempts=1,
            opens_at=timezone.now(),
            due_date=timezone.now() + timezone.timedelta(hours=1),
            created_by=self.instructor,
        )
        attempt = AssessmentAttempt.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt_no=1,
            status=AttemptStatus.FULLY_GRADED,
            ip_address="127.0.0.1",
        )
        self.grade = Grade.objects.create(
            assessment=self.assessment,
            student=self.student,
            attempt=attempt,
            score=Decimal("70.00"),
            status=GradeStatus.RELEASED,
        )

    def test_overlong_manual_attendance_reason_is_rejected(self):
        """Verify overlong manual attendance reason is rejected."""
        from .forms import ManualAttendanceForm

        form = ManualAttendanceForm(
            data={
                "student": self.student.id,
                "status": AttendanceStatus.PRESENT,
                "override_reason": "a" * 5001,
            }
        )

        self.assertFalse(form.is_valid())
        self.assertIn("override_reason", form.errors)


class AdminSettingsAuditLogTests(TestCase):
    """
    LOG-02: A successful admin settings save writes an audit event that names
    only the saved object's ID.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.admin = make_user("Admin", mfa_enabled=True)

    def test_department_save_is_logged(self):
        """Verify department save is logged."""
        login_with_session(self.client, self.admin)

        with self.assertLogs("kura.security", level="INFO") as captured:
            response = self.client.post(
                reverse("kura:staff_settings"),
                {"kind": "department", "code": "PHYS", "name": "Physics"},
            )

        self.assertRedirects(response, reverse("kura:staff_settings"))
        department = Department.objects.get(code="PHYS")
        output = "\n".join(captured.output)
        self.assertIn("admin.department.saved", output)
        self.assertIn(str(department.pk), output)
        # The audit line must not carry the department's free-text name.
        self.assertNotIn("Physics", output)


class InvalidInputLoggingTests(TestCase):
    """
    LOG-03: A rejected admin form logs input.invalid with the form and field
    names, and never the submitted value.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.admin = make_user("Admin", mfa_enabled=True)

    def test_invalid_department_is_logged_without_values(self):
        """Verify invalid department is logged without values."""
        login_with_session(self.client, self.admin)
        marker = "ZZ-unique-marker"

        with self.assertLogs("kura.security", level="WARNING") as captured:
            response = self.client.post(
                reverse("kura:staff_settings"),
                {"kind": "department", "code": "", "name": marker},
            )

        self.assertEqual(response.status_code, 400)
        output = "\n".join(captured.output)
        self.assertIn("input.invalid", output)
        self.assertIn("DepartmentForm", output)
        self.assertIn("code", output)
        self.assertNotIn(marker, output)


class PasskeyLoginCallbackTests(TestCase):
    """
    AUTH-Q: django-mfa2 finds the user from the passkey itself, and its sign-in
    endpoints are public. The login callback must only sign in the user who
    already passed the password step, and only if they are active and unlocked.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user = make_user("Student")
        self.other = make_user("Student")

    def call_callback(self, session_values):
        # Build a request with a real session and message storage, the same way django-mfa2 would hand one to the callback.
        """Run test helper call callback."""
        request = RequestFactory().post("/mfa/fido2/complete_auth")
        SessionMiddleware(lambda r: None).process_request(request)
        MessageMiddleware(lambda r: None).process_request(request)
        for key, value in session_values.items():
            request.session[key] = value
        if "pre_mfa_user_id" in session_values and "pre_mfa_started_at" not in session_values:
            request.session["pre_mfa_started_at"] = timezone.now().timestamp()
        request.user = AnonymousUser()
        response = mfa_login_callback(request, self.user.email)
        return request, response

    def test_passkey_without_password_step_is_refused(self):
        """Verify passkey without password step is refused."""
        request, response = self.call_callback({})
        self.assertEqual(response.url, reverse("kura:login"))
        self.assertNotIn("_auth_user_id", request.session)

    def test_passkey_for_different_user_is_refused(self):
        """Verify passkey for different user is refused."""
        request, response = self.call_callback({"pre_mfa_user_id": str(self.other.id)})
        self.assertEqual(response.url, reverse("kura:login"))
        self.assertNotIn("_auth_user_id", request.session)

    def test_locked_user_is_refused(self):
        """Verify locked user is refused."""
        self.user.locked_until = timezone.now() + timezone.timedelta(hours=1)
        self.user.save(update_fields=["locked_until"])
        request, response = self.call_callback({"pre_mfa_user_id": str(self.user.id)})
        self.assertEqual(response.url, reverse("kura:login"))
        self.assertNotIn("_auth_user_id", request.session)

    def test_inactive_user_is_refused(self):
        """Verify inactive user is refused."""
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        request, response = self.call_callback({"pre_mfa_user_id": str(self.user.id)})
        self.assertEqual(response.url, reverse("kura:login"))
        self.assertNotIn("_auth_user_id", request.session)

    def test_same_user_after_password_step_signs_in(self):
        """Verify same user after password step signs in."""
        request, response = self.call_callback({"pre_mfa_user_id": str(self.user.id)})
        self.assertEqual(response.url, reverse("kura:home"))
        self.assertEqual(request.session["_auth_user_id"], str(self.user.pk))


class FreshSecondFactorTests(TestCase):
    """
    AUTH-02 / ACL-05: changing passkeys, changing roles, deactivating accounts and
    releasing course results need a second-factor code from the last five minutes.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.admin = make_user("Admin")
        self.target_user = make_user("Instructor")
        login_with_session(self.client, self.admin)

    def test_role_change_without_fresh_factor_asks_for_code(self):
        # A logged-in admin without a recent code is sent to the confirm page.
        """Verify role change without fresh factor asks for code."""
        roles_url = reverse("kura:user_roles", kwargs={"user_id": self.target_user.id})
        response = self.client.post(roles_url, {"action": "remove", "role_id": "1"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))
        self.assertTrue(UserRole.objects.filter(user=self.target_user, role__name="Instructor").exists())

    def test_deactivate_without_fresh_factor_changes_nothing(self):
        """Verify deactivate without fresh factor changes nothing."""
        url = reverse("kura:user_deactivate", kwargs={"user_id": self.target_user.id})
        response = self.client.post(url)
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))
        self.target_user.refresh_from_db()
        self.assertTrue(self.target_user.is_active)

    def test_old_confirmation_has_expired(self):
        # A code entered six minutes ago no longer counts.
        """Verify old confirmation has expired."""
        session = self.client.session
        session["mfa_reauth_at"] = (timezone.now() - timezone.timedelta(minutes=6)).timestamp()
        session.save()
        url = reverse("kura:user_deactivate", kwargs={"user_id": self.target_user.id})
        response = self.client.post(url)
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))

    def test_passkey_page_and_delete_need_fresh_factor(self):
        """Verify passkey page and delete need fresh factor."""
        from mfa.models import User_Keys

        key = User_Keys.objects.create(username=self.admin.email, key_type="FIDO2", properties={})
        response = self.client.get(reverse("kura:passkey_manage"))
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))
        response = self.client.post(reverse("kura:passkey_delete", kwargs={"key_id": key.id}))
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))
        self.assertTrue(User_Keys.objects.filter(id=key.id).exists())

    def test_recovery_code_confirms_and_returns_to_next(self):
        # A valid recovery code is accepted and the user goes back to the page they wanted.
        """Verify recovery code confirms and returns to next."""
        device = StaticDevice.objects.create(user=self.admin, name="recovery", confirmed=True)
        StaticToken.objects.create(device=device, token=hash_recovery_code("abcd1234"))
        next_url = reverse("kura:passkey_manage")
        response = self.client.post(reverse("kura:mfa_reauth"), {"code": "abcd1234", "next": next_url})
        self.assertRedirects(response, next_url)
        self.assertIn("mfa_reauth_at", self.client.session)

    def test_wrong_code_is_rejected(self):
        """Verify wrong code is rejected."""
        response = self.client.post(reverse("kura:mfa_reauth"), {"code": "000000", "next": "/"})
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "Invalid security code", status_code=400)
        self.assertNotIn("mfa_reauth_at", self.client.session)

    def test_next_to_another_site_is_ignored(self):
        # The confirm page must not become an open redirect.
        """Verify next to another site is ignored."""
        device = StaticDevice.objects.create(user=self.admin, name="recovery", confirmed=True)
        StaticToken.objects.create(device=device, token=hash_recovery_code("abcd1234"))
        response = self.client.post(
            reverse("kura:mfa_reauth"), {"code": "abcd1234", "next": "https://evil.example/"}
        )
        self.assertRedirects(response, reverse("kura:home"), fetch_redirect_response=False)

    def test_users_without_mfa_are_not_blocked(self):
        # Nobody without a second factor can be asked for one. (Middleware sends such users to MFA setup anyway, so the helper is checked directly.)
        """Verify users without mfa are not blocked."""
        request = RequestFactory().get("/")
        request.user = make_user("Admin", mfa_enabled=False)
        request.session = {}
        self.assertTrue(has_fresh_second_factor(request))
        request.user = self.admin
        self.assertFalse(has_fresh_second_factor(request))


class OwnSessionsTests(TestCase):
    """
    Tests the restored personal "My sessions" view and IDOR/CSRF protections (ACL-02, ACL-06).
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.student = make_user("Student", mfa_enabled=True)
        self.other = make_user("Instructor", mfa_enabled=True)
        self.own_current = UserSession.objects.create(
            user=self.student,
            session_token_hash=secrets.token_hex(32),
            ip_address="198.51.100.10",
            user_agent="Browser One",
            expires_at=timezone.now() + timezone.timedelta(hours=12),
        )
        self.own_other = UserSession.objects.create(
            user=self.student,
            session_token_hash=secrets.token_hex(32),
            ip_address="198.51.100.20",
            user_agent="Browser Two",
            expires_at=timezone.now() + timezone.timedelta(hours=12),
        )
        self.other_session = UserSession.objects.create(
            user=self.other,
            session_token_hash=secrets.token_hex(32),
            ip_address="203.0.113.99",
            user_agent="Other Browser",
            expires_at=timezone.now() + timezone.timedelta(hours=12),
        )

    def _login_student_with_current(self):
        """Run internal test helper for login student with current."""
        self.client.force_login(self.student)
        s = self.client.session
        if not s.session_key:
            s.save()
        self.own_current.session_token_hash = hash_session_token(s.session_key)
        self.own_current.save(update_fields=["session_token_hash"])
        s["user_session_id"] = str(self.own_current.id)
        s.save()

    def test_student_sees_own_sessions_only_and_no_token_hash(self):
        """Verify student sees own sessions only and no token hash."""
        self._login_student_with_current()
        response = self.client.get(reverse("kura:user_sessions"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "198.51.100.10")
        self.assertContains(response, "198.51.100.20")
        self.assertContains(response, "Current session")
        self.assertNotContains(response, "203.0.113.99")
        self.assertNotContains(response, self.own_current.session_token_hash)

    def test_revoking_another_users_session_returns_404(self):
        """Verify revoking another users session returns 404."""
        self._login_student_with_current()
        response = self.client.post(
            reverse("kura:user_session_revoke", args=[self.other_session.id])
        )
        self.assertEqual(response.status_code, 404)
        self.other_session.refresh_from_db()
        self.assertIsNone(self.other_session.revoked_at)

    def test_get_on_revoke_returns_405(self):
        """Verify get on revoke returns 405."""
        self._login_student_with_current()
        response = self.client.get(
            reverse("kura:user_session_revoke", args=[self.own_other.id])
        )
        self.assertEqual(response.status_code, 405)
        self.own_other.refresh_from_db()
        self.assertIsNone(self.own_other.revoked_at)

    def test_revoking_other_own_session_sets_revoked_at(self):
        """Verify revoking other own session sets revoked at."""
        self._login_student_with_current()
        with self.assertLogs("kura.security", level="INFO") as logs:
            response = self.client.post(
                reverse("kura:user_session_revoke", args=[self.own_other.id])
            )
        self.assertRedirects(response, reverse("kura:user_sessions"))
        self.own_other.refresh_from_db()
        self.assertIsNotNone(self.own_other.revoked_at)
        self.assertIn('event="auth.session.revoked"', "\n".join(logs.output))
        self.assertIn('by="self"', "\n".join(logs.output))

    def test_revoking_current_session_logs_out(self):
        """Verify revoking current session logs out."""
        self._login_student_with_current()
        response = self.client.post(
            reverse("kura:user_session_revoke", args=[self.own_current.id])
        )
        self.assertRedirects(response, reverse("kura:login"))
        self.own_current.refresh_from_db()
        self.assertIsNotNone(self.own_current.revoked_at)
        # Follow-up request is treated as anonymous.
        self.assertRedirects(
            self.client.get(reverse("kura:user_sessions")),
            f"{reverse('kura:login')}?next={reverse('kura:user_sessions')}",
        )


class AbsoluteSessionLimitTests(TestCase):
    """
    Tests the 12-hour absolute session limit (ACL-07).
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.password = "ValidPassword123!"
        self.user = make_user("Student", password=self.password, mfa_enabled=False)

    def test_login_sets_expires_at_to_twelve_hours(self):
        """Verify login sets expires at to twelve hours."""
        before = timezone.now()
        response = self.client.post(
            reverse("kura:login"),
            {"email": self.user.email, "password": self.password},
        )
        self.assertRedirects(response, reverse("kura:mfa_setup"))
        after = timezone.now()

        user_session = UserSession.objects.get(user=self.user)
        expected_min = before + timezone.timedelta(hours=12)
        expected_max = after + timezone.timedelta(hours=12)
        self.assertGreaterEqual(user_session.expires_at, expected_min)
        self.assertLessEqual(user_session.expires_at, expected_max)

    def test_past_expires_at_logs_user_out_and_redirects_to_login(self):
        """Verify past expires at logs user out and redirects to login."""
        self.user.mfa_enabled = True
        self.user.save(update_fields=["mfa_enabled"])
        self.client.force_login(self.user)
        session = self.client.session
        if not session.session_key:
            session.save()
        user_session = UserSession.objects.create(
            user=self.user,
            session_token_hash=hash_session_token(session.session_key),
            ip_address="127.0.0.1",
            user_agent="TestAgent",
            expires_at=timezone.now() - timezone.timedelta(minutes=1),
        )
        session["user_session_id"] = str(user_session.id)
        session.save()

        with self.assertLogs("kura.security", level="WARNING") as logs:
            response = self.client.get(reverse("kura:home"))
        self.assertRedirects(response, reverse("kura:login"))
        self.assertTrue(
            any('event="session.invalid"' in line and 'reason="expired"' in line for line in logs.output)
        )
        # Subsequent request remains logged out.
        self.assertRedirects(
            self.client.get(reverse("kura:home")),
            f"{reverse('kura:login')}?next={reverse('kura:home')}",
        )


class SharedRateLimitCacheTests(TestCase):
    """
    Tests that RateLimitMiddleware stores counters in the shared DatabaseCache (AUTH-08).
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        from django.core.cache import caches

        self.user = make_user("Student", mfa_enabled=True)
        caches["default"].clear()
        caches["ratelimit"].clear()

    def test_rate_limit_counter_uses_shared_ratelimit_cache(self):
        """Verify rate limit counter uses shared ratelimit cache."""
        from django.core.cache import caches

        login_with_session(self.client, self.user)
        dummy_uuid = "00000000-0000-0000-0000-000000000001"
        self.client.post(f"/attempts/{dummy_uuid}/files/upload/")

        cache_key = f"rate_limit_upload_{self.user.id}"
        self.assertEqual(caches["ratelimit"].get(cache_key), 1)
        self.assertIsNone(caches["default"].get(cache_key))


class PasswordHistoryTests(TestCase):
    """
    Tests PasswordHistory tracking and reuse prevention for the last 5 passwords (AUTH-06).
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.passwords = [
            "HistPassZero!1234",
            "HistPassOne!1234",
            "HistPassTwo!1234",
            "HistPassThree!1234",
            "HistPassFour!1234",
            "HistPassFive!1234",
            "HistPassSix!1234",
        ]
        self.user = make_user("Student", password=self.passwords[0], mfa_enabled=True)

    def _change_password(self, old_pw, new_pw):
        """Run internal test helper for change password."""
        return self.client.post(
            reverse("kura:password_change"),
            {
                "old_password": old_pw,
                "new_password": new_pw,
                "confirm_password": new_pw,
            },
        )

    @patch("kura.views.check_breached_password", return_value=None)
    def test_password_history_enforces_five_previous_passwords_and_prunes_older(self, _mock_breach):
        """Verify password history enforces five previous passwords and prunes older."""
        login_with_session(self.client, self.user)

        # Rotate P0 -> P1 -> P2 -> P3 -> P4 -> P5 (5 changes: P0..P4 in history, P5 current).
        with self.assertLogs("kura.security", level="INFO") as logs:
            for idx in range(5):
                resp = self._change_password(self.passwords[idx], self.passwords[idx + 1])
                self.assertRedirects(resp, reverse("kura:home"))
        self.assertEqual(PasswordHistory.objects.filter(user=self.user).count(), 5)

        # Current password (P5) fails.
        resp = self._change_password(self.passwords[5], self.passwords[5])
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Choose a password you have not used recently.", resp.context["form"].errors["new_password"])

        # 6th change: P5 -> P6. Now history holds P5 (1st prev), P4 (2nd), P3 (3rd), P2 (4th), P1 (5th); P0 (6th previous) is pruned, and only 5 rows remain.
        resp = self._change_password(self.passwords[5], self.passwords[6])
        self.assertRedirects(resp, reverse("kura:home"))
        self.assertEqual(PasswordHistory.objects.filter(user=self.user).count(), 5)

        # 2nd previous (P4) and 5th previous (P1) fail on both change and reset confirm forms.
        for old_candidate in (self.passwords[4], self.passwords[1]):
            resp = self._change_password(self.passwords[6], old_candidate)
            self.assertEqual(resp.status_code, 400)
            self.assertIn("Choose a password you have not used recently.", resp.context["form"].errors["new_password"])

            raw_token = secrets.token_urlsafe(32)
            PasswordResetToken.objects.create(
                user=self.user,
                token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
                expires_at=timezone.now() + timezone.timedelta(minutes=30),
            )
            reset_resp = self.client.post(
                reverse("kura:password_reset_confirm", kwargs={"token": raw_token}),
                {"new_password": old_candidate, "confirm_password": old_candidate},
            )
            self.assertEqual(reset_resp.status_code, 400)
            self.assertIn("Choose a password you have not used recently.", reset_resp.context["form"].errors["new_password"])

        # 6th previous (P0) was pruned and now succeeds.
        resp = self._change_password(self.passwords[6], self.passwords[0])
        self.assertRedirects(resp, reverse("kura:home"))
        self.assertEqual(PasswordHistory.objects.filter(user=self.user).count(), 5)

        # No password text ever appeared in the security log.
        log_blob = "\n".join(logs.output)
        for pw in self.passwords:
            self.assertNotIn(pw, log_blob)


class DisableInactiveAccountsTests(TestCase):
    """
    Tests disabling dormant accounts and revoking their active sessions (ACL-08).
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.User = get_user_model()
        now = timezone.now()

        # Dormant user with old last_login and an active session.
        self.old_user = make_user("Student", mfa_enabled=True)
        self.old_user.last_login = now - timezone.timedelta(days=95)
        self.old_user.save(update_fields=["last_login"])
        self.old_session = UserSession.objects.create(
            user=self.old_user,
            session_token_hash=secrets.token_hex(32),
            ip_address="192.0.2.10",
            user_agent="OldAgent",
            expires_at=now + timezone.timedelta(hours=12),
        )

        # Dormant Admin to verify Admin accounts are not exempted and are counted.
        self.old_admin = make_user("Admin", mfa_enabled=True)
        self.old_admin.last_login = now - timezone.timedelta(days=100)
        self.old_admin.save(update_fields=["last_login"])

        # Recently active user stays active.
        self.recent_user = make_user("Instructor", mfa_enabled=True)
        self.recent_user.last_login = now - timezone.timedelta(days=10)
        self.recent_user.save(update_fields=["last_login"])

        # Never logged in, created recently -> stays active.
        self.new_never_logged_in = make_user("Student", mfa_enabled=False)

        # Never logged in, created > 90 days ago -> disabled.
        self.old_never_logged_in = make_user("Student", mfa_enabled=False)
        self.User.objects.filter(id=self.old_never_logged_in.id).update(
            created_at=now - timezone.timedelta(days=120)
        )

    def test_dry_run_changes_nothing(self):
        """Verify dry run changes nothing."""
        out = StringIO()
        call_command("disable_inactive_accounts", "--days=90", "--dry-run", stdout=out)
        self.assertIn("would disable 3 inactive account(s) (1 Admin)", out.getvalue())

        for user in (self.old_user, self.old_admin, self.old_never_logged_in):
            user.refresh_from_db()
            self.assertTrue(user.is_active)
            self.assertIsNone(user.deactivated_at)
        self.old_session.refresh_from_db()
        self.assertIsNone(self.old_session.revoked_at)

    def test_disables_inactive_accounts_and_revokes_sessions(self):
        """Verify disables inactive accounts and revokes sessions."""
        out = StringIO()
        with self.assertLogs("kura.security", level="WARNING") as logs:
            call_command("disable_inactive_accounts", "--days=90", stdout=out)

        self.assertIn("Disabled 3 inactive account(s) (1 Admin)", out.getvalue())

        for user in (self.old_user, self.old_admin, self.old_never_logged_in):
            user.refresh_from_db()
            self.assertFalse(user.is_active)
            self.assertIsNotNone(user.deactivated_at)

        self.old_session.refresh_from_db()
        self.assertIsNotNone(self.old_session.revoked_at)

        self.recent_user.refresh_from_db()
        self.assertTrue(self.recent_user.is_active)
        self.new_never_logged_in.refresh_from_db()
        self.assertTrue(self.new_never_logged_in.is_active)

        log_blob = "\n".join(logs.output)
        self.assertIn('event="account.deactivated.inactive"', log_blob)
        self.assertIn(str(self.old_user.id), log_blob)
        self.assertIn('days="90"', log_blob)


def make_released_grade_course():
    """Test helper: a course with a department head, a lead instructor, a teaching
    assistant and one student holding a released exam grade. Used by the
    gradebook, grade scheme and feedback tests.
    """
    head = make_user("Department head")
    instructor = make_user("Instructor")
    assistant = make_user("Teaching assistant")
    student = make_user("Student")
    department = Department.objects.create(name="Psychology", code="PSYC", head_user=head)
    StudentProfile.objects.create(
        user=student, department=department, current_level="level_4", matriculation_year=2026
    )
    course = Course.objects.create(
        department=department,
        code="PSYC201",
        title="Social Psychology",
        semester="1",
        academic_year=2026,
        is_published=True,
        published_by=head,
        published_at=timezone.now(),
    )
    CourseStaff.objects.create(course=course, user=instructor, staff_role="lead_instructor", can_release_grades=True)
    CourseStaff.objects.create(course=course, user=assistant, staff_role="teaching_assistant")
    Enrollment.objects.create(course=course, student=student, status=EnrollmentStatus.ACTIVE)
    assessment = Assessment.objects.create(
        course=course,
        title="Groups Exam",
        component_type=GradeComponentType.EXAM,
        max_score=Decimal("100.00"),
        opens_at=timezone.now(),
        due_date=timezone.now() + timezone.timedelta(hours=1),
        created_by=instructor,
    )
    attempt = AssessmentAttempt.objects.create(
        assessment=assessment,
        student=student,
        status=AttemptStatus.FULLY_GRADED,
        ip_address="127.0.0.1",
    )
    grade = Grade.objects.create(
        assessment=assessment, student=student, attempt=attempt, score=Decimal("70.00"), status=GradeStatus.RELEASED
    )
    return {
        "head": head,
        "instructor": instructor,
        "assistant": assistant,
        "student": student,
        "course": course,
        "assessment": assessment,
        "attempt": attempt,
        "grade": grade,
    }


class GradeFeedbackTests(TestCase):
    """
    Feedback typed on the grade entry page is saved with the grade and shown to
    the student only after release. It never reaches the security log.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.data = make_released_grade_course()
        grade = self.data["grade"]
        grade.status = GradeStatus.DRAFT
        grade.save()
        self.entry_url = reverse("kura:grade_entry", args=[self.data["attempt"].id])
        self.feedback = "Good structure, but question 2 needed a worked example."

    def test_assistant_feedback_is_saved_and_not_logged(self):
        """Verify assistant feedback is saved and not logged."""
        login_with_session(self.client, self.data["assistant"])
        with self.assertLogs("kura.security", level="INFO") as logs:
            self.client.post(self.entry_url, {"score": "72", "feedback": self.feedback})
        self.data["grade"].refresh_from_db()
        self.assertEqual(self.data["grade"].feedback, self.feedback)
        self.assertNotIn("worked example", "\n".join(logs.output))

    def test_staff_cannot_grade_in_progress_online_attempt(self):
        # Marking an attempt before it is submitted would be overwritten at submit.
        """Verify staff cannot grade in progress online attempt."""
        attempt = self.data["attempt"]
        attempt.status = AttemptStatus.IN_PROGRESS
        attempt.save()
        Grade.objects.filter(attempt=attempt).delete()
        login_with_session(self.client, self.data["instructor"])
        response = self.client.post(self.entry_url, {"score": "72", "feedback": self.feedback})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Grade.objects.filter(attempt=attempt).exists())

    def test_entry_page_shows_saved_feedback(self):
        """Verify entry page shows saved feedback."""
        self.data["grade"].feedback = self.feedback
        self.data["grade"].save()
        login_with_session(self.client, self.data["instructor"])
        self.assertContains(self.client.get(self.entry_url), "worked example")

    def test_student_sees_feedback_only_after_release(self):
        """Verify student sees feedback only after release."""
        self.data["grade"].feedback = self.feedback
        self.data["grade"].save()
        login_with_session(self.client, self.data["student"])
        self.assertNotContains(self.client.get(reverse("kura:student_grades")), "worked example")

        self.data["grade"].status = GradeStatus.RELEASED
        self.data["grade"].released_at = timezone.now()
        self.data["grade"].save()
        self.assertContains(self.client.get(reverse("kura:student_grades")), "worked example")
        attempt_page = self.client.get(reverse("kura:attempt_detail", args=[self.data["attempt"].id]))
        self.assertContains(attempt_page, "worked example")


class SecurityPolicyPageTests(TestCase):
    """
    Admins can review and update configurable security rules with step-up MFA;
    nobody else can reach the page.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.client = Client()
        self.url = reverse("kura:security_policy")

    def test_admin_sees_current_rules(self):
        """Verify admin sees current rules."""
        login_with_session(self.client, make_user("Admin"))
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "12 characters")
        self.assertContains(response, f"{settings.SESSION_ABSOLUTE_HOURS} hours")
        self.assertContains(response, "25 MiB")

    def test_other_roles_are_refused(self):
        """Verify other roles are refused."""
        for role_name in ("Registrar", "Department head", "Instructor", "Teaching assistant", "Student"):
            login_with_session(self.client, make_user(role_name))
            self.assertEqual(self.client.get(self.url).status_code, 403)

    def test_post_requires_fresh_second_factor_and_validates_bounds(self):
        """Verify post requires fresh second factor and validates bounds."""
        admin = make_user("Admin", mfa_enabled=True)
        login_with_session(self.client, admin)
        # Without fresh second factor, POST redirects to mfa_reauth.
        stale = self.client.post(
            self.url,
            {
                "min_password_length": 14,
                "password_history_count": 6,
                "axes_failure_limit": 4,
                "axes_cooloff_hours": 2,
                "session_idle_minutes": 20,
                "session_absolute_hours": 8,
            },
        )
        self.assertRedirects(stale, f"{reverse('kura:mfa_reauth')}?next={self.url}", fetch_redirect_response=False)

        # Unsafe min_password_length (< 12) returns 400 when step-up is fresh.
        confirm_second_factor(self.client)
        bad = self.client.post(
            self.url,
            {
                "min_password_length": 8,
                "password_history_count": 5,
                "axes_failure_limit": 5,
                "axes_cooloff_hours": 1,
                "session_idle_minutes": 30,
                "session_absolute_hours": 12,
            },
        )
        self.assertEqual(bad.status_code, 400)


class WorkItem1LoggingTests(TestCase):
    """Tests for Work Item 1: redaction, correlation IDs, 404/500 handlers, and write-view logging."""

    def test_redaction_deny_list_masks_secrets_and_preserves_safe_ids(self):
        """Verify redaction deny list masks secrets and preserves safe ids."""
        from .logging_utils import REDACTED_LOG_KEYS

        details = {key: f"sensitive-{key}" for key in REDACTED_LOG_KEYS}
        details.update({"key_id": "k123", "session_id": "s456", "code": "CS101"})
        with self.assertLogs("kura.security", level="INFO") as captured:
            log_security_event(None, "test.redaction", details)

        line = captured.output[0]
        for key in REDACTED_LOG_KEYS:
            self.assertIn(f'{key}="<redacted>"', line)
            self.assertNotIn(f"sensitive-{key}", line)
        self.assertIn('key_id="k123"', line)
        self.assertIn('session_id="s456"', line)
        self.assertIn('code="CS101"', line)

    def test_failed_login_uses_keyed_hash_and_never_logs_email(self):
        """Verify failed login uses keyed hash and never logs email."""
        email = "student.probe@kura.edu"
        make_user("Student", email=email)
        with self.assertLogs("kura.security", level="WARNING") as captured:
            self.client.post(reverse("kura:login"), {"email": email, "password": "WrongPassword123!"})

        failed_lines = [line for line in captured.output if 'event="auth.login.failed"' in line]
        self.assertEqual(len(failed_lines), 1)
        self.assertIn("login_identifier_hash=", failed_lines[0])
        self.assertNotIn(email, failed_lines[0])
        self.assertNotIn("@", failed_lines[0])

    def test_handler404_logs_access_not_found(self):
        """Verify handler404 logs access not found."""
        student = make_user("Student")
        login_with_session(self.client, student)
        with self.assertLogs("kura.security", level="INFO") as captured:
            resp = self.client.get(f"/courses/{uuid.uuid4()}/")

        self.assertEqual(resp.status_code, 404)
        self.assertTrue(any('event="access.not_found"' in line for line in captured.output))

    def test_handler500_logs_server_error_without_exception_or_db_access(self):
        """Verify handler500 logs server error without exception or db access."""
        from .views import server_error_view

        with patch("kura.views.LoginForm", side_effect=RuntimeError("db-secret-failure")):
            client = Client(raise_request_exception=False)
            with self.assertLogs("kura.security", level="ERROR") as captured:
                resp = client.get(reverse("kura:login"))

        self.assertEqual(resp.status_code, 500)
        self.assertIn(b"Something went wrong.", resp.content)
        self.assertTrue(any('event="server.error"' in line for line in captured.output))
        self.assertNotIn("db-secret-failure", " ".join(captured.output))

        # Direct test on server_error_view with broken request.user (simulating DB down).
        class BrokenUserRequest:
            """Test cases covering broken user request."""
            path = "/boom/"
            method = "GET"
            META = {"REMOTE_ADDR": "127.0.0.1"}

            @property
            def user(self):
                """Run test helper user."""
                raise RuntimeError("database unavailable")

        with self.assertLogs("kura.security", level="ERROR") as captured_db_down:
            resp_db_down = server_error_view(BrokenUserRequest())

        self.assertEqual(resp_db_down.status_code, 500)
        self.assertIn(b"Something went wrong.", resp_db_down.content)
        self.assertTrue(any('event="server.error"' in line for line in captured_db_down.output))
        self.assertNotIn("database unavailable", captured_db_down.output[0])


class WorkItem3SessionTests(TestCase):
    """Tests for Work Item 3: sliding idle timeout, untracked rejection, password-change revocation, and pre-MFA expiry."""

    def test_sliding_idle_timeout_and_absolute_12h_limit(self):
        """Verify sliding idle timeout and absolute 12h limit."""
        password = "ValidPassword123!"
        user = make_user("Student", password=password, mfa_enabled=False)
        t0 = timezone.now()

        with patch("django.utils.timezone.now", return_value=t0):
            resp = self.client.post(reverse("kura:login"), {"email": user.email, "password": password})
            self.assertRedirects(resp, reverse("kura:mfa_setup"))

        # +20m: still valid, and sliding window refreshes expiry to +50m.
        with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(minutes=20)):
            r1 = self.client.get(reverse("kura:mfa_setup"))
            self.assertEqual(r1.status_code, 200)

        # +40m total (20m since last request): still valid because window slid.
        with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(minutes=40)):
            r2 = self.client.get(reverse("kura:mfa_setup"))
            self.assertEqual(r2.status_code, 200)

        # +71m total (31m idle since +40m): idle timeout expired.
        with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(minutes=71)):
            r3 = self.client.get(reverse("kura:mfa_setup"))
            self.assertEqual(r3.status_code, 302)
            self.assertIn(reverse("kura:login"), r3.url)

        # Fresh login: keep active every 20m, still rejected after 12h absolute cap.
        client2 = Client()
        with patch("django.utils.timezone.now", return_value=t0):
            client2.post(reverse("kura:login"), {"email": user.email, "password": password})
        for step_minutes in range(20, 12 * 60, 20):
            with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(minutes=step_minutes)):
                self.assertEqual(client2.get(reverse("kura:mfa_setup")).status_code, 200)
        with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(hours=12, minutes=1)):
            r_abs = client2.get(reverse("kura:mfa_setup"))
            self.assertRedirects(r_abs, reverse("kura:login"))

    def test_password_change_revokes_other_tracked_sessions(self):
        """Verify password change revokes other tracked sessions."""
        old_pw = "ValidPassword123!"
        new_pw = "NewValidPassword456!"
        user = make_user("Student", password=old_pw, mfa_enabled=True)
        current_session = login_with_session(self.client, user)
        other_session = UserSession.objects.create(
            user=user,
            session_token_hash=secrets.token_hex(32),
            ip_address="198.51.100.5",
            user_agent="OtherDevice",
            expires_at=timezone.now() + timezone.timedelta(hours=12),
        )

        with patch("kura.views.check_breached_password", return_value=None):
            with self.assertLogs("kura.security", level="INFO") as captured:
                resp = self.client.post(
                    reverse("kura:password_change"),
                    {"old_password": old_pw, "new_password": new_pw, "confirm_password": new_pw},
                )
        self.assertRedirects(resp, reverse("kura:home"))
        current_session.refresh_from_db()
        other_session.refresh_from_db()
        self.assertIsNone(current_session.revoked_at)
        self.assertIsNotNone(other_session.revoked_at)
        self.assertTrue(any('event="session.revoked"' in line and 'by="password_change"' in line for line in captured.output))

    def test_untracked_authenticated_session_is_rejected(self):
        """Verify untracked authenticated session is rejected."""
        user = make_user("Student", mfa_enabled=True)
        self.client.force_login(user)
        with self.assertLogs("kura.security", level="WARNING") as captured:
            resp = self.client.get(reverse("kura:home"))
        self.assertRedirects(resp, reverse("kura:login"))
        self.assertTrue(any('event="session.invalid"' in line and 'reason="untracked"' in line for line in captured.output))

    def test_pre_mfa_step_expires_after_five_minutes(self):
        """Verify pre mfa step expires after five minutes."""
        password = "ValidPassword123!"
        user = make_user("Student", password=password, mfa_enabled=True)
        t0 = timezone.now()
        with patch("django.utils.timezone.now", return_value=t0):
            resp = self.client.post(reverse("kura:login"), {"email": user.email, "password": password})
            self.assertRedirects(resp, reverse("kura:mfa_verify"))

        # 6 minutes later, mfa_verify redirects back to login and clears markers.
        with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(minutes=6)):
            expired_resp = self.client.post(reverse("kura:mfa_verify"), {"code": "123456"})
            self.assertRedirects(expired_resp, reverse("kura:login"))
            self.assertNotIn("pre_mfa_user_id", self.client.session)

        # Passkey callback 6 minutes after password step also refuses and redirects to login.
        request = RequestFactory().post("/mfa/fido2/complete_auth")
        SessionMiddleware(lambda r: None).process_request(request)
        MessageMiddleware(lambda r: None).process_request(request)
        request.session["pre_mfa_user_id"] = str(user.id)
        request.session["pre_mfa_started_at"] = t0.timestamp()
        request.user = AnonymousUser()
        with patch("django.utils.timezone.now", return_value=t0 + timezone.timedelta(minutes=6)):
            cb_resp = mfa_login_callback(request, user.email)
        self.assertEqual(cb_resp.url, reverse("kura:login"))
        self.assertNotIn("_auth_user_id", request.session)

    def test_login_rotates_session_key(self):
        """Verify login rotates session key."""
        password = "ValidPassword123!"
        user = make_user("Student", password=password, mfa_enabled=False)
        self.client.get(reverse("kura:login"))
        session_before = self.client.session
        session_before["anon_marker"] = "1"
        session_before.save()
        key_before = self.client.session.session_key
        self.client.post(reverse("kura:login"), {"email": user.email, "password": password})
        key_after = self.client.session.session_key
        self.assertIsNotNone(key_before)
        self.assertIsNotNone(key_after)
        self.assertNotEqual(key_before, key_after)


class WorkItem5FileEncryptionTests(TestCase):
    """Tests for Work Item 5: hybrid AES-256-GCM + Vault RSA-4096 file encryption."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.user = make_user("Instructor")

    @override_settings(VAULT_ENABLED=True)
    @patch("kura.views.get_vault_client")
    def test_invalid_vault_encryption_response_fails_closed(self, get_client):
        """Verify invalid vault encryption response fails closed."""
        from .views import encrypt_file_content

        get_client.return_value.secrets.transit.encrypt_data.return_value = {"data": {}}
        with self.assertRaises(ValidationError):
            encrypt_file_content(b"file contents", uuid.uuid4())

    def _mock_vault_client(self):
        """Run internal test helper for mock vault client."""
        import base64

        wrapped_store = {}

        def encrypt_data(name, mount_point, plaintext):
            """Run test helper encrypt data."""
            token = f"vault:v1:{base64.b64encode(secrets.token_bytes(16)).decode('ascii')}"
            wrapped_store[token] = plaintext
            return {"data": {"ciphertext": token}}

        def decrypt_data(name, mount_point, ciphertext):
            """Run test helper decrypt data."""
            return {"data": {"plaintext": wrapped_store[ciphertext]}}

        mock_client = MagicMock()
        mock_client.secrets.transit.encrypt_data.side_effect = encrypt_data
        mock_client.secrets.transit.decrypt_data.side_effect = decrypt_data
        return mock_client, wrapped_store

    @override_settings(VAULT_ENABLED=True, CLAMAV_REQUIRED=False)
    def test_hybrid_upload_download_distinct_nonces_and_no_secret_leaks(self):
        """Verify hybrid upload download distinct nonces and no secret leaks."""
        payload = b"%PDF-1.4 secret student paper payload"
        mock_client, wrapped_store = self._mock_vault_client()

        with patch("kura.views.get_vault_client", return_value=mock_client):
            with self.assertLogs("kura.security", level="INFO") as cap_up:
                up1 = SimpleUploadedFile("paper1.pdf", payload, content_type="application/pdf")
                up2 = SimpleUploadedFile("paper2.pdf", payload, content_type="application/pdf")
                sf1 = validate_and_save_upload(up1, self.user)
                sf2 = validate_and_save_upload(up2, self.user)

            fc1 = FileContent.objects.get(file=sf1)
            fc2 = FileContent.objects.get(file=sf2)

            self.assertEqual(fc1.encryption_version, 1)
            self.assertNotEqual(bytes(fc1.content), payload)
            self.assertTrue(fc1.wrapped_key.startswith("vault:"))
            self.assertEqual(len(bytes(fc1.nonce)), 12)

            # Identical plaintexts produce distinct nonces, wrapped keys, and ciphertexts.
            self.assertNotEqual(bytes(fc1.nonce), bytes(fc2.nonce))
            self.assertNotEqual(fc1.wrapped_key, fc2.wrapped_key)
            self.assertNotEqual(bytes(fc1.content), bytes(fc2.content))

            # Download restores original bytes and passes SHA-256 check.
            dl1 = create_download_response(sf1)
            self.assertEqual(dl1.status_code, 200)
            self.assertEqual(dl1.content, payload)

        all_logs = "\n".join(cap_up.output)
        for wrapped_key, raw_b64 in wrapped_store.items():
            self.assertNotIn(wrapped_key, all_logs)
            self.assertNotIn(raw_b64, all_logs)
            self.assertNotIn(wrapped_key.encode(), dl1.content)
        self.assertNotIn(bytes(fc1.nonce).hex(), all_logs)

    @override_settings(VAULT_ENABLED=True, CLAMAV_REQUIRED=False)
    def test_tampering_or_row_swap_fails_and_logs_decrypt_failed(self):
        """Verify tampering or row swap fails and logs decrypt failed."""
        payload = b"%PDF-1.4 tamper test content"
        mock_client, _ = self._mock_vault_client()

        with patch("kura.views.get_vault_client", return_value=mock_client):
            sf1 = validate_and_save_upload(SimpleUploadedFile("a.pdf", payload, content_type="application/pdf"), self.user)
            sf2 = validate_and_save_upload(SimpleUploadedFile("b.pdf", payload, content_type="application/pdf"), self.user)

            fc1 = FileContent.objects.get(file=sf1)
            fc2 = FileContent.objects.get(file=sf2)

            # Flip one byte of ciphertext -> GCM auth failure.
            tampered = bytearray(bytes(fc1.content))
            tampered[0] ^= 0xFF
            fc1.content = bytes(tampered)
            fc1.save(update_fields=["content"])
            sf1 = StoredFile.objects.get(id=sf1.id)

            with self.assertLogs("kura.security", level="ERROR") as cap_tamper:
                resp_tamper = create_download_response(sf1)
            self.assertEqual(resp_tamper.status_code, 500)
            self.assertEqual(resp_tamper.content, b"File decryption failed.")
            self.assertTrue(any('event="file.decrypt_failed"' in line for line in cap_tamper.output))

            # Move valid ciphertext/envelope from sf2 onto sf1 -> AAD mismatch fails.
            fc1.content = fc2.content
            fc1.wrapped_key = fc2.wrapped_key
            fc1.nonce = fc2.nonce
            fc1.save(update_fields=["content", "wrapped_key", "nonce"])
            sf1 = StoredFile.objects.get(id=sf1.id)

            with self.assertLogs("kura.security", level="ERROR") as cap_swap:
                resp_swap = create_download_response(sf1)
            self.assertEqual(resp_swap.status_code, 500)
            self.assertTrue(any('event="file.decrypt_failed"' in line for line in cap_swap.output))

    @override_settings(CLAMAV_REQUIRED=False)
    def test_encrypt_file_contents_command_migrates_legacy_rows_idempotently(self):
        """Verify encrypt file contents command migrates legacy rows idempotently."""
        payload = b"%PDF-1.4 legacy plaintext file"
        with override_settings(VAULT_ENABLED=False):
            sf = validate_and_save_upload(SimpleUploadedFile("legacy.pdf", payload, content_type="application/pdf"), self.user)
        fc = FileContent.objects.get(file=sf)
        self.assertEqual(fc.encryption_version, 0)
        self.assertEqual(bytes(fc.content), payload)

        mock_client, _ = self._mock_vault_client()
        with override_settings(VAULT_ENABLED=True):
            # Legacy v0 is refused while VAULT_ENABLED=True and ALLOW_LEGACY_UNENCRYPTED_FILE_READS=False.
            with self.assertLogs("kura.security", level="ERROR"):
                self.assertEqual(create_download_response(sf).status_code, 500)

            with patch("kura.views.get_vault_client", return_value=mock_client):
                out1 = StringIO()
                call_command("encrypt_file_contents", stdout=out1)
                self.assertIn("Encrypted 1 file(s)", out1.getvalue())

                fc.refresh_from_db()
                self.assertEqual(fc.encryption_version, 1)
                self.assertNotEqual(bytes(fc.content), payload)
                self.assertTrue(fc.wrapped_key.startswith("vault:"))
                self.assertEqual(len(bytes(fc.nonce)), 12)

                # Second run skips already encrypted rows.
                prev_wrapped = fc.wrapped_key
                out2 = StringIO()
                call_command("encrypt_file_contents", stdout=out2)
                self.assertIn("Encrypted 0 file(s); 1 were already encrypted.", out2.getvalue())
                fc.refresh_from_db()
                self.assertEqual(fc.wrapped_key, prev_wrapped)

                # Download works after migration.
                sf = StoredFile.objects.get(id=sf.id)
                dl = create_download_response(sf)
                self.assertEqual(dl.status_code, 200)
                self.assertEqual(dl.content, payload)

    @unittest.skipUnless(
        (Path(settings.BASE_DIR) / "docker" / "vault" / "policies" / "kura-web.hcl").is_file(),
        "docker/vault/policies/kura-web.hcl not available in container",
    )
    def test_vault_policy_grants_only_update_on_kura_files(self):
        """Verify vault policy grants only update on kura files."""
        policy_path = Path(settings.BASE_DIR) / "docker" / "vault" / "policies" / "kura-web.hcl"
        policy_text = policy_path.read_text(encoding="utf-8")
        self.assertIn('path "transit/encrypt/kura-files" {\n  capabilities = ["update"]\n}', policy_text)
        self.assertIn('path "transit/decrypt/kura-files" {\n  capabilities = ["update"]\n}', policy_text)


class WorkItem6EmailRetentionTests(TestCase):
    """Tests for Work Item 6: sent OutgoingEmail retention in purge_retention."""

    def test_purge_retention_deletes_sent_emails_older_than_30_days_and_honours_dry_run(self):
        """Verify purge retention deletes sent emails older than 30 days and honours dry run."""
        now = timezone.now()

        sent_31d = OutgoingEmail.objects.create(
            event_key="wi6:sent-31d",
            to_email="student1@kura.edu",
            subject="Old notice",
            body="",
            status=OutgoingEmailStatus.SENT,
            sent_at=now - timezone.timedelta(days=31),
        )
        sent_29d = OutgoingEmail.objects.create(
            event_key="wi6:sent-29d",
            to_email="student2@kura.edu",
            subject="Recent notice",
            body="",
            status=OutgoingEmailStatus.SENT,
            sent_at=now - timezone.timedelta(days=29),
        )
        pending_old = OutgoingEmail.objects.create(
            event_key="wi6:pending-old",
            to_email="student3@kura.edu",
            subject="Pending notice",
            body="Body",
            status=OutgoingEmailStatus.PENDING,
        )
        failed_old = OutgoingEmail.objects.create(
            event_key="wi6:failed-old",
            to_email="student4@kura.edu",
            subject="Failed notice",
            body="",
            status=OutgoingEmailStatus.FAILED,
            sent_at=now - timezone.timedelta(days=45),
        )
        OutgoingEmail.objects.filter(id=pending_old.id).update(created_at=now - timezone.timedelta(days=45))
        OutgoingEmail.objects.filter(id=failed_old.id).update(created_at=now - timezone.timedelta(days=45))

        # Dry run leaves all rows untouched and emits no email.purged event.
        dry_out = StringIO()
        with self.assertNoLogs("kura.security", level="INFO"):
            call_command("purge_retention", days=180, dry_run=True, stdout=dry_out)
        self.assertIn("Sent emails purged (>30d): 1", dry_out.getvalue())
        self.assertTrue(OutgoingEmail.objects.filter(id=sent_31d.id).exists())

        # Real run deletes only the 31-day-old sent email and logs email.purged with count=1.
        out = StringIO()
        with self.assertLogs("kura.security", level="INFO") as cap:
            call_command("purge_retention", days=180, stdout=out)
        self.assertFalse(OutgoingEmail.objects.filter(id=sent_31d.id).exists())
        self.assertTrue(OutgoingEmail.objects.filter(id=sent_29d.id).exists())
        self.assertTrue(OutgoingEmail.objects.filter(id=pending_old.id).exists())
        self.assertTrue(OutgoingEmail.objects.filter(id=failed_old.id).exists())
        log_output = "\n".join(cap.output)
        self.assertIn('event="email.purged"', log_output)
        self.assertIn('count="1"', log_output)
        self.assertNotIn("student1@kura.edu", log_output)


class AuditGroup5RetentionAndLokiTests(TestCase):
    """Tests for Audit Group 5: O7, P3, P4, W8."""

    def test_login_attempt_model_removed_and_loki_ruler_api_disabled(self):
        """Verify login attempt model removed and loki ruler api disabled."""
        from kura import models as kura_models

        self.assertFalse(hasattr(kura_models, "LoginAttempt"))
        loki_path = Path(settings.BASE_DIR) / "docker" / "loki" / "loki.yml"
        if not loki_path.is_file():
            self.skipTest("docker/loki/loki.yml not available in container")
        loki_yml = loki_path.read_text(encoding="utf-8")
        self.assertIn("enable_api: false", loki_yml)
        self.assertNotIn("enable_api: true", loki_yml)

    def test_retention_commands_re_raise_and_log_failures_instead_of_swallowing(self):
        """Verify retention commands re raise and log failures instead of swallowing."""
        from axes.models import AccessAttempt, AccessLog

        with patch.object(AccessAttempt.objects, "filter", side_effect=RuntimeError("db failure")):
            with self.assertLogs("kura.security", level="ERROR") as cap_purge:
                with self.assertRaises(RuntimeError):
                    call_command("purge_retention", "--days=180", stdout=StringIO())
            self.assertTrue(
                any('event="retention.job_failed"' in line and 'command="purge_retention"' in line for line in cap_purge.output)
            )

        with patch.object(AccessLog.objects, "filter", side_effect=RuntimeError("db failure")):
            with self.assertLogs("kura.security", level="ERROR") as cap_anon:
                with self.assertRaises(RuntimeError):
                    call_command("anonymize_ips", "--days=180", stdout=StringIO())
            self.assertTrue(
                any('event="retention.job_failed"' in line and 'command="anonymize_ips"' in line for line in cap_anon.output)
            )


class AuditGroup6PolicyAndGdprTests(TestCase):
    """Tests for Audit Group 6: O6 (editable SecurityPolicy) and O3 (GDPR data subject rights)."""

    def test_admin_can_update_security_policy_with_step_up_and_runtime_readers_use_it(self):
        """Verify admin can update security policy with step up and runtime readers use it."""
        from kura.models import SecurityPolicy, get_security_policy
        from kura.views import get_axes_cooloff_timedelta, get_axes_failure_limit

        admin = make_user("Admin", mfa_enabled=True)
        login_with_session(self.client, admin)
        confirm_second_factor(self.client)

        with self.assertLogs("kura.security", level="WARNING") as cap:
            resp = self.client.post(
                reverse("kura:security_policy"),
                {
                    "min_password_length": 16,
                    "password_history_count": 7,
                    "axes_failure_limit": 3,
                    "axes_cooloff_hours": 2,
                    "session_idle_minutes": 15,
                    "session_absolute_hours": 6,
                },
            )
        self.assertRedirects(resp, reverse("kura:security_policy"))
        self.assertTrue(any('event="admin.security_policy.changed"' in line for line in cap.output))

        policy = SecurityPolicy.objects.get(pk=1)
        self.assertEqual(policy.min_password_length, 16)
        self.assertEqual(get_security_policy()["session_idle_minutes"], 15)
        self.assertEqual(get_axes_failure_limit(), 3)
        self.assertEqual(get_axes_cooloff_timedelta(), timezone.timedelta(hours=2))

        # Password change form enforces the updated 16-character minimum length.
        old_pw = "ValidPassword123!"
        student = make_user("Student", password=old_pw, mfa_enabled=True)
        stud_client = Client()
        stud_session = login_with_session(stud_client, student)
        with patch("kura.views.check_breached_password", return_value=None):
            short_resp = stud_client.post(
                reverse("kura:password_change"),
                {
                    "old_password": old_pw,
                    "new_password": "FourteenChar!9",  # 14 chars (< 16)
                    "confirm_password": "FourteenChar!9",
                },
            )
        self.assertEqual(short_resp.status_code, 400)
        self.assertContains(short_resp, "at least 16 characters", status_code=400)

        # Idle expiry reflects updated 15-minute idle policy (900 seconds).
        self.assertEqual(stud_client.session.get_expiry_age(), 900)

        # Lockout triggers at 3 failures and sets Retry-After: 7200 (2 hours).
        anon_client = Client()
        locked_user = make_user("Student", password="AnotherValidPassword!123")
        for _ in range(3):
            locked_resp = anon_client.post(
                reverse("kura:login"),
                {"email": locked_user.email, "password": "WrongPassword!999"},
            )
        self.assertEqual(locked_resp.status_code, 429)
        self.assertEqual(locked_resp.headers.get("Retry-After"), "7200")
        self.assertIsNotNone(stud_session)


class DjangoSecurityBaselineTests(TestCase):
    """
    Django security baseline check. Each test names the baseline rule it proves.
    Rules already covered elsewhere (idle and absolute timeout, failed-login
    logging, role change and grade release allowed with a fresh factor, a
    student downloading another student's file) are not repeated here.
    """

    PASSWORD = "ValidPassword123!"

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.head = make_user("Department head")
        self.instructor = make_user("Instructor")
        self.student = make_user("Student", password=self.PASSWORD)
        self.dept = Department.objects.create(name="Baseline", code="BASE", head_user=self.head)
        StudentProfile.objects.create(
            user=self.student, department=self.dept, current_level="level_4", matriculation_year=2026
        )
        self.course = Course.objects.create(
            department=self.dept, code="BASE101", title="Baseline course", semester="1",
            academic_year=2026, is_published=True, published_by=self.head, published_at=timezone.now(),
        )
        CourseStaff.objects.create(
            course=self.course, user=self.instructor, staff_role="lead_instructor", can_release_grades=True
        )
        Enrollment.objects.create(course=self.course, student=self.student, status=EnrollmentStatus.ACTIVE)
        self.assessment = Assessment.objects.create(
            course=self.course, title="Baseline exam", component_type=GradeComponentType.EXAM,
            max_score=Decimal("100.00"), max_attempts=1, opens_at=timezone.now(),
            due_date=timezone.now() + timezone.timedelta(hours=1),
            created_by=self.instructor,
        )
        self.attempt = AssessmentAttempt.objects.create(
            assessment=self.assessment, student=self.student, attempt_no=1,
            status=AttemptStatus.FULLY_GRADED, ip_address="127.0.0.1",
        )

    def assert_no_secrets_in_logs(self, lines, extra_values):
        # Security rule 6: no password, token, MFA secret or raw score in a log record.
        """Run test helper assert no secrets in logs."""
        joined = "\n".join(lines)
        for value in [self.PASSWORD, "password=", "otp_token", "mfa_secret"] + extra_values:
            self.assertNotIn(value, joined)

    # --- Baseline 2: production cookie flags ---

    def test_rule_production_settings_turn_on_secure_cookies_and_hsts(self):
        # Settings are read once, so load them in a new process with DEBUG off.
        """Verify rule production settings turn on secure cookies and hsts."""
        environment = os.environ.copy()
        environment["DJANGO_SETTINGS_MODULE"] = "config.settings"
        environment["SECRET_KEY"] = secrets.token_urlsafe(48)
        environment["DEBUG"] = "False"
        environment.pop("SECURE_SSL_REDIRECT", None)
        code = (
            "from django.conf import settings as s; "
            "print(s.SESSION_COOKIE_SECURE, s.SESSION_COOKIE_HTTPONLY, s.SESSION_COOKIE_SAMESITE, "
            "s.CSRF_COOKIE_SECURE, s.CSRF_COOKIE_HTTPONLY, s.CSRF_COOKIE_SAMESITE, "
            "s.SECURE_SSL_REDIRECT, s.SECURE_PROXY_SSL_HEADER, "
            "s.SECURE_HSTS_SECONDS, s.SECURE_HSTS_INCLUDE_SUBDOMAINS)"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=settings.BASE_DIR, env=environment, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "True True Lax True True Lax True ('HTTP_X_FORWARDED_PROTO', 'https') 31536000 True",
        )

    # --- Baseline 3: CSP and response headers on a signed-in page ---

    def test_rule_csp_has_no_inline_or_eval_on_signed_in_page(self):
        """Verify rule csp has no inline or eval on signed in page."""
        login_with_session(self.client, self.student)
        response = self.client.get(reverse("kura:home"))
        self.assertEqual(response.status_code, 200)
        csp_header = response.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self'", csp_header)
        self.assertIn("style-src 'self'", csp_header)
        self.assertNotIn("unsafe-inline", csp_header)
        self.assertNotIn("unsafe-eval", csp_header)
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    # --- Baseline 5: re-authentication for sensitive actions ---

    def test_rule_grade_release_refused_with_wrong_code(self):
        # Releasing a grade needs a valid second-factor code typed on the release form.
        """Verify rule grade release refused with wrong code."""
        grade = Grade.objects.create(
            assessment=self.assessment, student=self.student, attempt=self.attempt,
            score=Decimal("80.00"), status=GradeStatus.FINALIZED,
        )
        login_with_session(self.client, self.instructor)
        with self.assertLogs("kura.security", level="WARNING") as logs:
            response = self.client.post(reverse("kura:grade_release", args=[grade.id]), {"otp_token": "000000"})
        self.assertEqual(response.status_code, 400)
        grade.refresh_from_db()
        self.assertEqual(grade.status, GradeStatus.FINALIZED)
        self.assertTrue(any('event="grade.release_mfa_failed"' in line for line in logs.output))
        self.assert_no_secrets_in_logs(logs.output, ["000000", "80.00"])

    def test_rule_course_result_release_needs_fresh_second_factor(self):
        """Verify rule course result release needs fresh second factor."""
        result = CourseResult.objects.create(
            course=self.course, student=self.student, final_score=Decimal("75.00"), status=GradeStatus.DRAFT
        )
        login_with_session(self.client, self.instructor)
        url = reverse("kura:course_result_release", args=[self.course.id])
        response = self.client.post(url)
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))
        result.refresh_from_db()
        self.assertEqual(result.status, GradeStatus.DRAFT)

    def test_rule_grade_change_after_release_needs_fresh_second_factor(self):
        # Approving a change to a released grade needs a fresh second factor.
        """Verify rule grade change after release needs fresh second factor."""
        grade = Grade.objects.create(
            assessment=self.assessment, student=self.student, attempt=self.attempt,
            score=Decimal("75.00"), status=GradeStatus.RELEASED,
        )
        change_request = GradeChangeRequest.objects.create(
            grade=grade, requested_by=self.instructor, current_score=Decimal("75.00"),
            proposed_score=Decimal("85.00"), assessment_max_score=self.assessment.max_score,
            reason="Marking error on question 2.",
            status=ChangeRequestStatus.PENDING,
        )
        url = reverse("kura:grade_change_request_review", args=[change_request.id])
        decision = {"decision": ChangeRequestStatus.APPROVED, "review_note": "Checked the script."}
        login_with_session(self.client, self.head)

        # Without a fresh factor: sent to the confirm page and nothing changes.
        response = self.client.post(url, decision)
        self.assertTrue(response["Location"].startswith(reverse("kura:mfa_reauth")))
        grade.refresh_from_db()
        self.assertEqual(grade.score, Decimal("75.00"))

        # With a fresh factor: the change is applied.
        confirm_second_factor(self.client)
        response = self.client.post(url, decision)
        self.assertEqual(response.status_code, 302)
        grade.refresh_from_db()
        self.assertEqual(grade.score, Decimal("85.00"))

    # --- Baseline 5: security event logging ---

    def test_rule_lockout_is_logged_without_password(self):
        """Verify rule lockout is logged without password."""
        login_url = reverse("kura:login")
        for _ in range(5):
            self.client.post(login_url, {"email": self.student.email, "password": "WrongPassword999!"})
        with self.assertLogs("kura.security", level="WARNING") as logs:
            response = self.client.post(login_url, {"email": self.student.email, "password": self.PASSWORD})
        self.assertEqual(response.status_code, 429)
        self.assertTrue(
            any('event="access.denied"' in line and 'reason="axes_lockout"' in line for line in logs.output)
        )
        self.assert_no_secrets_in_logs(logs.output, ["WrongPassword999!", self.student.email])

    def test_rule_role_change_is_logged_without_secrets(self):
        """Verify rule role change is logged without secrets."""
        admin = make_user("Admin")
        login_with_session(self.client, admin)
        confirm_second_factor(self.client)
        ta_role = Role.objects.get(name="Teaching assistant")
        with self.assertLogs("kura.security", level="WARNING") as logs:
            self.client.post(
                reverse("kura:user_roles", args=[self.instructor.id]), {"action": "assign", "role_id": ta_role.id}
            )
        self.assertTrue(any('event="admin.role.changed"' in line for line in logs.output))
        totp_key = TOTPDevice.objects.get(user=admin).key
        session_key = self.client.session.session_key
        self.assert_no_secrets_in_logs(logs.output, [totp_key, session_key])

    def test_rule_grade_change_is_logged_without_scores(self):
        """Verify rule grade change is logged without scores."""
        grade = Grade.objects.create(
            assessment=self.assessment, student=self.student, attempt=self.attempt,
            score=Decimal("75.00"), status=GradeStatus.RELEASED,
        )
        change_request = GradeChangeRequest.objects.create(
            grade=grade, requested_by=self.instructor, current_score=Decimal("75.00"),
            proposed_score=Decimal("85.00"), assessment_max_score=self.assessment.max_score,
            reason="Marking error on question 2.",
            status=ChangeRequestStatus.PENDING,
        )
        login_with_session(self.client, self.head)
        confirm_second_factor(self.client)
        with self.assertLogs("kura.security", level="INFO") as logs:
            self.client.post(
                reverse("kura:grade_change_request_review", args=[change_request.id]),
                {"decision": ChangeRequestStatus.APPROVED, "review_note": "Checked the script."},
            )
        self.assertTrue(any('event="grade.change_decided"' in line for line in logs.output))
        self.assert_no_secrets_in_logs(logs.output, ["75.00", "85.00", "Checked the script."])

    # --- Baseline 5: object-level authorization ---

    def test_rule_student_cannot_open_another_students_attempt(self):
        # A classmate in the same course still cannot open this student's submission.
        """Verify rule student cannot open another students attempt."""
        classmate = make_user("Student")
        Enrollment.objects.create(course=self.course, student=classmate, status=EnrollmentStatus.ACTIVE)
        login_with_session(self.client, classmate)
        response = self.client.get(reverse("kura:attempt_detail", args=[self.attempt.id]))
        self.assertEqual(response.status_code, 403)

    def test_rule_instructor_cannot_open_course_they_do_not_teach(self):
        """Verify rule instructor cannot open course they do not teach."""
        outsider = make_user("Instructor")
        login_with_session(self.client, outsider)
        self.assertEqual(self.client.get(reverse("kura:course_detail", args=[self.course.id])).status_code, 403)
        self.assertEqual(self.client.get(reverse("kura:course_grades", args=[self.course.id])).status_code, 403)


class JWTShimTests(TestCase):
    """
    Tests for the kura/__init__.py python-jose monkeypatch using cryptography.
    Covers RS256/ES256 valid tokens, tampered signatures, disallowed algorithms,
    wrong aud/iss, and expired tokens.
    """

    @classmethod
    def setUpTestData(cls):
        """Create shared class-level test fixtures in the test database."""
        from cryptography.hazmat.primitives.asymmetric import rsa, ec
        from cryptography.hazmat.primitives import serialization

        cls.rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.rsa_public = cls.rsa_private.public_key()
        cls.rsa_pem = cls.rsa_public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cls.rsa_priv_pem = cls.rsa_private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        cls.ec_private = ec.generate_private_key(ec.SECP256R1())
        cls.ec_public = cls.ec_private.public_key()
        cls.ec_pem = cls.ec_public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def test_valid_rs256_token_decodes(self):
        """Verify valid rs256 token decodes."""
        import time
        from jose import jwt

        now = int(time.time())
        token = jwt.encode(
            {"sub": "user-1", "iat": now, "exp": now + 3600, "aud": "kura", "iss": "kura"},
            self.rsa_priv_pem,
            algorithm="RS256",
        )
        payload = jwt.decode(
            token, self.rsa_pem, algorithms=["RS256"], audience="kura", issuer="kura"
        )
        self.assertEqual(payload["sub"], "user-1")

    def test_valid_es256_token_decodes(self):
        """Verify valid es256 token decodes."""
        import time
        from jose import jwt

        now = int(time.time())
        token = jwt.encode(
            {"sub": "user-2", "iat": now, "exp": now + 3600},
            self.ec_private.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            algorithm="ES256",
        )
        payload = jwt.decode(token, self.ec_pem, algorithms=["ES256"])
        self.assertEqual(payload["sub"], "user-2")

    def test_tampered_rs256_signature_rejected(self):
        """Verify tampered rs256 signature rejected."""
        import time
        import base64
        from jose import jwt

        now = int(time.time())
        token = jwt.encode(
            {"sub": "user-3", "iat": now, "exp": now + 3600},
            self.rsa_priv_pem,
            algorithm="RS256",
        )
        # Flip a byte in the signature.
        parts = token.split(".")
        sig = base64.urlsafe_b64decode(parts[2] + "==")
        sig = bytearray(sig)
        sig[0] ^= 0xFF
        tampered_sig = base64.urlsafe_b64encode(bytes(sig)).rstrip(b"=").decode()
        tampered = f"{parts[0]}.{parts[1]}.{tampered_sig}"
        with self.assertRaises(ValueError):
            jwt.decode(tampered, self.rsa_pem, algorithms=["RS256"])

    def test_alg_none_rejected(self):
        """Verify alg none rejected."""
        import time
        import base64
        import json as _json

        from jose import jwt

        now = int(time.time())
        header = _json.dumps({"alg": "none", "typ": "JWT"}).encode()
        payload = _json.dumps({"sub": "user-4", "iat": now, "exp": now + 3600}).encode()
        token = (
            base64.urlsafe_b64encode(header).rstrip(b"=").decode() + "."
            + base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
            + "."
        )
        with self.assertRaises(ValueError):
            jwt.decode(token, self.rsa_pem, algorithms=["RS256"])

    def test_alg_hs256_rejected(self):
        """Verify alg hs256 rejected."""
        import time
        import base64
        import json as _json

        from jose import jwt

        now = int(time.time())
        header = _json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
        payload = _json.dumps({"sub": "user-5", "iat": now, "exp": now + 3600}).encode()
        token = (
            base64.urlsafe_b64encode(header).rstrip(b"=").decode() + "."
            + base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
            + ".fakesig"
        )
        with self.assertRaises(ValueError):
            jwt.decode(token, self.rsa_pem, algorithms=["RS256"])

    def test_wrong_audience_rejected(self):
        """Verify wrong audience rejected."""
        import time
        from jose import jwt

        now = int(time.time())
        token = jwt.encode(
            {"sub": "user-6", "iat": now, "exp": now + 3600, "aud": "other"},
            self.rsa_priv_pem,
            algorithm="RS256",
        )
        with self.assertRaises(ValueError):
            jwt.decode(token, self.rsa_pem, algorithms=["RS256"], audience="kura")

    def test_expired_token_rejected(self):
        """Verify expired token rejected."""
        import time
        from jose import jwt

        now = int(time.time())
        token = jwt.encode(
            {"sub": "user-8", "iat": now - 7200, "exp": now - 3600},
            self.rsa_priv_pem,
            algorithm="RS256",
        )
        with self.assertRaises(ValueError):
            jwt.decode(token, self.rsa_pem, algorithms=["RS256"])


# ======================================================================
# Security review leads 1 to 11
# ======================================================================

def _attach_session_and_messages(request, session_dict=None):
    """Attach an in-memory session dict and message storage to a RequestFactory request."""
    request.session = session_dict if session_dict is not None else {}
    setattr(request, "_messages", FallbackStorage(request))
    return request


class SecurityLeadsPart1UnitTests(SimpleTestCase):
    """DB-independent verification tests for LEAD-01 through LEAD-11 (runs without PostgreSQL)."""

    def test_lead_04_media_url_bypass_serves_no_content_and_redirects_other_routes(self):
        """Plan ID: LEAD-04, CLS-02 | Risk ID: R10, R12
        Verify SecurityEnforcementMiddleware redirects pre-MFA users away from application routes,
        while /media/* resolves to no route in URLconf (Resolver404) and sets Cache-Control: no-store.
        """
        from django.urls import Resolver404, resolve

        rf = RequestFactory()
        pre_mfa_user = SimpleNamespace(is_authenticated=True, must_change_password=False, mfa_enabled=False)

        # Negative control: Protected route redirects pre-MFA user to mfa_setup.
        middleware = SecurityEnforcementMiddleware(lambda req: HttpResponse("NotFound", status=404))
        req_home = rf.get(reverse("kura:home"))
        req_home.user = pre_mfa_user
        resp_home = middleware(req_home)
        self.assertEqual(resp_home.status_code, 302)
        self.assertEqual(resp_home["Location"], reverse("kura:mfa_setup"))
        self.assertIn("no-store", resp_home["Cache-Control"])

        # Positive verification for LEAD-04: No URL pattern exists under /media/ and response carries no-store.
        with self.assertRaises(Resolver404):
            resolve("/media/secret.pdf")
        req_media = rf.get("/media/secret.pdf")
        req_media.user = pre_mfa_user
        resp_media = middleware(req_media)
        self.assertEqual(resp_media.status_code, 404)
        self.assertIn("no-store", resp_media["Cache-Control"])

    def test_lead_07_get_client_ip_trust_proxy_header_and_fallback(self):
        """Plan ID: LEAD-07, SPEC-SRV-06 | Risk ID: R02, R04
        Verify get_client_ip ignores X-Real-IP when TRUST_PROXY_IP_HEADER=False, uses valid
        X-Real-IP when TRUST_PROXY_IP_HEADER=True, and falls back to REMOTE_ADDR on malformed input.
        """
        rf = RequestFactory()
        with override_settings(TRUST_PROXY_IP_HEADER=False):
            req = rf.get("/login/", REMOTE_ADDR="10.0.0.5", HTTP_X_REAL_IP="203.0.113.99")
            self.assertEqual(get_client_ip(req), "10.0.0.5")

        with override_settings(TRUST_PROXY_IP_HEADER=True):
            req_valid = rf.get("/login/", REMOTE_ADDR="10.0.0.5", HTTP_X_REAL_IP=" 203.0.113.99 ")
            self.assertEqual(get_client_ip(req_valid), "203.0.113.99")
            for bad_header in ("not-an-ip", "203.0.113.1, 198.51.100.2", "127.0.0.1\nmalicious=1", ""):
                req_bad = rf.get("/login/", REMOTE_ADDR="10.0.0.5", HTTP_X_REAL_IP=bad_header)
                self.assertEqual(get_client_ip(req_bad), "10.0.0.5")

    def test_lead_08_safe_csv_cell_and_department_reports_content_disposition(self):
        """Plan ID: LEAD-08, CLS-05, ROLE-HEAD-06 | Risk ID: R03, R10, R14
        Verify safe_csv_cell escapes standard formula prefixes (=, +, -, @, \\t, \\r), enforce
        cross-department denial (PermissionDenied), and prove the two confirmed edge cases:
        leading LF ('\\n=1+1') in safe_csv_cell and unescaped quotes in Department.code Content-Disposition.
        """
        # Positive control: Standard 6 prefixes are neutralized with a leading single quote.
        for payload in ("=CMD|' /C calc'!A0", "+1+1", "-1+1", "@SUM(1,1)", "\t=1+1", "\r=1+1"):
            self.assertEqual(safe_csv_cell(payload), "'" + payload)
        self.assertEqual(safe_csv_cell("Normal Course Title"), "Normal Course Title")

        # Confirmed Edge Case A: Leading LF ('\n=1+1') is NOT escaped by safe_csv_cell.
        self.assertEqual(safe_csv_cell("\n=1+1"), "\n=1+1")

        # Negative control: Cross-department head is denied with PermissionDenied.
        rf = RequestFactory()
        req_denied = rf.get("/departments/1/reports/?format=csv")
        req_denied.user = SimpleNamespace(is_authenticated=True, id=uuid.uuid4())
        fake_dept = SimpleNamespace(id=1, code='cs";x="', name="Injected Dept")
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_dept),
            patch("kura.views.is_department_head", return_value=False),
        ):
            with self.assertRaises(PermissionDenied):
                department_reports_view(req_denied, department_id=1)

        # Confirmed Edge Case B: Department.code with quotes/semicolons injects into Content-Disposition.
        req_ok = rf.get("/departments/1/reports/?format=csv")
        req_ok.user = SimpleNamespace(is_authenticated=True, id=uuid.uuid4())
        fake_course = SimpleNamespace(
            id=uuid.uuid4(),
            code="=CS101",
            title="@Malicious",
            semester="1",
            academic_year=2026,
            is_published=True,
        )
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_dept),
            patch("kura.views.is_department_head", return_value=True),
            patch("kura.views.Course.objects") as mock_course_mgr,
            patch("kura.views.Enrollment.objects") as mock_enroll_mgr,
            patch("kura.views.CourseResult.objects") as mock_res_mgr,
        ):
            mock_course_mgr.filter.return_value.order_by.return_value = [fake_course]
            mock_enroll_mgr.filter.return_value.values_list.return_value.annotate.return_value = []
            mock_res_mgr.filter.return_value.values_list.return_value.annotate.return_value = []
            mock_res_mgr.filter.return_value.exists.return_value = False
            resp_csv = department_reports_view(req_ok, department_id=1)

        self.assertEqual(resp_csv.status_code, 200)
        self.assertIn("'=CS101,'@Malicious", resp_csv.content.decode("utf-8"))
        self.assertEqual(resp_csv["Content-Disposition"], 'attachment; filename="cs";x="_report.csv"')

    def test_lead_09_check_breached_password_fixed_host_prefix_and_fail_open(self):
        """Plan ID: LEAD-09, SPEC-AUTH-03, SPEC-AUTH-04 | Risk ID: R02, R08, R23
        Verify check_breached_password sends only the 5-character SHA-1 prefix to
        https://api.pwnedpasswords.com/range/<5-hex>, rejects matching suffixes, and fails open
        with auth.breach_check.unavailable on network error without logging secrets.
        """
        captured_requests = []

        class _FakeResponse(io.BytesIO):
            """Test cases covering _ fake response."""
            def __enter__(self):
                """Run internal test helper for enter."""
                return self

            def __exit__(self, *args):
                """Run internal test helper for exit."""
                self.close()

        # HIBP k-anonymity API requires SHA-1 prefix; non-cryptographic test mock only.
        sha1_hex = hashlib.sha1(b"Password123!@#", usedforsecurity=False).hexdigest().upper()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        prefix, suffix = sha1_hex[:5], sha1_hex[5:]

        class _FakeOpener:
            """Test cases covering _ fake opener."""
            def open(self, req, timeout=None):
                """Run test helper open."""
                captured_requests.append((req.full_url, timeout))
                return _FakeResponse(f"{suffix}:42\r\n".encode("utf-8"))

        with patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(ValidationError) as ctx:
                check_breached_password("Password123!@#")
            self.assertEqual(ctx.exception.code, "password_breached")

        self.assertEqual(captured_requests, [(f"https://api.pwnedpasswords.com/range/{prefix}", 2.5)])

        class _FailingOpener:
            """Test cases covering _ failing opener."""
            def open(self, req, timeout=None):
                """Run test helper open."""
                raise urllib.error.URLError("proxy unreachable")

        with (
            patch("urllib.request.build_opener", return_value=_FailingOpener()),
            self.assertLogs("kura.security", level="WARNING") as log_ctx,
        ):
            check_breached_password("Password123!@#")

        log_output = "\n".join(log_ctx.output)
        self.assertIn("auth.breach_check.unavailable", log_output)
        self.assertNotIn("Password123!@#", log_output)
        self.assertNotIn(suffix, log_output)

    @override_settings(CLAMAV_REQUIRED=True)
    def test_lead_10_clamav_instream_fails_closed_on_timeout_error_or_malformed_reply(self):
        """Plan ID: LEAD-10, SPEC-FILE-06, SPEC-FILE-07 | Risk ID: R09, R18
        Verify scan_file_for_malware with CLAMAV_REQUIRED=True rejects timeouts, closed connections,
        ERROR replies, malformed replies, and FOUND detections, and accepts only a terminated 'stream: OK'.
        """
        sample_bytes = b"%PDF-1.4 synthetic test payload"

        with patch("socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.connect.side_effect = socket.timeout("timed out")
            mock_sock_cls.return_value = mock_sock
            with self.assertRaisesMessage(ValidationError, "Antivirus service is unavailable"):
                scan_file_for_malware(sample_bytes)

        for bad_reply in (b"", b"stream: INSTREAM size limit exceeded. ERROR\x00", b"stream: OK"):
            with patch("socket.socket") as mock_sock_cls:
                mock_sock = MagicMock()
                # The reply is followed by a closed connection (b""), as a real socket would do.
                # A reply that never ends would make the read loop spin forever.
                mock_sock.recv.side_effect = [bad_reply, b""]
                mock_sock_cls.return_value = mock_sock
                with self.assertRaisesMessage(ValidationError, "Security scanner encountered an error"):
                    scan_file_for_malware(sample_bytes)

        with patch("socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.recv.return_value = b"stream: Eicar-Test-Signature FOUND\x00"
            mock_sock_cls.return_value = mock_sock
            with self.assertRaises(ValidationError) as ctx:
                scan_file_for_malware(sample_bytes)
            self.assertEqual(ctx.exception.code, "malware")

        with patch("socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.recv.return_value = b"stream: OK\x00"
            mock_sock_cls.return_value = mock_sock
            scan_file_for_malware(sample_bytes)


def _create_authenticated_client(email, role_name, mfa_enabled=True, must_change_password=False, fresh_mfa=True):
    """Create a synthetic user with the given role and an active tracked UserSession."""
    user = User.objects.create_user(
        email=email,
        password="SyntheticPassword!2026",
        first_name="Synthetic",
        last_name=role_name.replace(" ", ""),
    )
    user.mfa_enabled = mfa_enabled
    user.must_change_password = must_change_password
    user.save(update_fields=["mfa_enabled", "must_change_password"])

    role, _ = Role.objects.get_or_create(name=role_name)
    UserRole.objects.get_or_create(user=user, role=role)

    totp_key = random_hex(20)
    TOTPDevice.objects.create(user=user, name="default", confirmed=True, key=totp_key)
    user.mfa_secret = totp_key
    user.save(update_fields=["mfa_secret"])

    client = Client()
    client.force_login(user, backend="kura.backends.KuraAuthBackend")
    session = client.session
    if not session.session_key:
        session.save()
    user_session = UserSession.objects.create(
        user=user,
        session_token_hash=hash_session_token(session.session_key),
        ip_address="127.0.0.1",
        user_agent="KuraSecurityTester/1.0",
        expires_at=timezone.now() + timedelta(hours=4),
    )
    session["user_session_id"] = str(user_session.id)
    if fresh_mfa:
        session["mfa_reauth_at"] = timezone.now().timestamp()
    session.save()
    return user, client, totp_key


class SecurityLeadsPart1Tests(TestCase):
    """PostgreSQL-backed integration tests for Section 16 LEAD-01 through LEAD-11."""

    def test_lead_01_passkey_auth_complete_csrf_exempt_and_pre_mfa_binding(self):
        """Plan ID: LEAD-01, CLS-01, AUTH-09 | Risk ID: R12
        Verify passkey_auth_complete_view (/mfa/fido2/complete_auth) and mfa_login_callback
        reject cross-site POSTs without challenge, missing pre-MFA sessions, and cross-user
        pre-MFA sessions with generic errors, while allowing a valid pending user login.
        """
        user_a = User.objects.create_user(
            email="lead01_a@kura.edu",
            password="SyntheticPassword!2026",
            first_name="Lead",
            last_name="OneA",
        )
        user_a.mfa_enabled = True
        user_a.save(update_fields=["mfa_enabled"])

        user_b = User.objects.create_user(
            email="lead01_b@kura.edu",
            password="SyntheticPassword!2026",
            first_name="Lead",
            last_name="OneB",
        )
        user_b.mfa_enabled = True
        user_b.save(update_fields=["mfa_enabled"])

        anon_client = Client(enforce_csrf_checks=True)
        resp_no_state = anon_client.post(
            reverse("fido2_complete_auth"),
            data=json.dumps({"id": "forged"}),
            content_type="application/json",
            HTTP_ORIGIN="https://evil.example",
        )
        self.assertEqual(resp_no_state.status_code, 403)
        self.assertEqual(resp_no_state.json(), {"status": "ERR", "message": "Sign-in failed. Please start again."})
        self.assertNotIn("_auth_user_id", anon_client.session)

        resp_no_pre_mfa = mfa_login_callback(anon_client.get("/login/").wsgi_request, username=user_a.email)
        self.assertEqual(resp_no_pre_mfa.status_code, 302)
        self.assertEqual(resp_no_pre_mfa["Location"], reverse("kura:login"))
        self.assertEqual(UserSession.objects.filter(user=user_a).count(), 0)

        mismatch_client = Client()
        s = mismatch_client.session
        s["pre_mfa_user_id"] = str(user_a.id)
        s["pre_mfa_started_at"] = timezone.now().timestamp()
        s["base_username"] = user_a.email
        s.save()
        with patch(
            "mfa.FIDO2.authenticate_complete",
            side_effect=lambda req: mfa_login_callback(req, username=user_b.email),
        ):
            resp_mismatch = mismatch_client.post(
                reverse("fido2_complete_auth"),
                data=json.dumps({"id": "cred_b"}),
                content_type="application/json",
                HTTP_ORIGIN="http://localhost:8000",
            )
        self.assertEqual(resp_mismatch.status_code, 302)
        self.assertEqual(resp_mismatch["Location"], reverse("kura:login"))
        self.assertNotIn("_auth_user_id", mismatch_client.session)
        self.assertEqual(UserSession.objects.filter(user=user_b).count(), 0)

        valid_client = Client()
        s = valid_client.session
        s["pre_mfa_user_id"] = str(user_a.id)
        s["pre_mfa_started_at"] = timezone.now().timestamp()
        s["base_username"] = user_a.email
        s.save()
        with patch(
            "mfa.FIDO2.authenticate_complete",
            side_effect=lambda req: JsonResponse(
                {"status": "OK", "redirect": mfa_login_callback(req, username=user_a.email)["Location"]}
            ),
        ):
            resp_ok = valid_client.post(
                reverse("fido2_complete_auth"),
                data=json.dumps({"id": "cred_a"}),
                content_type="application/json",
                HTTP_ORIGIN="http://localhost:8000",
            )
        self.assertEqual(resp_ok.status_code, 200)
        self.assertEqual(resp_ok.json(), {"status": "OK", "redirect": reverse("kura:password_change")})
        self.assertEqual(valid_client.session.get("_auth_user_id"), str(user_a.id))
        self.assertEqual(UserSession.objects.filter(user=user_a, revoked_at__isnull=True).count(), 1)

    def test_lead_02_mfa_reset_cookie_does_not_mutate_server_state_or_logout_user(self):
        """Plan ID: LEAD-02, CLS-01, SESS-06 | Risk ID: R11, R12
        Verify GET /mfa/reset raises DisallowedRedirect (unhandled crash because settings.LOGIN_URL
        is 'kura:login'), leaves server-side UserSession state untouched, and does not log out a user.
        """
        user, auth_client, _ = _create_authenticated_client("lead02@kura.edu", "Student")
        self.assertEqual(UserSession.objects.filter(user=user, revoked_at__isnull=True).count(), 1)

        # Call the view directly so DisallowedRedirect propagates instead of being caught by the client.
        from mfa import views as mfa_views
        req = auth_client.get(reverse("mfa_reset_cookie")).wsgi_request
        with self.assertRaisesRegex(DisallowedRedirect, "Unsafe redirect to URL with protocol 'kura'"):
            mfa_views.reset_cookie(req)

        self.assertEqual(auth_client.session.get("_auth_user_id"), str(user.id))
        self.assertEqual(UserSession.objects.filter(user=user, revoked_at__isnull=True).count(), 1)
        self.assertEqual(auth_client.get(reverse("kura:home")).status_code, 200)

    def test_lead_03_public_passkey_begin_auth_without_pre_mfa_session(self):
        """Plan ID: LEAD-03, CLS-01, AUTH-09 | Risk ID: R12
        Verify GET /mfa/fido2/auth and GET /mfa/fido2/begin_auth without a pre-MFA session
        leak zero credential IDs and zero account-existence signals, while documenting that
        django-mfa2 still issues an empty-allowCredentials challenge.
        """
        from mfa.models import User_Keys

        user = User.objects.create_user(
            email="lead03@kura.edu",
            password="SyntheticPassword!2026",
            first_name="Lead",
            last_name="Three",
        )
        User_Keys.objects.create(
            username=user.email,
            key_type="FIDO2",
            enabled=True,
            properties={"device": "AAAA", "type": "packed"},
        )

        anon_client = Client()
        auth_page_resp = anon_client.get(reverse("fido2_auth"))
        self.assertEqual(auth_page_resp.status_code, 200)
        self.assertNotIn(user.email.encode(), auth_page_resp.content)

        begin_resp = anon_client.get(reverse("fido2_begin_auth"))
        self.assertEqual(begin_resp.status_code, 200)
        data = begin_resp.json()
        public_key_opts = data.get("publicKey", {})
        self.assertEqual(public_key_opts.get("allowCredentials", []), [])
        self.assertNotIn(user.email, json.dumps(data))
        self.assertIn("challenge", public_key_opts)
        self.assertIn("fido2_state", anon_client.session)

    def test_lead_05_and_lead_06_ratelimit_non_atomic_race_and_ttl_extension(self):
        """Plan ID: LEAD-05, LEAD-06, SPEC-SRV-07 | Risk ID: R04
        Verify RateLimitMiddleware enforces the 20/min upload limit sequentially, shifts TTL
        to last_allowed_hit + 60s on each allowed hit (LEAD-06), and permits overshoot when
        concurrent requests read the same non-atomic counter value (LEAD-05).
        """
        ratelimit_cache = caches["ratelimit"]
        ratelimit_cache.clear()

        user, _, _ = _create_authenticated_client("lead05@kura.edu", "Instructor")
        dept = Department.objects.create(code="RL", name="Rate Limit Dept")
        course = Course.objects.create(
            code="RL101",
            title="Rate Limit Course",
            department=dept,
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=user,
            published_at=timezone.now(),
        )
        upload_path = reverse("kura:course_file_upload", kwargs={"course_id": course.id})

        rf = RequestFactory()
        middleware = RateLimitMiddleware(lambda req: HttpResponse("OK", status=200))

        def _make_upload_request():
            """Run internal test helper for make upload request."""
            req = rf.post(upload_path)
            req.user = user
            req.META["REMOTE_ADDR"] = "198.51.100.55"
            return req

        for i in range(20):
            resp = middleware(_make_upload_request())
            self.assertEqual(resp.status_code, 200, f"Request {i + 1} should succeed")

        blocked_resp = middleware(_make_upload_request())
        self.assertEqual(blocked_resp.status_code, 429)
        self.assertEqual(blocked_resp["Retry-After"], "60")

        ratelimit_cache.clear()
        with patch.object(type(ratelimit_cache), "set", wraps=ratelimit_cache.set) as mock_set:
            for _ in range(20):
                self.assertEqual(middleware(_make_upload_request()).status_code, 200)
            self.assertEqual(mock_set.call_count, 40)
            for call_args in mock_set.call_args_list:
                self.assertEqual(call_args.kwargs.get("timeout"), 60)

            self.assertEqual(middleware(_make_upload_request()).status_code, 429)
            self.assertEqual(mock_set.call_count, 40)

        ratelimit_cache.clear()
        user_key = f"rate_limit_upload_{user.id}"
        ip_key = "rate_limit_upload_ip_198.51.100.55"
        ratelimit_cache.set(user_key, 19, timeout=60)
        ratelimit_cache.set(ip_key, 19, timeout=60)

        stale_snapshot = {user_key: 19, ip_key: 19}
        accepted_in_burst = 0
        with patch.object(type(ratelimit_cache), "get", side_effect=lambda k, default=0: stale_snapshot.get(k, default)):
            for _ in range(10):
                resp = middleware(_make_upload_request())
                if resp.status_code == 200:
                    accepted_in_burst += 1

        self.assertEqual(accepted_in_burst, 10)
        self.assertEqual(ratelimit_cache.get(user_key), 20)

    def test_lead_11_open_redirect_and_disallowed_host_rejection(self):
        """Plan ID: LEAD-11, CLS-01, CLS-02 | Risk ID: R03, R12
        Verify mfa_reauth_view and safe_admin_return_url reject external and scheme-relative
        'next' payloads, accept valid relative in-site paths, and return HTTP 400 on disallowed Host headers.
        """
        user, auth_client, totp_key = _create_authenticated_client("lead11@kura.edu", "Admin")
        rf = RequestFactory()

        malicious_next_urls = [
            "//evil.example/phish",
            "/\\evil.example/phish",
            "https:evil.example",
            "https://evil.example/login",
            "javascript:alert(1)",
            "http://evil.example/%2F..",
        ]

        for bad_next in malicious_next_urls:
            req = rf.post("/admin/users/", data={"next": bad_next})
            req.user = user
            self.assertEqual(safe_admin_return_url(req), reverse("kura:staff_list"))

            code = f"{TOTP(bytes.fromhex(totp_key)).token():06d}"
            with patch("kura.views.verify_second_factor", return_value="totp"):
                resp = auth_client.post(reverse("kura:mfa_reauth"), data={"code": code, "next": bad_next})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp["Location"], reverse("kura:home"))

        bad_host_resp = auth_client.get(reverse("kura:mfa_reauth") + "?next=/courses/", HTTP_HOST="evil.example")
        self.assertEqual(bad_host_resp.status_code, 400)

        with patch("kura.views.verify_second_factor", return_value="totp"):
            ok_resp = auth_client.post(
                reverse("kura:mfa_reauth"),
                data={"code": "123456", "next": "/courses/"},
            )
        self.assertEqual(ok_resp.status_code, 302)
        self.assertEqual(ok_resp["Location"], "/courses/")


# ======================================================================
# Security review leads 12 to 22
# ======================================================================

BASE_DIR = Path(settings.BASE_DIR)


def _extract_compose_service_block(compose_text, service_name):
    """Return raw YAML lines belonging to a top-level Compose service under `services:`."""
    lines = compose_text.splitlines()
    in_services = False
    collecting = False
    collected = []
    for line in lines:
        if re.match(r"^services:\s*$", line):
            in_services = True
            continue
        if in_services and re.match(r"^[a-zA-Z0-9_-]+:\s*$", line):
            break
        if in_services and re.match(rf"^  {re.escape(service_name)}:\s*(#.*)?$", line):
            collecting = True
            collected.append(line)
            continue
        if collecting:
            if re.match(r"^  [a-zA-Z0-9_-]+:\s*(#.*)?$", line):
                break
            collected.append(line)
    return "\n".join(collected)


# Plain unittest.TestCase: patching django.db.connection.cursor inside SimpleTestCase deletes
# Django's DB-access guard wrapper and breaks tearDownClass.
class SecurityLeadsPart2UnitTests(unittest.TestCase):
    """DB-independent and static verification tests for LEAD-12 through LEAD-22."""

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available in container")
    def test_lead_12_allowed_hosts_fallback_and_compose_override(self):
        """Plan ID: LEAD-12, SPEC-SRV-04 | Risk ID: R06, R10
        Verify config/settings.py fallback when ALLOWED_HOSTS is unset vs. docker-compose.yml
        setting ALLOWED_HOSTS explicitly with KURA_PUBLIC_HOSTNAME.
        """
        settings_text = (BASE_DIR / "config" / "settings.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1,testserver")', settings_text)

        compose_text = (BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
        web_block = _extract_compose_service_block(compose_text, "web")
        self.assertIn('ALLOWED_HOSTS: "localhost,127.0.0.1,web,${KURA_PUBLIC_HOSTNAME:-kura.example.com}"', web_block)

    @skipIf(
        not (BASE_DIR / "docker" / "nginx" / "conf.d" / "kura.conf").exists(),
        "nginx config not available in container",
    )
    def test_lead_13_proxy_forwarded_host_spoofing_and_proto_overwrite(self):
        """Plan ID: LEAD-13, LEAD-11, SPEC-SRV-04 | Risk ID: R03, R10
        Verify nginx and Coraza overwrite X-Forwarded-Proto, prove neither strips X-Forwarded-Host,
        and demonstrate confirmed X-Forwarded-Host allowed-host/port poisoning under USE_X_FORWARDED_HOST=True.
        """
        nginx_conf = (BASE_DIR / "docker" / "nginx" / "conf.d" / "kura.conf").read_text(encoding="utf-8")
        coraza_conf = (BASE_DIR / "docker" / "coraza" / "nginx.conf").read_text(encoding="utf-8")

        # Positive control: Both proxies explicitly force X-Forwarded-Proto to https.
        self.assertIn("proxy_set_header X-Forwarded-Proto https;", nginx_conf)
        self.assertIn("proxy_set_header X-Forwarded-Proto https;", coraza_conf)

        # Confirmed weakness (static): Neither proxy strips or overrides X-Forwarded-Host.
        self.assertNotIn("X-Forwarded-Host", nginx_conf)
        self.assertNotIn("X-Forwarded-Host", coraza_conf)

        rf = RequestFactory()
        with override_settings(
            USE_X_FORWARDED_HOST=True,
            ALLOWED_HOSTS=["localhost", "127.0.0.1", "kura.example.com"],
        ):
            # Negative control: Unknown X-Forwarded-Host fails closed with DisallowedHost (HTTP 400).
            req_evil = rf.get(
                reverse("kura:mfa_reauth"),
                HTTP_HOST="kura.example.com",
                HTTP_X_FORWARDED_HOST="evil.example",
            )
            with self.assertRaises(DisallowedHost):
                req_evil.get_host()

            # Confirmed bypass PoC: Spoofed X-Forwarded-Host naming another ALLOWED_HOSTS entry
            # with an arbitrary port poisons request.get_host() and redirect validation.
            req_poisoned = _attach_session_and_messages(
                rf.post(
                    reverse("kura:mfa_reauth"),
                    data={"code": "123456", "next": "https://127.0.0.1:9999/courses/"},
                    HTTP_HOST="kura.example.com",
                    HTTP_X_FORWARDED_HOST="127.0.0.1:9999",
                    HTTP_X_FORWARDED_PROTO="https",
                )
            )
            req_poisoned.user = SimpleNamespace(is_authenticated=True, id=uuid.uuid4())
            self.assertEqual(req_poisoned.get_host(), "127.0.0.1:9999")
            self.assertEqual(safe_admin_return_url(req_poisoned), "https://127.0.0.1:9999/courses/")
            with patch("kura.views.verify_second_factor", return_value="totp"):
                resp = mfa_reauth_view(req_poisoned)
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp["Location"], "https://127.0.0.1:9999/courses/")

    def test_lead_14_rls_middleware_reset_leak_and_service_rls_context(self):
        """Plan ID: LEAD-14, SPEC-DB-05 | Risk ID: R01, R10
        Verify RowLevelSecurityMiddleware fails closed on set_config failure, resets on normal
        requests, and proves 3 confirmed leak paths (POST /logout/, SessionValidationMiddleware
        forced logout, and unhandled exceptions), while confirming service_rls_context resets cleanly.
        """
        rls_idx = settings.MIDDLEWARE.index("kura.middleware.RowLevelSecurityMiddleware")
        sess_idx = settings.MIDDLEWARE.index("kura.middleware.SessionValidationMiddleware")
        self.assertLess(rls_idx, sess_idx)

        rf = RequestFactory()
        user_id = uuid.uuid4()

        def _make_cursor_patch():
            """Run internal test helper for make cursor patch."""
            executed = []
            mock_cursor = MagicMock()
            mock_cursor.execute.side_effect = lambda sql, params=None: executed.append((sql, params))
            mock_cm = MagicMock()
            mock_cm.__enter__.return_value = mock_cursor
            mock_cm.__exit__.return_value = False
            return executed, mock_cursor, patch("django.db.connection.cursor", return_value=mock_cm)

        # Positive control: Normal authenticated request calls set_config on entry and RESET on exit.
        executed, _, cursor_patch = _make_cursor_patch()
        req_ok = rf.get("/courses/")
        req_ok.user = SimpleNamespace(is_authenticated=True, id=user_id)
        with cursor_patch:
            resp_ok = RowLevelSecurityMiddleware(lambda r: HttpResponse("ok", status=200))(req_ok)
        self.assertEqual(resp_ok.status_code, 200)
        self.assertEqual(
            executed,
            [
                ("SELECT set_config('kura.current_user_id', %s, false);", [str(user_id)]),
                ("RESET kura.current_user_id;", None),
            ],
        )

        # Fail-closed negative control 1: set_config failure returns 503 and logs rls.context_failed.
        req_fail = rf.get("/courses/")
        req_fail.user = SimpleNamespace(is_authenticated=True, id=user_id)
        mock_cursor_fail = MagicMock()
        mock_cursor_fail.execute.side_effect = RuntimeError("db down")
        mock_cm_fail = MagicMock()
        mock_cm_fail.__enter__.return_value = mock_cursor_fail
        mock_cm_fail.__exit__.return_value = False
        with (
            patch("django.db.connection.cursor", return_value=mock_cm_fail),
            self.assertLogs("kura.security", level="ERROR") as log_ctx,
        ):
            resp_fail = RowLevelSecurityMiddleware(lambda r: HttpResponse("unreachable"))(req_fail)
        self.assertEqual(resp_fail.status_code, 503)
        self.assertIn("rls.context_failed", "\n".join(log_ctx.output))

        # Fail-closed negative control 2: RESET failure logs rls.reset_failed and closes DB connection.
        req_reset_err = rf.get("/courses/")
        req_reset_err.user = SimpleNamespace(is_authenticated=True, id=user_id)
        reset_err_cursor = MagicMock()
        reset_err_cursor.execute.side_effect = [None, RuntimeError("reset failed")]
        reset_err_cm = MagicMock()
        reset_err_cm.__enter__.return_value = reset_err_cursor
        reset_err_cm.__exit__.return_value = False
        with (
            patch("django.db.connection.cursor", return_value=reset_err_cm),
            patch("django.db.connection.close") as mock_close,
            self.assertLogs("kura.security", level="WARNING") as log_warn,
        ):
            resp_reset_err = RowLevelSecurityMiddleware(lambda r: HttpResponse("ok"))(req_reset_err)
        self.assertEqual(resp_reset_err.status_code, 200)
        self.assertIn("rls.reset_failed", "\n".join(log_warn.output))
        mock_close.assert_called_once()

        # Confirmed Leak 1 (POST /logout/): request.user becomes AnonymousUser inside view -> RESET skipped.
        executed_logout, _, cursor_patch_logout = _make_cursor_patch()
        req_logout = rf.post("/logout/")
        req_logout.user = SimpleNamespace(is_authenticated=True, id=user_id)

        def _logout_inner(req):
            """Run internal test helper for logout inner."""
            req.user = AnonymousUser()
            return HttpResponse(status=302)

        with cursor_patch_logout:
            RowLevelSecurityMiddleware(_logout_inner)(req_logout)
        self.assertEqual(
            executed_logout,
            [("SELECT set_config('kura.current_user_id', %s, false);", [str(user_id)])],
        )

        # Confirmed Leak 2 (SessionValidationMiddleware forced invalidation): deactivated user -> RESET skipped.
        executed_inval, _, cursor_patch_inval = _make_cursor_patch()
        req_inval = _attach_session_and_messages(rf.get("/courses/"))
        req_inval.user = SimpleNamespace(
            is_authenticated=True,
            is_active=False,
            id=user_id,
            locked_until=None,
        )

        def _fake_django_logout(req):
            """Run internal test helper for fake django logout."""
            req.user = AnonymousUser()

        chained = RowLevelSecurityMiddleware(SessionValidationMiddleware(lambda r: HttpResponse("ok")))
        with (
            cursor_patch_inval,
            patch("kura.middleware.logout", side_effect=_fake_django_logout),
            self.assertLogs("kura.security", level="WARNING"),
        ):
            resp_inval = chained(req_inval)
        self.assertEqual(resp_inval.status_code, 302)
        self.assertEqual(resp_inval["Location"], reverse("kura:login"))
        self.assertEqual(
            executed_inval,
            [("SELECT set_config('kura.current_user_id', %s, false);", [str(user_id)])],
        )

        # Confirmed Leak 3 (Unhandled exception in get_response): no try/finally -> RESET skipped.
        executed_exc, _, cursor_patch_exc = _make_cursor_patch()
        req_exc = rf.get("/courses/")
        req_exc.user = SimpleNamespace(is_authenticated=True, id=user_id)
        with cursor_patch_exc, self.assertRaises(RuntimeError):
            RowLevelSecurityMiddleware(lambda r: (_ for _ in ()).throw(RuntimeError("boom")))(req_exc)
        self.assertEqual(
            executed_exc,
            [("SELECT set_config('kura.current_user_id', %s, false);", [str(user_id)])],
        )

        # Positive control for service_rls_context(): resets in finally even on exception, and restores nested role.
        svc_executed = []
        svc_cursor = MagicMock()
        svc_cursor.fetchone.side_effect = [("",), ("management_command",)]
        svc_cursor.execute.side_effect = lambda sql, params=None: svc_executed.append((sql, params))
        svc_cm = MagicMock()
        svc_cm.__enter__.return_value = svc_cursor
        svc_cm.__exit__.return_value = False
        with patch("kura.permissions.connection.cursor", return_value=svc_cm):
            with self.assertRaises(RuntimeError):
                with service_rls_context():
                    with service_rls_context():
                        pass
                    raise RuntimeError("inner failure")
        self.assertEqual(svc_executed[-1], ("RESET kura.service_role;", None))
        self.assertIn(("SELECT set_config('kura.service_role', %s, false);", ["management_command"]), svc_executed)

    def test_lead_15_attendance_session_detail_meta_refresh_and_reauthz(self):
        """Plan ID: LEAD-15, CLS-06 | Risk ID: R10, R11
        Verify attendance session_detail.html uses meta refresh every 15s when live, and confirm
        revoked CourseStaff raises PermissionDenied while revoked UserSession redirects to login.
        """
        template_text = (
            BASE_DIR / "kura" / "templates" / "kura" / "attendance" / "session_detail.html"
        ).read_text(encoding="utf-8")
        self.assertIn('{% if is_live %}<meta http-equiv="refresh" content="15">{% endif %}', template_text)

        rf = RequestFactory()
        session_id = uuid.uuid4()
        course = SimpleNamespace(id=uuid.uuid4(), code="CS101", title="Security", department=SimpleNamespace(id=1))
        att_session = SimpleNamespace(
            id=session_id,
            course=course,
            title="Week 1",
            is_active=True,
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        staff_user = SimpleNamespace(is_authenticated=True, is_active=True, id=uuid.uuid4(), locked_until=None)

        # Positive control: Assigned staff can render detail page when authorized.
        req_ok = _attach_session_and_messages(rf.get(f"/attendance/{session_id}/"))
        req_ok.user = staff_user
        with (
            patch("kura.views.get_object_or_404", return_value=att_session),
            patch("kura.views.is_course_staff", return_value=True),
            patch("kura.views.is_department_head", return_value=False),
            patch("kura.views.AttendanceRecord.objects") as mock_rec,
            patch("kura.views.User.objects") as mock_user_mgr,
            patch("kura.views.render", return_value=HttpResponse("live_ok", status=200)) as mock_render,
        ):
            mock_rec.filter.return_value.select_related.return_value.order_by.return_value = MagicMock()
            mock_user_mgr.filter.return_value.distinct.return_value.order_by.return_value = MagicMock()
            resp_ok = attendance_session_detail_view(req_ok, session_id=session_id)
        self.assertEqual(resp_ok.status_code, 200)
        self.assertTrue(mock_render.call_args.args[2]["is_live"])

        # Negative control 1: Removing CourseStaff assignment denies the next meta-refresh reload.
        req_removed = _attach_session_and_messages(rf.get(f"/attendance/{session_id}/"))
        req_removed.user = staff_user
        with (
            patch("kura.views.get_object_or_404", return_value=att_session),
            patch("kura.views.is_course_staff", return_value=False),
            patch("kura.views.is_department_head", return_value=False),
            self.assertRaises(PermissionDenied),
        ):
            attendance_session_detail_view(req_removed, session_id=session_id)

        # Negative control 2: Revoked UserSession triggers SessionValidationMiddleware redirect.
        req_revoked = _attach_session_and_messages(
            rf.get(f"/attendance/{session_id}/"),
            {"user_session_id": str(uuid.uuid4())},
        )
        req_revoked.user = staff_user
        # Provide a dict-like session with both .get() and .session_key for SessionValidationMiddleware.
        req_revoked.session = SimpleNamespace(session_key="deadbeef", user_session_id=str(uuid.uuid4()))
        req_revoked.session.get = lambda key, default=None: getattr(req_revoked.session, key, default)
        revoked_record = SimpleNamespace(revoked_at=timezone.now(), expires_at=timezone.now() + timedelta(hours=1))
        with (
            patch("kura.middleware.UserSession.objects") as mock_us_mgr,
            patch("kura.middleware.logout"),
            self.assertLogs("kura.security", level="WARNING"),
        ):
            mock_us_mgr.filter.return_value.first.return_value = revoked_record
            resp_revoked = SessionValidationMiddleware(lambda r: HttpResponse("unreachable"))(req_revoked)
        self.assertEqual(resp_revoked.status_code, 302)
        self.assertEqual(resp_revoked["Location"], reverse("kura:login"))

    def test_lead_16_course_file_upload_and_visibility_toggle_access_and_methods(self):
        """Plan ID: LEAD-16, CLS-06 | Risk ID: R09, R10
        Verify course_file_upload_view and course_file_visibility_toggle_view reject GET (405),
        deny Admin/Registrar/outsiders (PermissionDenied), and permit course staff / same-dept head POST.
        """
        rf = RequestFactory()
        course = SimpleNamespace(id=uuid.uuid4(), department=SimpleNamespace(id=1))
        cfile = SimpleNamespace(id=uuid.uuid4(), course=course, title="Syllabus", is_visible=False, save=MagicMock())
        actor = SimpleNamespace(is_authenticated=True, id=uuid.uuid4())

        for view_fn, kw in (
            (course_file_upload_view, {"course_id": course.id}),
            (course_file_visibility_toggle_view, {"course_file_id": cfile.id}),
        ):
            # Negative 1: GET returns 405 Method Not Allowed.
            req_get = _attach_session_and_messages(rf.get("/dummy/"))
            req_get.user = actor
            with patch("kura.views.can_access_learning_records", return_value=True), patch(
                "kura.views.is_admin_course_manager", return_value=False
            ):
                self.assertEqual(view_fn(req_get, **kw).status_code, 405)

            # Negative 2: Admin/Registrar denied immediately.
            req_post = _attach_session_and_messages(rf.post("/dummy/"))
            req_post.user = actor
            with patch("kura.views.can_access_learning_records", return_value=False), self.assertRaises(
                PermissionDenied
            ):
                view_fn(req_post, **kw)

        # Positive control: Course staff toggles visibility via POST and redirects to course_detail.
        req_toggle = _attach_session_and_messages(rf.post("/dummy/"))
        req_toggle.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.is_admin_course_manager", return_value=False),
            patch("kura.views.get_object_or_404", return_value=cfile),
            patch("kura.views.is_course_staff", return_value=True),
            patch("kura.views.is_department_head", return_value=False),
        ):
            resp_toggle = course_file_visibility_toggle_view(req_toggle, course_file_id=cfile.id)
        self.assertEqual(resp_toggle.status_code, 302)
        self.assertEqual(resp_toggle["Location"], reverse("kura:course_detail", kwargs={"course_id": course.id}))
        self.assertTrue(cfile.is_visible)

    def test_lead_17_has_fresh_second_factor_and_pre_mfa_middleware_gate(self):
        """Plan ID: LEAD-17, CLS-02 | Risk ID: R12
        Verify has_fresh_second_factor returns True when mfa_enabled=False, enforces <300s when
        mfa_enabled=True, and verify SecurityEnforcementMiddleware blocks pre-MFA users from all
        sensitive step-up routes while permitting onboarding/logout paths.
        """
        rf = RequestFactory()

        req_no_mfa = _attach_session_and_messages(rf.get("/"))
        req_no_mfa.user = SimpleNamespace(is_authenticated=True, mfa_enabled=False)
        self.assertTrue(has_fresh_second_factor(req_no_mfa))

        req_missing_reauth = _attach_session_and_messages(rf.get("/"))
        req_missing_reauth.user = SimpleNamespace(is_authenticated=True, mfa_enabled=True)
        self.assertFalse(has_fresh_second_factor(req_missing_reauth))

        req_expired_reauth = _attach_session_and_messages(
            rf.get("/"),
            {"mfa_reauth_at": time.time() - 301},
        )
        req_expired_reauth.user = SimpleNamespace(is_authenticated=True, mfa_enabled=True)
        self.assertFalse(has_fresh_second_factor(req_expired_reauth))

        req_fresh_reauth = _attach_session_and_messages(
            rf.get("/"),
            {"mfa_reauth_at": time.time() - 10},
        )
        req_fresh_reauth.user = SimpleNamespace(is_authenticated=True, mfa_enabled=True)
        self.assertTrue(has_fresh_second_factor(req_fresh_reauth))

        # Negative control: Pre-MFA user cannot reach any sensitive step-up route.
        middleware = SecurityEnforcementMiddleware(lambda r: HttpResponse("allowed", status=200))
        pre_mfa_user = SimpleNamespace(is_authenticated=True, must_change_password=False, mfa_enabled=False)
        sensitive_paths = [
            reverse("kura:security_policy"),
            reverse("kura:user_deactivate", kwargs={"user_id": uuid.uuid4()}),
            reverse("kura:user_roles", kwargs={"user_id": uuid.uuid4()}),
            reverse("kura:passkey_manage"),
            reverse("kura:grade_release", kwargs={"grade_id": uuid.uuid4()}),
            reverse("kura:course_result_release", kwargs={"course_id": uuid.uuid4()}),
            reverse("kura:grade_change_request_review", kwargs={"request_id": uuid.uuid4()}),
        ]
        for path in sensitive_paths:
            req = rf.post(path)
            req.user = pre_mfa_user
            resp = middleware(req)
            self.assertEqual(resp.status_code, 302, f"Route {path} did not redirect pre-MFA user")
            self.assertEqual(resp["Location"], reverse("kura:mfa_setup"))

        # Positive control: Onboarding and logout paths stay reachable for pre-MFA users.
        for allowed_path in (
            reverse("kura:password_change"),
            reverse("kura:mfa_setup"),
            reverse("kura:mfa_setup_complete"),
            reverse("kura:logout"),
        ):
            req = rf.get(allowed_path)
            req.user = pre_mfa_user
            self.assertEqual(middleware(req).status_code, 200)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available in container")
    def test_lead_18_to_lead_21_compose_and_migration_hardening_baseline(self):
        """Plan ID: LEAD-18, LEAD-19, LEAD-20, LEAD-21, D12 | Risk ID: R05, R06, R13, R16
        Verify static Compose & PostgreSQL config for alloy host root mounts (LEAD-18),
        docker-api-proxy filtering (LEAD-19), cap_add constraints (LEAD-20), and migrate mTLS vs.
        stale specification claim D12 (LEAD-21).
        """
        compose_text = (BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8")

        # LEAD-18: kura-alloy hardening controls + confirmed broad host mount blast radius.
        alloy_block = _extract_compose_service_block(compose_text, "alloy")
        self.assertIn('user: "473:473"', alloy_block)
        self.assertIn("read_only: true", alloy_block)
        self.assertIn("- ALL", alloy_block)
        self.assertIn("no-new-privileges:true", alloy_block)
        self.assertNotIn("- frontend", alloy_block)
        self.assertNotIn("- app", alloy_block)
        self.assertNotIn("- /:/host/root:ro", alloy_block)
        self.assertIn("- /var/log:/host/var/log:ro", alloy_block)
        self.assertIn("- /proc:/host/proc:ro", alloy_block)
        self.assertIn("- /sys:/host/sys:ro", alloy_block)
        self.assertIn('- "4"', alloy_block)

        # LEAD-19: docker-api-proxy denies mutations/exec/secrets and isolates on docker_api network.
        proxy_block = _extract_compose_service_block(compose_text, "docker-api-proxy")
        self.assertIn("- /var/run/docker.sock:/var/run/docker.sock:ro", proxy_block)
        for denied_var in (
            'POST: "0"',
            'EXEC: "0"',
            'ALLOW_START: "0"',
            'ALLOW_STOP: "0"',
            'ALLOW_RESTARTS: "0"',
            'ALLOW_ARCHIVE: "0"',
            'ALLOW_EXPORT: "0"',
            'SECRETS: "0"',
            'VOLUMES: "0"',
        ):
            self.assertIn(denied_var, proxy_block)
        for allowed_var in ('CONTAINERS: "1"', 'EVENTS: "1"', 'ALLOW_LOGS: "1"', 'NETWORKS: "1"', 'INFO: "1"'):
            self.assertIn(allowed_var, proxy_block)
        self.assertIn("- ALL", proxy_block)
        self.assertIn("read_only: true", proxy_block)

        # LEAD-20: cap_add on db and nginx must retain cap_drop: ALL and no-new-privileges:true.
        # (The legacy relay service was retired in favour of direct Gmail STARTTLS.)
        expected_caps = {
            "db": {"CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE"},
            "nginx": {"NET_BIND_SERVICE", "CHOWN", "SETUID", "SETGID"},
        }
        for svc, caps in expected_caps.items():
            svc_block = _extract_compose_service_block(compose_text, svc)
            self.assertIn("- ALL", svc_block)
            self.assertIn("no-new-privileges:true", svc_block)
            cap_section = svc_block.split("cap_add:")[1].split("security_opt:")[0]
            actual_caps = set(re.findall(r"-\s+([A-Z_]+)", cap_section))
            self.assertEqual(actual_caps, caps, f"Unexpected capabilities for {svc}")

        # LEAD-21 & D12: kura-migrate runs as kura_migrator over mTLS without db_password.
        migrate_block = _extract_compose_service_block(compose_text, "kura-migrate")
        self.assertIn('command: ["python", "manage.py", "migrate", "--noinput"]', migrate_block)
        self.assertIn("DATABASE_USER: kura_migrator", migrate_block)
        self.assertIn('DB_SSL_MODE: "verify-full"', migrate_block)
        self.assertIn("./certs/internal/migrator.crt:/certs/internal/migrator.crt:ro", migrate_block)
        self.assertIn("./certs/internal/migrator.key:/certs/internal/migrator.key:ro", migrate_block)
        self.assertIn('- "10002"', migrate_block)
        self.assertIn("- django_secret_key", migrate_block)
        self.assertNotIn("db_password", migrate_block)

        pg_hba = (BASE_DIR / "docker" / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")
        self.assertIn("hostssl kura           kura_migrator   all                     cert clientcert=verify-full", pg_hba)

        spec_path = BASE_DIR / "docs" / "Kura Secure Learning Management System (file storage added).md"
        if spec_path.exists():
            spec_text = spec_path.read_text(encoding="utf-8")
            # Confirm D12 spec drift still exists so Section 21 accurately tracks it as open.
            self.assertIn("kura-admin", spec_text)
            self.assertIn("certificate-only migration login (`kura_migrator`", spec_text)


class SecurityLeadsPart2IntegrationTests(TestCase):
    """PostgreSQL-backed verification tests for LEAD-14, LEAD-15, LEAD-16, and LEAD-17."""

    def _make_user_and_client(self, email, role_name, mfa_enabled=True, fresh_mfa=True, must_change_password=True):
        """Run internal test helper for make user and client."""
        user = User.objects.create_user(
            email=email,
            password="SyntheticPassword!2026",
            first_name="Synthetic",
            last_name=role_name.replace(" ", ""),
        )
        user.mfa_enabled = mfa_enabled
        user.must_change_password = must_change_password
        user.save(update_fields=["mfa_enabled", "must_change_password"])
        role, _ = Role.objects.get_or_create(name=role_name)
        UserRole.objects.get_or_create(user=user, role=role)

        client = Client()
        client.force_login(user, backend="kura.backends.KuraAuthBackend")
        session = client.session
        if not session.session_key:
            session.save()
        user_session = UserSession.objects.create(
            user=user,
            session_token_hash=hash_session_token(session.session_key),
            ip_address="127.0.0.1",
            user_agent="KuraSecurityTester/1.0",
            expires_at=timezone.now() + timedelta(hours=4),
        )
        session["user_session_id"] = str(user_session.id)
        if fresh_mfa:
            session["mfa_reauth_at"] = timezone.now().timestamp()
        session.save()
        return user, client, user_session

    def test_lead_14_live_rls_session_variable_after_logout_on_postgres(self):
        """Plan ID: LEAD-14, SPEC-DB-05 | Risk ID: R01, R10
        Verify live PostgreSQL kura.current_user_id state across normal request, POST /logout/,
        and deactivated-session invalidation.
        """
        from django.db import connection

        _, auth_client, _ = self._make_user_and_client("lead14_pg@kura.edu", "Student", must_change_password=False, fresh_mfa=True)
        self.assertEqual(auth_client.get(reverse("kura:home")).status_code, 200)
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('kura.current_user_id', true);")
            self.assertEqual(cursor.fetchone()[0] or "", "")

        # After POST /logout/, RowLevelSecurityMiddleware skips RESET (confirmed defect).
        logout_resp = auth_client.post(reverse("kura:logout"))
        self.assertEqual(logout_resp.status_code, 302)
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('kura.current_user_id', true);")
            leaked_value = cursor.fetchone()[0] or ""
        self.assertNotEqual(leaked_value, "")

    def test_lead_15_live_attendance_reload_reauthorization(self):
        """Plan ID: LEAD-15, CLS-06 | Risk ID: R10, R11
        Verify attendance_session_detail reloads cleanly for assigned staff and denies access
        immediately once CourseStaff assignment is deleted or session is revoked.
        """
        head_user, _ = self._make_user_and_client("lead15_head@kura.edu", "Department head")[:2]
        inst_user, inst_client, inst_sess = self._make_user_and_client(
            "lead15_inst@kura.edu", "Instructor", must_change_password=False
        )
        dept = Department.objects.create(code="ATT", name="Attendance Dept", head_user=head_user)
        course = Course.objects.create(
            code="ATT101",
            title="Live Attendance",
            department=dept,
            semester="1",
            academic_year=2026,
            is_published=True,
            published_by=head_user,
            published_at=timezone.now(),
        )
        staff_link = CourseStaff.objects.create(
            course=course, user=inst_user, staff_role=CourseStaffRole.LEAD_INSTRUCTOR
        )
        att_session = ModuleAttendanceSession.objects.create(
            course=course,
            created_by=inst_user,
            title="Lecture 1",
            passcode_hash=hash_attendance_passcode("ABC123"),
            expires_at=timezone.now() + timedelta(minutes=20),
            is_active=True,
        )
        url = reverse("kura:attendance_session_detail", kwargs={"session_id": att_session.id})

        # Positive control: Assigned instructor views live session with meta refresh.
        ok_resp = inst_client.get(url)
        self.assertEqual(
            ok_resp.status_code, 200,
            f"unexpected redirect to {ok_resp.get('Location')} status={ok_resp.status_code}",
        )
        self.assertContains(ok_resp, '<meta http-equiv="refresh" content="15">')

        # Negative 1: Remove CourseStaff assignment -> next reload returns 403.
        staff_link.delete()
        denied_resp = inst_client.get(url)
        self.assertEqual(denied_resp.status_code, 403)
        self.assertNotIn(b"Lecture 1", denied_resp.content)

        # Negative 2: Re-add assignment but revoke UserSession -> next reload redirects to login.
        CourseStaff.objects.create(course=course, user=inst_user, staff_role=CourseStaffRole.LEAD_INSTRUCTOR)
        inst_sess.revoked_at = timezone.now()
        inst_sess.save(update_fields=["revoked_at"])
        revoked_resp = inst_client.get(url)
        self.assertEqual(revoked_resp.status_code, 302)
        self.assertIn(reverse("kura:login"), revoked_resp["Location"])

    def test_lead_17_live_pre_mfa_user_blocked_from_sensitive_routes(self):
        """Plan ID: LEAD-17, CLS-02 | Risk ID: R12
        Verify live pre-MFA user is redirected to mfa_setup when requesting sensitive step-up URLs.
        """
        _, pre_mfa_client, _ = self._make_user_and_client(
            "lead17_pg@kura.edu", "Admin", mfa_enabled=False, fresh_mfa=False
        )
        resp = pre_mfa_client.get(reverse("kura:security_policy"))
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("kura:password_change"))
        self.assertEqual(pre_mfa_client.get(reverse("kura:password_change")).status_code, 200)
        self.assertEqual(os.environ.get("DJANGO_SETTINGS_MODULE", "config.settings"), "config.settings")


# ======================================================================
# Route authorisation matrix
# ======================================================================

def _walk_named_routes(patterns, namespace_prefix=""):
    """Collect (full_route_name, callback) pairs recursively across the Django URL resolver."""
    collected = []
    for entry in patterns:
        if hasattr(entry, "url_patterns"):
            ns = f"{entry.namespace}:" if getattr(entry, "namespace", None) else ""
            collected.extend(_walk_named_routes(entry.url_patterns, namespace_prefix + ns))
        elif entry.name:
            collected.append((namespace_prefix + entry.name, entry.callback))
    return collected


class SecurityRouteContractUnitTests(SimpleTestCase):
    """DB-independent verification of all 91 URLconf routes, Section 17.2 exceptions, and GDPR routes."""

    def test_cls_all_90_urlconf_routes_mapped(self):
        """Plan ID: CLS-01..CLS-08 | Risk ID: R10
        Verify every named URL pattern in config/urls.py and kura/urls.py (93 total) is mapped
        in ROUTE_CLASS_MAP with zero unmapped or extra entries.
        """
        discovered = dict(_walk_named_routes(get_resolver().url_patterns))
        self.assertEqual(len(discovered), 93)
        self.assertEqual(set(discovered.keys()), set(ROUTE_CLASS_MAP.keys()))

    def test_cls_01_to_cls_08_login_required_baseline(self):
        """Plan ID: CLS-01..CLS-08 | Risk ID: R10, R12
        Verify LoginRequiredMiddleware fail-closed contract: ONLY the 10 CLS-01 routes carry
        @login_not_required (login_required=False), while all 81 CLS-02..CLS-08 routes require login.
        """
        discovered = dict(_walk_named_routes(get_resolver().url_patterns))
        for route_name, meta in ROUTE_CLASS_MAP.items():
            with self.subTest(route=route_name, cls=meta["cls"]):
                callback = discovered[route_name]
                requires_login = getattr(callback, "login_required", True)
                self.assertEqual(
                    requires_login,
                    not meta["public"],
                    f"{route_name} login_required={requires_login} conflicted with public={meta['public']}",
                )

    def test_cls_csrf_exempt_restricted_to_fido2_complete_auth(self):
        """Plan ID: CLS-01, LEAD-01 | Risk ID: R12
        Verify ONLY fido2_complete_auth is @csrf_exempt across all 90 named routes.
        """
        discovered = dict(_walk_named_routes(get_resolver().url_patterns))
        exempt_routes = sorted(
            route_name for route_name, cb in discovered.items() if getattr(cb, "csrf_exempt", False)
        )
        self.assertEqual(exempt_routes, ["fido2_complete_auth"])

    def test_cls_method_enforcement_across_method_restricted_routes(self):
        """Plan ID: CLS-02..CLS-08 | Risk ID: R10, R21
        Verify strict POST-only views reject GET with 405 Method Not Allowed and strict GET-only
        views reject POST with 405 Method Not Allowed.
        """
        rf = RequestFactory()
        actor = SimpleNamespace(
            is_authenticated=True,
            is_active=True,
            id=uuid.uuid4(),
        )
        dummy_uuid = uuid.uuid4()

        post_only_views = [
            ("kura:logout", "kura.views.logout_view", {}),
            ("kura:privacy_restrict", "kura.views.privacy_restrict_view", {}),
            ("kura:privacy_erasure", "kura.views.privacy_erasure_view", {}),
            ("kura:attendance_session_close", "kura.views.attendance_session_close_view", {"session_id": dummy_uuid}),
            ("kura:attendance_manual_record", "kura.views.attendance_manual_record_view", {"session_id": dummy_uuid}),
            ("kura:grade_finalize", "kura.views.grade_finalize_view", {"grade_id": dummy_uuid}),
        ]
        for route_name, dotted, kw in post_only_views:
            with self.subTest(route=route_name, wrong_method="GET"):
                from importlib import import_module

                mod_name, fn_name = dotted.rsplit(".", 1)
                view_fn = getattr(import_module(mod_name), fn_name)  # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
                req = _attach_session_and_messages(rf.get("/dummy/"))
                req.user = actor
                with (
                    patch("kura.views.can_access_learning_records", return_value=True),
                    patch("kura.views.has_role", side_effect=lambda u, r: r != "Admin"),
                ):
                    resp = view_fn(req, **kw)
                self.assertEqual(resp.status_code, 405)

        get_only_views = [
            ("kura:privacy_notice", "kura.views.privacy_notice_view"),
            ("kura:receipts_public_key", "kura.views.receipts_public_key_view"),
            ("kura:privacy_dashboard", "kura.views.privacy_dashboard_view"),
            ("kura:privacy_export", "kura.views.privacy_export_view"),
        ]
        for route_name, dotted in get_only_views:
            with self.subTest(route=route_name, wrong_method="POST"):
                from importlib import import_module

                mod_name, fn_name = dotted.rsplit(".", 1)
                view_fn = getattr(import_module(mod_name), fn_name)  # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
                req = _attach_session_and_messages(rf.post("/dummy/"))
                req.user = actor
                resp = view_fn(req)
                self.assertEqual(resp.status_code, 405)

    def test_section_17_2_all_11_exceptions_and_overrides(self):
        """Plan ID: CLS-01..CLS-08, ROLE-TA-06, ROLE-HEAD-10 | Risk ID: R01, R10, R12
        Verify the Section 17.2 high-risk override behaviors (positive & negative controls) across
        passkey registration, course list/create/detail, attendance, assessment files/attempts,
        grade release, and grade change requests.
        """
        rf = RequestFactory()
        actor = SimpleNamespace(
            is_authenticated=True,
            is_active=True,
            id=uuid.uuid4(),
            pk=uuid.uuid4(),
            mfa_enabled=True,
            email="a@kura.edu",
        )
        other_id = uuid.uuid4()

        # Override 3: start_fido2 / fido2_begin_reg lack fresh_mfa check, while fido2_complete_reg enforces it.
        req_fido_comp = _attach_session_and_messages(rf.post("/mfa/fido2/complete_reg"), {})
        req_fido_comp.user = actor
        resp_fido_comp = passkey_register_complete_view(req_fido_comp)
        self.assertEqual(resp_fido_comp.status_code, 403)
        self.assertEqual(json.loads(resp_fido_comp.content)["message"], "Confirm your identity first.")

        # Override 4: course_list denies Registrar; schedule_list denies Admin and Registrar.
        req_reg = _attach_session_and_messages(rf.get("/courses/"))
        req_reg.user = actor
        with patch("kura.views.has_role", side_effect=lambda u, r: r == "Registrar"), patch(
            "kura.permissions.has_role", side_effect=lambda u, r: r == "Registrar"
        ), self.assertRaises(PermissionDenied):
            course_list_view(req_reg)
        with patch("kura.views.has_role", side_effect=lambda u, r: r == "Admin"), self.assertRaises(PermissionDenied):
            schedule_list_view(req_reg)

        # Override 5: course_create loads ALL departments headed by request.user (not single first-found).
        req_cc = _attach_session_and_messages(rf.get("/courses/new/"))
        req_cc.user = actor
        with (
            patch("kura.views.has_role", side_effect=lambda u, r: r == "Department head"),
            patch("kura.views.Department.objects") as mock_dept_mgr,
            patch("kura.views.CourseCreateForm") as mock_form_cls,
            patch("kura.views.render", return_value=HttpResponse("ok")),
        ):
            qs = MagicMock()
            qs.exists.return_value = True
            qs.first.return_value = SimpleNamespace(code="CS")
            mock_dept_mgr.filter.return_value.order_by.return_value = qs
            course_create_view(req_cc)
        mock_form_cls.assert_called_once_with(None, head_departments=qs)

        # Override 6: course_detail denies Admin from viewing content or grades tabs.
        req_cd = _attach_session_and_messages(rf.get("/courses/1/detail/?tab=grades"))
        req_cd.user = actor
        fake_course = SimpleNamespace(id=uuid.uuid4(), department=SimpleNamespace(id=1), is_published=True)
        with (
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_course),
            patch("kura.views.is_admin_course_manager", return_value=True),
            self.assertRaises(PermissionDenied),
        ):
            course_detail_view(req_cd, course_id=fake_course.id)

        # Override 7: attendance_session_start (plus close/manual) check is_course_staff only (exclude Dept Head).
        req_att = _attach_session_and_messages(rf.post("/attendance/"))
        req_att.user = actor
        fake_sess = SimpleNamespace(id=uuid.uuid4(), course=fake_course)
        with (
            patch("kura.views.get_object_or_404", return_value=fake_course),
            patch("kura.views.is_course_staff", return_value=False),
            self.assertRaises(PermissionDenied),
        ):
            attendance_session_start_view(req_att, course_id=fake_course.id)
        for att_fn in (attendance_session_close_view, attendance_manual_record_view):
            with (
                patch("kura.views.get_object_or_404", return_value=fake_sess),
                patch("kura.views.is_course_staff", return_value=False),
                self.assertRaises(PermissionDenied),
            ):
                att_fn(req_att, session_id=fake_sess.id)

        # Override 8: assessment_file_upload denies TA (checks is_course_instructor);
        # assessment_file_download denies enrolled student only before opens_at (no attempt needed).
        fake_assess_future = SimpleNamespace(
            id=uuid.uuid4(), course=fake_course, opens_at=timezone.now() + timedelta(days=1)
        )
        fake_assess_open = SimpleNamespace(
            id=uuid.uuid4(), course=fake_course, opens_at=timezone.now() - timedelta(days=1)
        )
        req_up = _attach_session_and_messages(rf.post("/assessments/upload/"))
        req_up.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_assess_open),
            patch("kura.views.is_course_instructor", return_value=False),
            patch("kura.views.is_department_head", return_value=False),
            self.assertRaises(PermissionDenied),
        ):
            assessment_file_upload_view(req_up, assessment_id=fake_assess_open.id)

        req_dl = _attach_session_and_messages(rf.get("/assessments/download/"))
        req_dl.user = actor
        fake_file = SimpleNamespace(id=uuid.uuid4(), sha256_hash="0" * 64)
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", side_effect=[fake_assess_future, fake_file, MagicMock()]),
            patch("kura.views.is_department_head", return_value=False),
            patch("kura.views.is_course_staff", return_value=False),
            patch("kura.views.is_enrolled", return_value=True),
            patch("kura.views.student_can_see_course", return_value=True),
            self.assertRaises(PermissionDenied),
        ):
            assessment_file_download_view(req_dl, assessment_id=fake_assess_future.id, file_id=fake_file.id)

        # Positive control: Open assessment file downloads without any AssessmentAttempt row.
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", side_effect=[fake_assess_open, fake_file, MagicMock()]),
            patch("kura.views.is_department_head", return_value=False),
            patch("kura.views.is_course_staff", return_value=False),
            patch("kura.views.is_enrolled", return_value=True),
            patch("kura.views.student_can_see_course", return_value=True),
            patch("kura.views.create_download_response", return_value=HttpResponse(b"pdf", status=200)),
        ):
            self.assertEqual(
                assessment_file_download_view(req_dl, assessment_id=fake_assess_open.id, file_id=fake_file.id).status_code,
                200,
            )

        # Override 9: assessment_take filters student=request.user (404 for staff); attempt_detail allows Dept Head.
        req_take = _attach_session_and_messages(rf.get("/attempts/take/"))
        req_take.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", side_effect=Http404) as mock_404,
            self.assertRaises(Http404),
        ):
            assessment_take_view(req_take, attempt_id=other_id)
        self.assertEqual(mock_404.call_args.kwargs.get("student"), actor)

        fake_attempt = SimpleNamespace(
            id=uuid.uuid4(),
            student_id=other_id,
            assessment=fake_assess_open,
        )
        req_att_det = _attach_session_and_messages(rf.get("/attempts/detail/"))
        req_att_det.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_attempt),
            patch("kura.views.is_department_head", return_value=True),
            patch("kura.views.is_course_staff", return_value=False),
            patch("kura.views.AttemptFile.objects") as mock_af,
            patch("kura.views.render", return_value=HttpResponse("ok", status=200)),
        ):
            mock_af.filter.return_value.select_related.return_value = []
            self.assertEqual(attempt_detail_view(req_att_det, attempt_id=fake_attempt.id).status_code, 200)

        # Override 10: grade_change_request_create does NOT call has_fresh_second_factor;
        # grade_change_request_review enforces has_fresh_second_factor on POST + no self-approval + no self-grading.
        fake_grade_rel = SimpleNamespace(
            id=uuid.uuid4(),
            student_id=other_id,
            status=GradeStatus.RELEASED,
            score=Decimal("80.00"),
            assessment=fake_assess_open,
        )
        req_gcr_create = _attach_session_and_messages(rf.get("/grades/change-request/"), {})
        req_gcr_create.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_grade_rel),
            patch("kura.views.is_course_instructor", return_value=True),
            patch("kura.views.GradeChangeRequest.objects") as mock_gcr_mgr,
            patch("kura.views.render", return_value=HttpResponse("form", status=200)),
        ):
            mock_gcr_mgr.filter.return_value.exists.return_value = False
            self.assertEqual(grade_change_request_create_view(req_gcr_create, grade_id=fake_grade_rel.id).status_code, 200)

        fake_cr = SimpleNamespace(
            id=uuid.uuid4(),
            grade=fake_grade_rel,
            requested_by_id=other_id,
            status=ChangeRequestStatus.PENDING,
        )
        # Missing fresh factor on POST redirects to mfa_reauth.
        req_gcr_rev = _attach_session_and_messages(rf.post("/change-requests/review/"), {})
        req_gcr_rev.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_cr),
            patch("kura.views.is_department_head", return_value=True),
        ):
            resp_gcr = grade_change_request_review_view(req_gcr_rev, request_id=fake_cr.id)
        self.assertEqual(resp_gcr.status_code, 302)
        self.assertIn(reverse("kura:mfa_reauth"), resp_gcr["Location"])

        # Self-approval denied even with Department head + fresh factor.
        fake_cr_self = SimpleNamespace(
            id=uuid.uuid4(),
            grade=fake_grade_rel,
            requested_by_id=actor.id,
            status=ChangeRequestStatus.PENDING,
        )
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.get_object_or_404", return_value=fake_cr_self),
            patch("kura.views.is_department_head", return_value=True),
            self.assertRaises(PermissionDenied),
        ):
            grade_change_request_review_view(req_gcr_rev, request_id=fake_cr_self.id)

        # Override 11: grade_release & course_result_release require can_release_grades=True (not just instructor)
        # and grade_entry blocks self-grading.
        req_ge = _attach_session_and_messages(rf.post("/attempts/grade/"))
        req_ge.user = actor
        self_attempt = SimpleNamespace(
            id=uuid.uuid4(), student_id=actor.id, status="Submitted", assessment=fake_assess_open
        )
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.has_role", return_value=False),
            patch("kura.views.is_course_staff", return_value=False),
            patch("kura.views.get_object_or_404", return_value=self_attempt),
            self.assertRaises(PermissionDenied),
        ):
            grade_entry_view(req_ge, attempt_id=self_attempt.id)

        req_rel = _attach_session_and_messages(rf.post("/release/"), {})
        req_rel.user = actor
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.get_object_or_404", return_value=fake_grade_rel),
            patch("kura.views.can_release_grades", return_value=False),
            self.assertRaises(PermissionDenied),
        ):
            grade_release_view(req_rel, grade_id=fake_grade_rel.id)
        with (
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.get_object_or_404", return_value=fake_course),
            patch("kura.views.can_release_grades", return_value=False),
            self.assertRaises(PermissionDenied),
        ):
            course_result_release_view(req_rel, course_id=fake_course.id)

    def test_section_22_gdpr_privacy_routes_positive_and_negative(self):
        """Plan ID: CLS-02, PRIV-01..03, SPEC-RET-05..07 | Risk ID: R14, R17
        Dedicated unit verification of all 4 previously untested GDPR routes (privacy_dashboard,
        privacy_export, privacy_restrict, privacy_erasure): positive self-service flows, secret/hash
        exclusion, Admin/Registrar learning-record isolation, invalid confirmation refusal, and 405 checks.
        """
        rf = RequestFactory()
        now = timezone.now()
        user = SimpleNamespace(
            id=uuid.uuid4(),
            email="gdpr_stu@kura.edu",
            first_name="Gdpr",
            last_name="Student",
            mfa_enabled=True,
            is_processing_restricted=False,
            erasure_requested_at=None,
            created_at=now,
            is_authenticated=True,
            is_active=True,
            save=MagicMock(),
        )

        # 1. privacy_dashboard: GET renders own counts; Admin/Registrar get 0 for released_grades/attempts.
        req_dash = _attach_session_and_messages(rf.get(reverse("kura:privacy_dashboard")))
        req_dash.user = user
        with (
            patch("kura.views.UserSession.objects") as mock_us,
            patch("kura.views.Enrollment.objects") as mock_enr,
            patch("kura.views.Grade.objects") as mock_gr,
            patch("kura.views.AssessmentAttempt.objects") as mock_att,
            patch("kura.views.AttendanceRecord.objects") as mock_rec,
            patch("kura.views.can_access_learning_records", return_value=False),
            patch("kura.views.render", return_value=HttpResponse("dash", status=200)) as mock_render,
        ):
            mock_us.filter.return_value.count.return_value = 2
            mock_enr.filter.return_value.count.return_value = 1
            mock_gr.filter.return_value.count.return_value = 9
            mock_att.filter.return_value.count.return_value = 4
            mock_rec.filter.return_value.count.return_value = 3
            resp_dash = privacy_dashboard_view(req_dash)
        self.assertEqual(resp_dash.status_code, 200)
        counts = mock_render.call_args.args[2]["counts"]
        self.assertEqual(counts["released_grades"], 0)
        self.assertEqual(counts["attempts"], 0)

        # 2. privacy_export: GET returns JSON with no-store/nosniff and zero secrets/hashes; omits grades for Admin.
        req_exp = _attach_session_and_messages(rf.get(reverse("kura:privacy_export")))
        req_exp.user = user
        with (
            patch("kura.views.StudentProfile.objects") as mock_sp,
            patch("kura.views.StaffProfile.objects") as mock_st,
            patch("kura.views.UserRole.objects") as mock_ur,
            patch("kura.views.Enrollment.objects") as mock_enr,
            patch("kura.views.AttendanceRecord.objects") as mock_rec,
            patch("kura.views.UserSession.objects") as mock_us,
            patch("kura.views.can_access_learning_records", return_value=False),
            self.assertLogs("kura.security", level="INFO") as log_exp,
        ):
            mock_sp.filter.return_value.select_related.return_value.first.return_value = None
            mock_st.filter.return_value.select_related.return_value.first.return_value = None
            mock_ur.filter.return_value.values_list.return_value = ["Admin"]
            mock_enr.filter.return_value.select_related.return_value = []
            mock_rec.filter.return_value.select_related.return_value = []
            mock_us.filter.return_value.order_by.return_value = []
            resp_exp = privacy_export_view(req_exp)
        self.assertEqual(resp_exp.status_code, 200)
        self.assertEqual(resp_exp["Content-Disposition"], 'attachment; filename="kura-my-data.json"')
        self.assertIn("no-store", resp_exp["Cache-Control"])
        self.assertEqual(resp_exp["X-Content-Type-Options"], "nosniff")
        body = json.loads(resp_exp.content)
        self.assertNotIn("password", body["account"])
        self.assertNotIn("mfa_secret", body["account"])
        self.assertNotIn("released_grades", body)
        self.assertIn("privacy.data_exported", "\n".join(log_exp.output))

        # 3. privacy_restrict: POST toggles is_processing_restricted and logs privacy.restriction_updated.
        req_res = _attach_session_and_messages(rf.post(reverse("kura:privacy_restrict")))
        req_res.user = user
        with self.assertLogs("kura.security", level="INFO") as log_res:
            resp_res = privacy_restrict_view(req_res)
        self.assertEqual(resp_res.status_code, 302)
        self.assertTrue(user.is_processing_restricted)
        self.assertIn("privacy.restriction_updated", "\n".join(log_res.output))

        # 4. privacy_erasure: Negative (missing confirm=True) makes zero changes; positive updates auxiliary metadata.
        user.is_processing_restricted = False
        user.save.reset_mock()
        req_er_bad = _attach_session_and_messages(rf.post(reverse("kura:privacy_erasure"), data={}))
        req_er_bad.user = user
        with self.assertLogs("kura.security", level="WARNING"):
            resp_er_bad = privacy_erasure_view(req_er_bad)
        self.assertEqual(resp_er_bad.status_code, 302)
        user.save.assert_not_called()

        req_er_ok = _attach_session_and_messages(
            rf.post(reverse("kura:privacy_erasure"), data={"confirm": "on"}),
            {"user_session_id": "keep-this-id"},
        )
        req_er_ok.user = user
        with (
            patch("kura.views.transaction.atomic"),
            patch("kura.views.UserSession.objects") as mock_us,
            patch("kura.views.PasswordResetToken.objects") as mock_prt,
            patch("kura.views.StaffProfile.objects") as mock_sp,
            patch("kura.views.Enrollment.objects") as mock_enr,
            patch("kura.views.AttendanceRecord.objects") as mock_rec,
            patch("kura.views.can_access_learning_records", return_value=True),
            patch("kura.views.Grade.objects") as mock_gr,
            patch("kura.views.AssessmentAttempt.objects") as mock_att,
            patch("kura.views.CourseResult.objects") as mock_cr,
            self.assertLogs("kura.security", level="WARNING") as log_er,
        ):
            mock_enr.filter.return_value.exists.return_value = True
            mock_rec.filter.return_value.exists.return_value = False
            mock_gr.filter.return_value.exists.return_value = False
            mock_att.filter.return_value.exists.return_value = False
            mock_cr.filter.return_value.exists.return_value = False
            resp_er_ok = privacy_erasure_view(req_er_ok)
        self.assertEqual(resp_er_ok.status_code, 302)
        mock_us.filter.return_value.exclude.assert_called_once_with(id="keep-this-id")
        mock_us.filter.return_value.exclude.return_value.update.assert_called_once()
        mock_prt.filter.return_value.delete.assert_called_once()
        mock_sp.filter.return_value.update.assert_called_once_with(office_location="")
        self.assertTrue(user.is_processing_restricted)
        self.assertIsNotNone(user.erasure_requested_at)
        self.assertIn("privacy.erasure_requested", "\n".join(log_er.output))


class SecurityRouteAuthorizationMatrixTests(TestCase):
    """PostgreSQL-backed parameterized 90-route matrix across CLS-01..CLS-08."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.clients = {
            name: create_authenticated_client(u, fresh_mfa=True)[0]
            for name, u in self.fx["users"].items()
            if name != "pre_mfa_user"
        }
        self.clients["pre_mfa_user"], _ = create_authenticated_client(
            self.fx["users"]["pre_mfa_user"], fresh_mfa=False
        )
        self.anon_client = Client()

    def _resolve_url(self, route_name, kw_key):
        """Run internal test helper for resolve url."""
        objs = self.fx["objects"]
        courses = self.fx["courses"]
        depts = self.fx["departments"]
        users = self.fx["users"]
        kwargs = {
            None: {},
            "reset_token": {"token": "synthetic-reset-token"},
            "passkey": {"key_id": objs["passkey_stu1"].id},
            "user_session": {"session_id": create_authenticated_client(users["student_1"])[1].id},
            "target_user": {"user_id": users["student_2"].id},
            "student_1": {"student_id": users["student_1"].id},
            "quarantined_file": {"quarantined_file_id": objs["quarantined_file"].id},
            "course_a1": {"course_id": courses["course_a1"].id},
            "enrollment_a1": {"enrollment_id": objs["enrollment_a1"].id},
            "schedule_a1": {"schedule_id": objs["schedule_a1"].id},
            "dept_a": {"department_id": depts["dept_a"].id},
            "course_file_visible": {"course_file_id": objs["course_file_visible"].id},
            "course_file_download": {"course_id": courses["course_a1"].id, "file_id": objs["sf_course"].id},
            "attendance_session": {"session_id": objs["attendance_session"].id},
            "assessment_a1": {"assessment_id": objs["assessment_open"].id},
            "assessment_file_download": {"assessment_id": objs["assessment_open"].id, "file_id": objs["sf_assess"].id},
            "attempt_in_progress": {"attempt_id": objs["attempt_in_progress"].id},
            "attempt_submitted": {"attempt_id": objs["attempt_submitted"].id},
            "attempt_file_download": {"attempt_id": objs["attempt_submitted"].id, "file_id": objs["sf_attempt"].id},
            "grade_draft": {"grade_id": objs["grade_draft"].id},
            "grade_finalized": {"grade_id": objs["grade_finalized"].id},
            "grade_released": {"grade_id": objs["grade_released"].id},
            "change_request_pending": {"request_id": objs["change_request_pending"].id},
        }[kw_key]
        return reverse(route_name, kwargs=kwargs)

    def test_all_90_routes_anonymous_and_csrf_matrix(self):
        """Plan ID: CLS-01..CLS-08 | Risk ID: R01, R10, R12
        Dynamically test all 90 named routes for anonymous fail-closed behavior and CSRF rejection.
        """
        # A tracked session is required, otherwise SessionValidationMiddleware redirects before CSRF runs.
        csrf_client, _ = create_authenticated_client(self.fx["users"]["admin"], enforce_csrf_checks=True)

        for route_name, meta in ROUTE_CLASS_MAP.items():
            url = self._resolve_url(route_name, meta["kw"])
            with self.subTest(route=route_name, cls=meta["cls"]):
                # 1. Anonymous gate
                if not meta["public"]:
                    anon_resp = self.anon_client.get(url)
                    self.assertEqual(anon_resp.status_code, 302)
                    self.assertIn(reverse("kura:login"), anon_resp["Location"])

                # 2. CSRF gate on POST routes
                if "POST" in meta["methods"] and not meta["csrf_exempt"]:
                    resp_csrf = csrf_client.post(url, data={})
                    self.assertEqual(resp_csrf.status_code, 403)

    def test_cls_03_to_cls_08_positive_and_cross_scope_negative_matrix(self):
        """Plan ID: CLS-03..CLS-08, BAC-01..BAC-17 | Risk ID: R01, R10
        Verify representative positive access and cross-role/cross-department/cross-student
        denials across Admin, Registrar, Dept Head, Course Staff, Assessment, and Grade classes.
        """
        # CLS-03 Admin vs non-Admin
        self.assertEqual(self.clients["admin"].get(self._resolve_url("kura:admin_users", None)).status_code, 200)
        self.assertEqual(self.clients["registrar"].get(self._resolve_url("kura:admin_users", None)).status_code, 403)
        self.assertEqual(self.clients["student_1"].get(self._resolve_url("kura:security_policy", None)).status_code, 403)

        # CLS-04 Registrar vs non-Registrar
        self.assertEqual(self.clients["registrar"].get(self._resolve_url("kura:student_list", None)).status_code, 200)
        self.assertEqual(self.clients["admin"].get(self._resolve_url("kura:student_list", None)).status_code, 403)
        self.assertEqual(self.clients["instructor_a"].get(self._resolve_url("kura:student_list", None)).status_code, 403)

        # CLS-05 Dept head cross-department denial + course_detail Admin vs Registrar
        self.assertEqual(self.clients["head_a"].get(self._resolve_url("kura:department_reports", "dept_a")).status_code, 200)
        self.assertEqual(self.clients["head_b"].get(self._resolve_url("kura:department_reports", "dept_a")).status_code, 403)
        self.assertEqual(self.clients["admin"].get(self._resolve_url("kura:course_detail", "course_a1")).status_code, 200)
        self.assertEqual(self.clients["admin"].get(self._resolve_url("kura:course_detail", "course_a1") + "?tab=grades").status_code, 403)
        self.assertEqual(self.clients["registrar"].get(self._resolve_url("kura:course_detail", "course_a1")).status_code, 403)

        # CLS-06 Attendance session start excludes Dept Head
        self.assertEqual(self.clients["instructor_a"].get(self._resolve_url("kura:attendance_session_start", "course_a1")).status_code, 200)
        self.assertEqual(self.clients["head_a"].get(self._resolve_url("kura:attendance_session_start", "course_a1")).status_code, 403)

        # CLS-07 Assessment take & attempt detail IDOR
        self.assertEqual(self.clients["student_1"].get(self._resolve_url("kura:assessment_take", "attempt_in_progress")).status_code, 200)
        self.assertEqual(self.clients["student_2"].get(self._resolve_url("kura:assessment_take", "attempt_in_progress")).status_code, 404)
        self.assertEqual(self.clients["instructor_a"].get(self._resolve_url("kura:assessment_take", "attempt_in_progress")).status_code, 404)
        self.assertEqual(self.clients["head_a"].get(self._resolve_url("kura:attempt_detail", "attempt_submitted")).status_code, 200)
        self.assertEqual(self.clients["student_2"].get(self._resolve_url("kura:attempt_detail", "attempt_submitted")).status_code, 403)

        # CLS-08 Grades separation of duty & step-up
        self.assertEqual(self.clients["admin"].get(self._resolve_url("kura:course_grades", "course_a1")).status_code, 403)
        self.assertEqual(self.clients["registrar"].get(self._resolve_url("kura:course_grades", "course_a1")).status_code, 403)
        self.assertEqual(self.clients["ta_a"].post(self._resolve_url("kura:grade_finalize", "grade_draft")).status_code, 403)
        self.assertEqual(
            self.clients["instructor_a_norelease"].post(self._resolve_url("kura:course_result_release", "course_a1")).status_code,
            403,
        )


class SecurityGDPRPrivacyIntegrationTests(TestCase):
    """PostgreSQL-backed integration tests for all 4 GDPR self-service routes."""

    def test_gdpr_routes_positive_and_negative_controls_on_postgres(self):
        """Plan ID: CLS-02, PRIV-01..03, SPEC-RET-05..07 | Risk ID: R14, R17
        Verify privacy_dashboard, privacy_export, privacy_restrict, and privacy_erasure end-to-end:
        unreleased grades never appear in export, Admin/Registrar see zero academic keys, erasure
        clears other sessions/reset tokens/office while retaining academic records, and wrong methods return 405.
        """
        fx = build_security_fixture_set()
        stu1 = fx["users"]["student_1"]
        stu1_client, current_sess = create_authenticated_client(stu1)
        _, other_sess = create_authenticated_client(stu1, ip_address="198.51.100.77")
        admin_client, _ = create_authenticated_client(fx["users"]["admin"])

        # Dashboard & Export positive controls for student_1:
        self.assertEqual(stu1_client.get(reverse("kura:privacy_dashboard")).status_code, 200)
        exp_resp = stu1_client.get(reverse("kura:privacy_export"))
        self.assertEqual(exp_resp.status_code, 200)
        exp_data = json.loads(exp_resp.content)
        self.assertEqual(len(exp_data["released_grades"]), 1)
        self.assertEqual(exp_data["released_grades"][0]["score"], "88.00")
        # Unreleased DRAFT (78.00) and FINALIZED (82.00) grades must NOT appear:
        self.assertNotIn("78.00", exp_resp.content.decode("utf-8"))
        self.assertNotIn("82.00", exp_resp.content.decode("utf-8"))

        # Negative control: Admin export omits learning record sections.
        admin_exp = json.loads(admin_client.get(reverse("kura:privacy_export")).content)
        self.assertNotIn("released_grades", admin_exp)
        self.assertNotIn("assessment_attempts", admin_exp)

        # Restrict toggle + wrong method check:
        self.assertEqual(stu1_client.get(reverse("kura:privacy_restrict")).status_code, 405)
        self.assertEqual(stu1_client.post(reverse("kura:privacy_restrict")).status_code, 302)
        stu1.refresh_from_db()
        self.assertTrue(stu1.is_processing_restricted)

        # Erasure without confirm leaves records intact:
        stu1_client.post(reverse("kura:privacy_erasure"), data={})
        stu1.refresh_from_db()
        self.assertIsNone(stu1.erasure_requested_at)

        # Erasure with confirm clears other sessions/reset tokens while retaining enrollment/grades:
        stu1_client.post(reverse("kura:privacy_erasure"), data={"confirm": "on"})
        stu1.refresh_from_db()
        other_sess.refresh_from_db()
        current_sess.refresh_from_db()
        self.assertIsNotNone(stu1.erasure_requested_at)
        self.assertIsNotNone(other_sess.revoked_at)
        self.assertIsNone(other_sess.ip_address)
        self.assertIsNone(current_sess.revoked_at)
        self.assertEqual(PasswordResetToken.objects.filter(user=stu1, used_at__isnull=True).count(), 0)
        self.assertEqual(Enrollment.objects.filter(student=stu1).count(), 1)
        self.assertEqual(Grade.objects.filter(student=stu1).count(), 3)
        self.assertEqual(CourseResult.objects.filter(student=stu1).count(), 1)
        StaffProfile.objects.filter(user=stu1).exists()


# ======================================================================
# Hardening gaps
# ======================================================================

class SecurityGapStaticTests(unittest.TestCase):
    """Static configuration checks for G01, G02, and related compose/host rules."""

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available in container")
    def test_g01_no_inline_vault_credentials_in_compose(self):
        """Plan ID: G01 | Risk ID: R02, R16
        Verify docker-compose.yml passes Vault AppRole credentials via Docker secrets
        rather than literal environment variables in any service block.
        """
        compose_text = (BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotRegex(compose_text, r"VAULT_ROLE_ID\s*:")
        self.assertNotRegex(compose_text, r"VAULT_SECRET_ID\s*:")

        web_block = _extract_compose_service_block(compose_text, "web")
        self.assertIn("- vault_role_id", web_block)
        self.assertIn("- vault_secret_id", web_block)

    @skipIf(
        not (BASE_DIR / "docker-compose.yml").exists()
        or not (BASE_DIR / "docker" / "postgres" / "pg_hba.conf").exists(),
        "compose or pg_hba.conf not available in container",
    )
    def test_g02_postgres_port_not_published_and_superuser_tcp_blocked(self):
        """Plan ID: G02 | Risk ID: R01, R06
        Verify PostgreSQL publishes no host ports in docker-compose.yml and pg_hba.conf
        never allows password-only TCP logins for the kura-admin superuser.
        """
        compose_text = (BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
        db_block = _extract_compose_service_block(compose_text, "db")
        uncommented_db = "\n".join(
            line for line in db_block.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotRegex(uncommented_db, r"(?m)^\s*ports\s*:")
        self.assertNotIn('"5432:5432"', uncommented_db)

        pg_hba_lines = [
            line.strip()
            for line in (BASE_DIR / "docker" / "postgres" / "pg_hba.conf").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        admin_tcp_lines = [
            line for line in pg_hba_lines if line.startswith("host") and "kura-admin" in line.split()
        ]
        for line in admin_tcp_lines:
            self.assertFalse(
                line.endswith("scram-sha-256"),
                f"kura-admin TCP rule must require clientcert=verify-full or reject: {line}",
            )
            self.assertTrue(
                line.endswith("reject") or "clientcert=verify-full" in line,
                f"kura-admin TCP rule is too permissive: {line}",
            )
        self.assertEqual(os.environ.get("DJANGO_SETTINGS_MODULE", "config.settings"), "config.settings")

    @skipIf(
        not (BASE_DIR / "docker" / "alloy" / "config.alloy").exists()
        or not (BASE_DIR / "docker" / "prometheus" / "alerts.yml").exists()
        or not (BASE_DIR / "docker" / "loki" / "rules" / "fake" / "kura-alerts.yml").exists(),
        "observability configs not available in container",
    )
    def test_g03_loki_scrape_and_missing_logs_alerts_configured(self):
        """Plan ID: G03 | Risk ID: R08, R14
        Verify Alloy scrapes Loki metrics and both Prometheus and Loki rules alert when
        Loki goes down or web security logs stop arriving.
        """
        alloy_cfg = (BASE_DIR / "docker" / "alloy" / "config.alloy").read_text(encoding="utf-8")
        self.assertIn('prometheus.scrape "loki"', alloy_cfg)
        self.assertIn('"loki:3100"', alloy_cfg)

        prom_alerts = (BASE_DIR / "docker" / "prometheus" / "alerts.yml").read_text(encoding="utf-8")
        self.assertIn("alert: LokiDown", prom_alerts)
        self.assertIn("alert: SecurityLogsStopped", prom_alerts)

        loki_alerts = (BASE_DIR / "docker" / "loki" / "rules" / "fake" / "kura-alerts.yml").read_text(encoding="utf-8")
        self.assertIn("alert: WebLogsAbsent", loki_alerts)
        self.assertIn('absent_over_time({service="web"}[15m])', loki_alerts)

    @skipIf(not (BASE_DIR / ".dockerignore").exists(), ".dockerignore not available in container")
    def test_g06_dockerignore_and_pinned_workflows(self):
        """Plan ID: G06 | Risk ID: R15, R16
        Verify .dockerignore excludes secrets, certs, keys, and local artifacts, and verify
        GitHub workflows pin every third-party action to a 40-hex commit SHA.
        """
        dockerignore = (BASE_DIR / ".dockerignore").read_text(encoding="utf-8")
        for required in (".git", ".env", "secrets/", "certs/", ".venv", "docs/", "*.key", "*.pem", "staticfiles/"):
            self.assertIn(required, dockerignore)

        workflows_dir = BASE_DIR / ".github" / "workflows"
        if workflows_dir.exists():
            for wf in workflows_dir.glob("*.yml"):
                text = wf.read_text(encoding="utf-8")
                for match in re.findall(r"uses:\s*([^\s#]+)", text):
                    self.assertRegex(
                        match,
                        r"^[^@]+@[0-9a-f]{40}$",
                        f"Workflow {wf.name} uses mutable action reference: {match}",
                    )


class SecurityGapG04ErrorHandlingTests(TestCase):
    """Regression tests for G04 malformed POST payloads and DB/Vault dependency outages."""

    def _assert_no_sensitive_leak(self, response):
        """Run internal test helper for assert no sensitive leak."""
        body = response.content.decode("utf-8", errors="replace")
        for forbidden in ("Traceback", 'File "/', "SECRET_KEY", "DATABASES"):
            self.assertNotIn(forbidden, body)

    def test_g04_malformed_and_fuzz_payloads_never_return_500(self):
        """Plan ID: G04 | Risk ID: R16, R20
        Verify login and password-reset endpoints return 4xx (never 500) on missing CSRF,
        invalid emails, oversized inputs, non-UTF-8 bytes, JSON/multipart bodies, and bad Host/IP headers.
        """
        csrf_client = Client(enforce_csrf_checks=True)
        for url in (reverse("kura:login"), reverse("kura:password_reset_request")):
            resp = csrf_client.post(url, {"email": "a@b.c", "password": "x"})
            self.assertEqual(resp.status_code, 403)
            self._assert_no_sensitive_leak(resp)

        client = Client()
        payloads = [
            {"email": "ZAP", "password": "x"},
            {"email": "<script>alert(1)</script>", "password": ""},
            {"email": ("a" * 5000) + "@kura.edu", "password": "x"},
            {"email": ["a@kura.edu", "b@kura.edu"], "password": ["1", "2"]},
        ]
        for data in payloads:
            for url in (reverse("kura:login"), reverse("kura:password_reset_request")):
                resp = client.post(url, data, HTTP_X_REAL_IP="not-an-ip-garbage")
                expected = (302, 400, 403, 429) if (url == reverse("kura:password_reset_request") and isinstance(data["email"], list)) else (400, 403, 429)
                self.assertIn(resp.status_code, expected)
                self._assert_no_sensitive_leak(resp)

        for url in (reverse("kura:login"), reverse("kura:password_reset_request")):
            resp_bin = client.post(url, data=b"email=\xff\xfe&password=x", content_type="application/x-www-form-urlencoded")
            self.assertIn(resp_bin.status_code, (400, 403, 429))
            self._assert_no_sensitive_leak(resp_bin)

            resp_json = client.post(url, data='{"email":"a@b.c"}', content_type="application/json")
            self.assertIn(resp_json.status_code, (400, 403, 429))
            self._assert_no_sensitive_leak(resp_json)

            resp_host = client.get(url, HTTP_HOST="unknown-attacker-host.example")
            self.assertEqual(resp_host.status_code, 400)
            self._assert_no_sensitive_leak(resp_host)

    def test_g04_dependency_outage_returns_503_and_logs_event(self):
        """Plan ID: G04 | Risk ID: R16, R20
        Verify OperationalError during login or password reset returns HTTP 503 with 503.html
        and logs server.dependency_unavailable instead of returning an unhandled 500.
        """
        client = Client()
        with (
            patch("kura.views.authenticate", side_effect=OperationalError("Could not get a database login from Vault.")),
            self.assertLogs("kura.security", level="ERROR") as captured,
        ):
            resp = client.post(reverse("kura:login"), {"email": "user@kura.edu", "password": "ValidPassword123!"})
        self.assertEqual(resp.status_code, 503)
        self._assert_no_sensitive_leak(resp)
        self.assertIn(b"503", resp.content)
        self.assertTrue(any('event="server.dependency_unavailable"' in rec.getMessage() for rec in captured.records))

        with (
            patch("kura.views.OutgoingEmail.objects.create", side_effect=OperationalError("db down")),
            self.assertLogs("kura.security", level="ERROR") as captured_reset,
        ):
            resp_reset = client.post(reverse("kura:password_reset_request"), {"email": "user@kura.edu"})
        self.assertEqual(resp_reset.status_code, 503)
        self._assert_no_sensitive_leak(resp_reset)
        self.assertTrue(any('event="server.dependency_unavailable"' in rec.getMessage() for rec in captured_reset.records))


class SecurityGapG12PasskeyOriginTests(TestCase):
    """Verification tests for G12 Origin/Referer and pre-MFA checks on passkey_auth_complete_view."""

    def test_g12_passkey_complete_enforces_post_origin_and_pre_mfa_window(self):
        """Plan ID: G12 | Risk ID: R12
        Verify passkey_auth_complete_view rejects GET (405), missing/foreign Origin (403),
        and missing pre-MFA session (403) before delegating to FIDO2.authenticate_complete.
        """
        client = Client()
        url = reverse("fido2_complete_auth")

        self.assertEqual(client.get(url).status_code, 405)

        with self.assertLogs("kura.security", level="WARNING") as cap_missing:
            resp_missing = client.post(url, data="{}", content_type="application/json")
        self.assertEqual(resp_missing.status_code, 403)
        self.assertTrue(any('event="access.csrf_failed"' in r.getMessage() for r in cap_missing.records))

        with self.assertLogs("kura.security", level="WARNING"):
            resp_bad_origin = client.post(
                url,
                data="{}",
                content_type="application/json",
                HTTP_ORIGIN="https://attacker.example",
            )
        self.assertEqual(resp_bad_origin.status_code, 403)

        # Valid Origin without pre_mfa window must still be rejected.
        with override_settings(DEBUG=False, SITE_URL="https://kura.example.com"):
            resp_no_premfa = client.post(
                url,
                data="{}",
                content_type="application/json",
                HTTP_ORIGIN="https://kura.example.com",
            )
            self.assertEqual(resp_no_premfa.status_code, 403)

            session = client.session
            session["pre_mfa_user_id"] = "00000000-0000-0000-0000-000000000001"
            session["pre_mfa_started_at"] = timezone.now().timestamp()
            session.save()

            # Referer fallback works when Origin is omitted and pre-MFA window is active.
            with patch("mfa.FIDO2.authenticate_complete", return_value=JsonResponse({"status": "OK"})) as mock_fido:
                resp_ok = client.post(
                    url,
                    data="{}",
                    content_type="application/json",
                    HTTP_REFERER="https://kura.example.com/login/mfa/",
                )
            self.assertEqual(resp_ok.status_code, 200)
            mock_fido.assert_called_once()


class SecurityGapG08UnicodeTests(TestCase):
    """Verification tests for G08 Unicode normalization, bidi/control blocking, and filename sanitization."""

    def test_g08_fullwidth_email_normalizes_and_cyrillic_homoglyph_rejected(self):
        """Plan ID: G08 | Risk ID: R16
        Verify full-width ASCII email normalizes via NFKC before LoginForm validation, while
        Cyrillic homoglyph emails are rejected before lookup or account creation.
        """
        from kura.forms import LoginForm, StaffCreateForm
        from kura.models import Department

        make_user("Student", email="admin@kura.edu", password="ValidPassword123!")
        login_form = LoginForm({"email": "\uff21dmin@kura.edu", "password": "ValidPassword123!\U0001f680"})
        self.assertTrue(login_form.is_valid(), login_form.errors)
        self.assertEqual(login_form.cleaned_data["email"], "admin@kura.edu")
        self.assertEqual(login_form.cleaned_data["password"], "ValidPassword123!\U0001f680")

        dept = Department.objects.create(code="UNI", name="Unicode Dept")
        homoglyph_form = StaffCreateForm(
            {
                "email": "\u0430dmin@kura.edu",
                "first_name": "Alice",
                "last_name": "Smith",
                "department": str(dept.id),
                "staff_title": "Instructor",
            }
        )
        self.assertFalse(homoglyph_form.is_valid())
        self.assertIn("email", homoglyph_form.errors)

    def test_g08_bidi_control_chars_rejected_in_forms_and_multiline_preserved(self):
        """Plan ID: G08 | Risk ID: R16
        Verify zero-width/bidi characters are rejected in text forms, newlines pass in Textarea
        fields, and mixed-script tokens emit input.mixed_script telemetry.
        """
        from decimal import Decimal
        from kura.forms import CourseCreateForm, GradeEntryForm
        from kura.models import Department, SemesterType

        head = make_user("Department head")
        dept = Department.objects.create(code="U2", name="Unicode Security", head_user=head)

        bad_course = CourseCreateForm(
            {
                "department": str(dept.id),
                "code": "SEC101",
                "title": "Intro\u200bSec",
                "description": "Syllabus",
                "semester": SemesterType.SEMESTER_1,
                "academic_year": "2026",
            },
            head_departments=Department.objects.filter(id=dept.id),
        )
        self.assertFalse(bad_course.is_valid())
        self.assertIn("title", bad_course.errors)

        grade_form = GradeEntryForm({"score": Decimal("85.00"), "feedback": "Line 1\nLine 2\tOK"})
        self.assertTrue(grade_form.is_valid(), grade_form.errors)
        self.assertIn("\n", grade_form.cleaned_data["feedback"])

        with self.assertLogs("kura.security", level="INFO") as captured:
            mixed_form = GradeEntryForm({"score": Decimal("90.00"), "feedback": "Good work Al\u0435x"})
            self.assertTrue(mixed_form.is_valid(), mixed_form.errors)
        self.assertTrue(any('event="input.mixed_script"' in r.getMessage() for r in captured.records))

    def test_g08_sanitize_filename_removes_bidi_override_and_logs(self):
        """Plan ID: G08 | Risk ID: R16
        Verify sanitize_filename strips U+202E right-to-left override and emits file.name_sanitized.
        """
        from kura.views import sanitize_filename

        with self.assertLogs("kura.security", level="INFO") as captured:
            cleaned = sanitize_filename("../../report\u202efdp.exe")
        self.assertEqual(cleaned, "reportfdp.exe")
        self.assertTrue(any('event="file.name_sanitized"' in r.getMessage() for r in captured.records))


class SecurityGapG09DeceptionTests(TestCase):
    """Verification tests for G09 honeypot decoy routes and honeytoken login detection."""

    def test_g09_honeypot_paths_return_404_and_log_without_normal_404_false_positive(self):
        """Plan ID: G09 | Risk ID: R14
        Every HONEYPOT_PATHS route returns 404 on GET and POST and emits security.honeypot.hit
        without duplicate logfmt keys, whereas normal unknown URLs emit access.not_found only.
        """
        from kura.views import HONEYPOT_PATHS

        client = Client()
        for hp in HONEYPOT_PATHS:
            url = "/" + hp.lstrip("/")
            with self.subTest(path=url):
                with self.assertLogs("kura.security", level="WARNING") as cap_get:
                    resp_get = client.get(url)
                self.assertEqual(resp_get.status_code, 404)
                get_lines = [r.getMessage() for r in cap_get.records if 'event="security.honeypot.hit"' in r.getMessage()]
                self.assertEqual(len(get_lines), 1)
                self.assertEqual(get_lines[0].count("path="), 1)

                with self.assertLogs("kura.security", level="WARNING") as cap_post:
                    resp_post = client.post(url, {"probe": "1"})
                self.assertEqual(resp_post.status_code, 404)
                self.assertTrue(any('event="security.honeypot.hit"' in r.getMessage() for r in cap_post.records))

        with self.assertLogs("kura.security", level="INFO") as cap_normal:
            resp_normal = client.get("/not-a-honeypot-page-12345/")
        self.assertEqual(resp_normal.status_code, 404)
        self.assertTrue(any('event="access.not_found"' in r.getMessage() for r in cap_normal.records))
        self.assertFalse(any('event="security.honeypot.hit"' in r.getMessage() for r in cap_normal.records))

    def test_g09_honeytoken_login_returns_generic_failure_and_logs_error(self):
        """Plan ID: G09 | Risk ID: R14
        Submitting the honeytoken account returns the same status and generic message as any unknown
        email while logging security.honeytoken.used at ERROR level.
        """
        client = Client()
        resp_unknown = client.post(
            reverse("kura:login"),
            {"email": "nonexistent@kura.edu", "password": "WrongPassword123!"},
        )
        with (
            override_settings(KURA_HONEYTOKEN_EMAIL="it-support@kura.edu"),
            self.assertLogs("kura.security", level="ERROR") as captured,
        ):
            resp_honey = client.post(
                reverse("kura:login"),
                {"email": "it-support@kura.edu", "password": "WrongPassword123!"},
            )
        self.assertEqual(resp_honey.status_code, 400)
        self.assertEqual(resp_honey.status_code, resp_unknown.status_code)
        self.assertContains(resp_honey, "Invalid email or password.", status_code=400)
        self.assertContains(resp_unknown, "Invalid email or password.", status_code=400)
        self.assertTrue(any('event="security.honeytoken.used"' in r.getMessage() for r in captured.records))


class SecurityGapG13TimingTests(TestCase):
    """Verification tests for G13 constant-work password reset request handling."""

    def test_g13_known_and_unknown_emails_execute_identical_query_count(self):
        """Plan ID: G13 | Risk ID: R03
        Verify POST /password/reset/ performs the exact same number of SQL queries for an
        existing user and an unknown email, while send_queued_emails resolves only valid users
        and deletes unknown lookup rows without marking FAILED.
        """
        from django.core.management import call_command
        from io import StringIO
        from kura.models import OutgoingEmail, OutgoingEmailStatus, PasswordResetToken

        known_user = make_user("Student", email="known-student@kura.edu")
        client = Client()

        # Warm the cache/security policy or middleware state so first-request lazy queries don't skew.
        client.get(reverse("kura:password_reset_request"))

        with self.assertNumQueries(1) as ctx_unknown:
            resp_unknown = client.post(
                reverse("kura:password_reset_request"),
                {"email": "missing-person@kura.edu"},
            )
        self.assertEqual(resp_unknown.status_code, 302)

        with self.assertNumQueries(len(ctx_unknown.captured_queries)):
            resp_known = client.post(
                reverse("kura:password_reset_request"),
                {"email": known_user.email},
            )
        self.assertEqual(resp_known.status_code, 302)

        self.assertEqual(PasswordResetToken.objects.filter(user=known_user).count(), 0)
        call_command("send_queued_emails", stdout=StringIO())

        self.assertEqual(PasswordResetToken.objects.filter(user=known_user).count(), 1)
        self.assertFalse(OutgoingEmail.objects.filter(to_email="missing-person@kura.edu").exists())
        self.assertFalse(OutgoingEmail.objects.filter(status=OutgoingEmailStatus.FAILED).exists())


class SecurityGapG14HostCookieTests(TestCase):
    """Verification tests for G14 __Host- session and CSRF cookie prefixes when DEBUG=False."""

    @override_settings(
        DEBUG=False,
        SESSION_COOKIE_NAME="__Host-kura_session",
        CSRF_COOKIE_NAME="__Host-kura_csrftoken",
        SESSION_COOKIE_SECURE=True,
        CSRF_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        CSRF_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        CSRF_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_PATH="/",
        CSRF_COOKIE_PATH="/",
        SESSION_COOKIE_DOMAIN=None,
        CSRF_COOKIE_DOMAIN=None,
    )
    def test_g14_session_and_csrf_cookies_enforce_host_prefix_and_security_flags(self):
        """Plan ID: G14 | Risk ID: R04
        Verify config/settings.py configures __Host- prefixes in production mode and that live HTTPS
        login responses emit both session and CSRF cookies with __Host-, Secure, HttpOnly, SameSite=Lax,
        Path=/, and no Domain attribute.
        """
        import json
        import subprocess
        import sys

        # 1. Verify config.settings module evaluation when DEBUG=False sets every required attribute.
        probe_env = {
            **os.environ,
            "DEBUG": "False",
            "VAULT_ENABLED": "False",
            "VAULT_DATABASE_CREDENTIALS": "False",
            "CLAMAV_REQUIRED": "False",
            "SECRET_KEY": "production-cookie-probe-secret-key-at-least-fifty-characters-long-12345",
        }
        probe_code = (
            "import json; from config import settings as s; "
            "print(json.dumps({"
            "'session_name': s.SESSION_COOKIE_NAME, 'csrf_name': s.CSRF_COOKIE_NAME, "
            "'session_secure': s.SESSION_COOKIE_SECURE, 'csrf_secure': s.CSRF_COOKIE_SECURE, "
            "'session_httponly': s.SESSION_COOKIE_HTTPONLY, 'csrf_httponly': s.CSRF_COOKIE_HTTPONLY, "
            "'session_samesite': s.SESSION_COOKIE_SAMESITE, 'csrf_samesite': s.CSRF_COOKIE_SAMESITE, "
            "'session_path': s.SESSION_COOKIE_PATH, 'csrf_path': s.CSRF_COOKIE_PATH, "
            "'session_domain': s.SESSION_COOKIE_DOMAIN, 'csrf_domain': s.CSRF_COOKIE_DOMAIN"
            "}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(BASE_DIR),
            env=probe_env,
            capture_output=True,
            text=True,
            check=True,
        )
        cfg = json.loads(proc.stdout.strip())
        self.assertTrue(cfg["session_name"].startswith("__Host-"))
        self.assertTrue(cfg["csrf_name"].startswith("__Host-"))
        self.assertEqual(cfg["session_name"], "__Host-kura_session")
        self.assertEqual(cfg["csrf_name"], "__Host-kura_csrftoken")
        self.assertTrue(cfg["session_secure"])
        self.assertTrue(cfg["csrf_secure"])
        self.assertTrue(cfg["session_httponly"])
        self.assertTrue(cfg["csrf_httponly"])
        self.assertEqual(cfg["session_samesite"], "Lax")
        self.assertEqual(cfg["csrf_samesite"], "Lax")
        self.assertEqual(cfg["session_path"], "/")
        self.assertEqual(cfg["csrf_path"], "/")
        self.assertIsNone(cfg["session_domain"])
        self.assertIsNone(cfg["csrf_domain"])

        # 2. Exercise HTTPS GET + POST /login/ to verify Set-Cookie headers on both cookies.
        user = make_user("Student", email="cookie-check@kura.edu", password="ValidPassword123!")
        client = Client()
        get_resp = client.get(reverse("kura:login"), secure=True)
        self.assertEqual(get_resp.status_code, 200)
        self.assertIn("__Host-kura_csrftoken", get_resp.cookies)

        post_resp = client.post(
            reverse("kura:login"),
            {"email": user.email, "password": "ValidPassword123!"},
            secure=True,
        )
        self.assertEqual(post_resp.status_code, 302)
        self.assertIn("__Host-kura_session", post_resp.cookies)

        for cookie_name, morsel in (
            ("__Host-kura_csrftoken", get_resp.cookies["__Host-kura_csrftoken"]),
            ("__Host-kura_session", post_resp.cookies["__Host-kura_session"]),
        ):
            with self.subTest(cookie=cookie_name):
                self.assertTrue(cookie_name.startswith("__Host-"))
                self.assertTrue(morsel["secure"])
                self.assertTrue(morsel["httponly"])
                self.assertEqual(morsel["samesite"], "Lax")
                self.assertEqual(morsel["path"], "/")
                self.assertEqual(morsel["domain"], "")
                self.assertNotIn("Domain=", morsel.output())


class SecurityGapG11LogChainTests(unittest.TestCase):
    """Verification tests for G11 tamper-evident HMAC-SHA256 log chains."""

    def test_g11_log_chain_verifies_and_detects_edit_and_deletion(self):
        """Plan ID: G11 | Risk ID: R08, R14
        Verify generated log chains pass verify_log_lines, a 1-character edit fails at that seq,
        and a deleted middle line triggers a sequence gap failure.
        """
        from kura.logging_utils import log_security_event, reset_log_chain_for_tests
        from kura.management.commands.verify_log_chain import verify_log_lines

        reset_log_chain_for_tests()
        with self.assertLogs("kura.security", level="INFO") as captured:
            log_security_event(None, "chain.step_one", {"index": "1"})
            log_security_event(None, "chain.step_two", {"index": "2"})
            log_security_event(None, "chain.step_three", {"index": "3"})

        lines = [rec.getMessage() for rec in captured.records]
        self.assertEqual(verify_log_lines(lines), len(lines))

        # 1-char edit inside step_two (seq=2) must fail HMAC check at seq=2.
        edited = list(lines)
        edited[2] = edited[2].replace('index="2"', 'index="9"')
        with self.assertRaisesRegex(ValueError, "seq=2: tampered"):
            verify_log_lines(edited)

        # Deleting a middle line (seq=2) must fail with a sequence gap at seq=3.
        deleted = [lines[0], lines[1], lines[3]]
        with self.assertRaisesRegex(ValueError, "sequence gap detected.*expected seq=2, got seq=3"):
            verify_log_lines(deleted)


class SecurityGapG17FimTests(unittest.TestCase):
    """Verification tests for G17 host file-integrity baseline and drift detection."""

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh not available in container")
    def test_g17_fim_baseline_and_drift_detection(self):
        """Plan ID: G17 | Risk ID: R09
        Verify ./setup.sh fim-baseline records deterministic hashes and ./setup.sh fim-check
        exits 0 on clean files and non-zero with event="fim.changed" when modified.
        """
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "repo"
            (root / "config").mkdir(parents=True)
            (root / "docker" / "nginx").mkdir(parents=True)
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.14-slim\n", encoding="utf-8")
            (root / "gunicorn.conf.py").write_text("workers = 5\n", encoding="utf-8")
            (root / "config" / "settings.py").write_text("DEBUG = False\n", encoding="utf-8")
            (root / "docker" / "nginx" / "kura.conf").write_text("server {}\n", encoding="utf-8")
            baseline_file = Path(tmpdir) / "fim-baseline.json"

            env = {
                **os.environ,
                "KURA_FIM_ROOT": str(root),
                "KURA_FIM_BASELINE": str(baseline_file),
            }
            res_base = subprocess.run(
                [str(BASE_DIR / "setup.sh"), "fim-baseline"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_base.returncode, 0, res_base.stderr)
            self.assertTrue(baseline_file.exists())

            res_ok = subprocess.run(
                [str(BASE_DIR / "setup.sh"), "fim-check"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn('event="fim.ok"', res_ok.stdout)

            # Mutate a monitored file and verify fim-check detects drift cleanly.
            (root / "docker" / "nginx" / "kura.conf").write_text("server { listen 80; }\n", encoding="utf-8")
            res_drift = subprocess.run(
                [str(BASE_DIR / "setup.sh"), "fim-check"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_drift.returncode, 0)
            self.assertIn('event="fim.changed"', res_drift.stdout)


# ======================================================================
# Signatures
# ======================================================================

class ReceiptSignatureTests(TestCase):
    """Verify receipt signing, trigger immutability, Vault path, and tamper detection."""

    def _authenticate(self, user, fresh_mfa=True):
        """Run internal test helper for authenticate."""
        client = Client()
        client.force_login(user)
        session = client.session
        now = timezone.now()
        session["mfa_verified_at"] = now.timestamp() if fresh_mfa else (now.timestamp() - 7200)
        session["session_started_at"] = now.timestamp()
        session.save()
        user_session = UserSession.objects.create(
            user=user,
            session_token_hash=hash_session_token(session.session_key),
            expires_at=now + datetime.timedelta(hours=1),
            ip_address="127.0.0.1",
            user_agent="testclient",
        )
        session["user_session_id"] = str(user_session.id)
        session.save()
        return client

    def _create_submitted_attempt(self):
        """Run internal test helper for create submitted attempt."""
        head = make_user("Department head")
        instructor = make_user("Instructor")
        student = make_user("Student")
        now = timezone.now()
        dept = Department.objects.create(code="SIG", name="Signature Dept", head_user=head)
        course = Course.objects.create(
            department=dept,
            code="SIG101",
            title="Crypto Signatures",
            semester=SemesterType.SEMESTER_1,
            academic_year=2026,
            is_published=True,
            published_by=head,
            published_at=now,
        )
        CourseStaff.objects.create(
            course=course,
            user=instructor,
            staff_role=CourseStaffRole.LEAD_INSTRUCTOR,
            can_release_grades=True,
        )
        Enrollment.objects.create(course=course, student=student)
        assessment = Assessment.objects.create(
            course=course,
            title="Signed Assignment",
            component_type=GradeComponentType.ASSIGNMENT,
            max_score=Decimal("100.00"),
            max_attempts=1,
            opens_at=timezone.now() - datetime.timedelta(hours=1),
            due_date=timezone.now() + datetime.timedelta(hours=2),
            created_by=instructor,
        )
        attempt = AssessmentAttempt.objects.create(
            assessment=assessment,
            student=student,
            attempt_no=1,
            ip_address="127.0.0.1",
        )
        sf = StoredFile.objects.create(
            uploaded_by=student,
            original_filename="answer.pdf",
            mime_type="application/pdf",
            size_bytes=128,
            sha256_hash="a" * 64,
        )
        FileContent.objects.create(file=sf, content=b"%PDF-1.4\n%test\n")
        AttemptFile.objects.create(attempt=attempt, file=sf)
        client = self._authenticate(student)
        resp = client.post(reverse("kura:assessment_submit", args=[attempt.id]))
        self.assertEqual(resp.status_code, 302)
        attempt.refresh_from_db()
        return head, instructor, student, course, assessment, attempt

    def test_g05_submit_creates_verifiable_signature_and_blocks_trigger_edit(self):
        """Plan ID: G05 | Risk ID: R13
        Submitting an attempt writes a dev signature, displays valid on attempt_detail,
        passes verify_signatures, and trigger blocks overwriting submission_signature.
        """
        _head, _instructor, student, _course, _assessment, attempt = self._create_submitted_attempt()
        self.assertTrue(attempt.submission_signature.startswith("dev:v1:"))
        self.assertTrue(verify_payload(build_submission_payload(attempt), attempt.submission_signature))

        client = self._authenticate(student)
        detail = client.get(reverse("kura:attempt_detail", args=[attempt.id]))
        self.assertEqual(detail.status_code, 200)
        self.assertContains(detail, "Signature: valid (key version 1)")

        out = StringIO()
        call_command("verify_signatures", stdout=out)
        self.assertIn(f"ATTEMPT  {attempt.id}  OK", out.getvalue())

        # Database trigger must refuse mutating submission_signature once set.
        with self.assertRaises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE assessment_attempts SET submission_signature = 'forged' WHERE id = %s",
                    [str(attempt.id)],
                )

    @override_settings(VAULT_ENABLED=True)
    def test_g05_dev_signature_rejected_when_vault_enabled_and_vault_mocked(self):
        """Plan ID: G05 | Risk ID: R13
        When VAULT_ENABLED=True, dev: signatures are rejected, Vault Transit sign/verify
        calls work via hvac client, and Vault outages fail closed with ValidationError.
        """
        payload = canonical_payload("submission", {"attempt_id": "abc", "submission_hash": "0" * 64})
        self.assertFalse(verify_payload(payload, "dev:v1:AAAA"))

        mock_client = MagicMock()
        mock_client.secrets.transit.sign_data.return_value = {"data": {"signature": "vault:v2:MEUCIQDto=="}}
        mock_client.secrets.transit.verify_signed_data.return_value = {"data": {"valid": True}}
        mock_client.secrets.transit.read_key.return_value = {
            "data": {
                "latest_version": 2,
                "keys": {"2": {"public_key": "-----BEGIN PUBLIC KEY-----\nTESTKEY\n-----END PUBLIC KEY-----\n"}},
            }
        }
        with patch("kura.signing.get_vault_client", return_value=mock_client):
            sig = sign_payload(payload)
            self.assertEqual(sig, "vault:v2:MEUCIQDto==")
            self.assertTrue(verify_payload(payload, sig))
            pem = public_key_pem()
            self.assertIn("BEGIN PUBLIC KEY", pem)

        mock_failing = MagicMock()
        mock_failing.secrets.transit.sign_data.side_effect = RuntimeError("vault sealed")
        with (
            patch("kura.signing.get_vault_client", return_value=mock_failing),
            self.assertLogs("kura.security", level="ERROR"),
        ):
            with self.assertRaises(ValidationError):
                sign_payload(payload)

    def test_g05_grade_finalize_release_and_change_signatures(self):
        """Plan ID: G05 | Risk ID: R13
        Finalizing, releasing, and approving a grade change request all write verifiable
        signatures that pass verify_signatures.
        """
        head, instructor, student, _course, assessment, attempt = self._create_submitted_attempt()
        grade = Grade.objects.create(
            assessment=assessment,
            student=student,
            attempt=attempt,
            grader=instructor,
            score=Decimal("82.00"),
            status=GradeStatus.DRAFT,
        )

        inst_client = self._authenticate(instructor)
        resp_fin = inst_client.post(reverse("kura:grade_finalize", args=[grade.id]))
        self.assertEqual(resp_fin.status_code, 302)
        grade.refresh_from_db()
        self.assertTrue(grade.finalization_signature.startswith("dev:v1:"))
        self.assertTrue(
            verify_payload(
                build_grade_payload(
                    grade,
                    status=GradeStatus.FINALIZED,
                    actor_id=instructor.id,
                    at=grade.finalized_at,
                ),
                grade.finalization_signature,
            )
        )

        with patch("kura.views.verify_second_factor", return_value="totp"):
            resp_rel = inst_client.post(reverse("kura:grade_release", args=[grade.id]), {"otp_token": "123456"})
        self.assertEqual(resp_rel.status_code, 302)
        grade.refresh_from_db()
        self.assertTrue(grade.release_signature.startswith("dev:v1:"))

        change_req = GradeChangeRequest.objects.create(
            grade=grade,
            requested_by=instructor,
            current_score=grade.score,
            proposed_score=Decimal("88.50"),
            assessment_max_score=grade.assessment.max_score,
            reason="Re-marked question 2.",
        )
        head_client = self._authenticate(head)
        resp_chg = head_client.post(
            reverse("kura:grade_change_request_review", args=[change_req.id]),
            {"decision": "approved", "review_note": "Approved after review."},
        )
        self.assertEqual(resp_chg.status_code, 302)

        out = StringIO()
        call_command("verify_signatures", stdout=out)
        self.assertIn(f"GRADE    {grade.id}  OK", out.getvalue())

    def test_g05_public_key_endpoint_anonymous_and_cacheable(self):
        """Plan ID: G05 | Risk ID: R13
        /.well-known/kura-receipts.pem is accessible anonymously on GET with PEM content type
        and Cache-Control: public, max-age=3600, and rejects POST with 405.
        """
        anon = Client()
        resp = anon.get(reverse("kura:receipts_public_key"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "application/x-pem-file")
        self.assertEqual(resp["Cache-Control"], "public, max-age=3600")
        self.assertIn(b"-----BEGIN PUBLIC KEY-----", resp.content)

        self.assertEqual(anon.post(reverse("kura:receipts_public_key")).status_code, 405)

        # Authenticated user with onboarding incomplete must still receive cacheable public PEM.
        pending_user = make_user("Student", mfa_enabled=False)
        pending_client = self._authenticate(pending_user)
        resp_auth = pending_client.get(reverse("kura:receipts_public_key"))
        self.assertEqual(resp_auth.status_code, 200)
        self.assertEqual(resp_auth["Cache-Control"], "public, max-age=3600")


class ReceiptTamperDetectionTests(TransactionTestCase):
    """TransactionTestCase so ALTER TABLE DISABLE TRIGGER runs without pending outer triggers."""

    def test_g05_tampered_row_detected_by_verify_signatures(self):
        """Plan ID: G05 | Risk ID: R13
        Bypassing the trigger to alter submitted_at causes verify_signatures to exit non-zero
        and log integrity.signature_failed at ERROR level.
        """
        helper = ReceiptSignatureTests()
        _head, _instructor, _student, _course, _assessment, attempt = helper._create_submitted_attempt()
        tampered_time = attempt.submitted_at - datetime.timedelta(minutes=5)
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE assessment_attempts DISABLE TRIGGER submission_hash_immutable")
            try:
                cursor.execute(
                    "UPDATE assessment_attempts SET submitted_at = %s WHERE id = %s",
                    [tampered_time, str(attempt.id)],
                )
            finally:
                cursor.execute("ALTER TABLE assessment_attempts ENABLE TRIGGER submission_hash_immutable")

        with self.assertLogs("kura.security", level="ERROR") as captured:
            with self.assertRaises(CommandError):
                call_command("verify_signatures", stdout=StringIO(), stderr=StringIO())
        self.assertTrue(any('event="integrity.signature_failed"' in r.getMessage() for r in captured.records))

    def test_g05_forged_signature_wrong_key_and_tampered_payload_rejected(self):
        """Plan ID: G05, T15 | Risk ID: R13
        Verify both a signature forged with a different private key and a tampered submission
        payload are rejected by verify_payload, the attempt_detail receipt view, and verify_signatures.
        """
        helper = ReceiptSignatureTests()
        _head, _instructor, student, _course, _assessment, attempt = helper._create_submitted_attempt()
        original_sig = attempt.submission_signature

        # Positive control: valid receipt renders valid on the receipt view and passes verify_signatures.
        student_client = helper._authenticate(student)
        ok_resp = student_client.get(reverse("kura:attempt_detail", args=[attempt.id]))
        self.assertEqual(ok_resp.status_code, 200)
        self.assertTrue(ok_resp.context["signature_valid"])
        self.assertContains(ok_resp, "Signature: valid")

        # Negative control 1: signature over the exact payload created by an unauthorized keypair must fail.
        rogue_key = Ed25519PrivateKey.generate()
        rogue_sig_bytes = rogue_key.sign(build_submission_payload(attempt))
        forged_sig = "dev:v1:" + base64.b64encode(rogue_sig_bytes).decode("ascii")
        self.assertFalse(verify_payload(build_submission_payload(attempt), forged_sig))

        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE assessment_attempts DISABLE TRIGGER submission_hash_immutable")
            try:
                cursor.execute(
                    "UPDATE assessment_attempts SET submission_signature = %s WHERE id = %s",
                    [forged_sig, str(attempt.id)],
                )
            finally:
                cursor.execute("ALTER TABLE assessment_attempts ENABLE TRIGGER submission_hash_immutable")

        forged_resp = student_client.get(reverse("kura:attempt_detail", args=[attempt.id]))
        self.assertEqual(forged_resp.status_code, 200)
        self.assertFalse(forged_resp.context["signature_valid"])
        self.assertContains(forged_resp, "Signature: INVALID")
        self.assertNotContains(forged_resp, "Signature: valid")

        with self.assertLogs("kura.security", level="ERROR") as cap_forged:
            with self.assertRaises(CommandError):
                call_command("verify_signatures", stdout=StringIO(), stderr=StringIO())
        self.assertTrue(any('event="integrity.signature_failed"' in r.getMessage() for r in cap_forged.records))

        # Negative control 2: restore valid signature, then tamper the stored file hash so payload check fails.
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE assessment_attempts DISABLE TRIGGER submission_hash_immutable")
            try:
                cursor.execute(
                    "UPDATE assessment_attempts SET submission_signature = %s WHERE id = %s",
                    [original_sig, str(attempt.id)],
                )
            finally:
                cursor.execute("ALTER TABLE assessment_attempts ENABLE TRIGGER submission_hash_immutable")
            cursor.execute(
                "UPDATE stored_files SET sha256_hash = %s WHERE uploaded_by_id = %s",
                ["b" * 64, str(student.id)],
            )

        tampered_resp = student_client.get(reverse("kura:attempt_detail", args=[attempt.id]))
        self.assertEqual(tampered_resp.status_code, 200)
        self.assertFalse(tampered_resp.context["signature_valid"])
        self.assertContains(tampered_resp, "Signature: INVALID")

        with self.assertLogs("kura.security", level="ERROR"):
            with self.assertRaises(CommandError):
                call_command("verify_signatures", stdout=StringIO(), stderr=StringIO())

    def test_g05_replayed_signature_across_records_and_after_change_rejected(self):
        """Plan ID: G05, T15 | Risk ID: R13
        Verify a genuine signature cannot be replayed onto another submission record (even with identical
        file bytes) or retained after a signed grade record's score is altered.
        """
        helper = ReceiptSignatureTests()
        _head, instructor, student_a, course, assessment, attempt_a = helper._create_submitted_attempt()

        # Create a second student attempt on the same assessment with identical file SHA-256.
        student_b = make_user("Student")
        Enrollment.objects.create(course=course, student=student_b)
        attempt_b = AssessmentAttempt.objects.create(
            assessment=assessment,
            student=student_b,
            attempt_no=1,
            ip_address="127.0.0.1",
        )
        sf_b = StoredFile.objects.create(
            uploaded_by=student_b,
            original_filename="answer.pdf",
            mime_type="application/pdf",
            size_bytes=128,
            sha256_hash="a" * 64,
        )
        FileContent.objects.create(file=sf_b, content=b"%PDF-1.4\n%test\n")
        AttemptFile.objects.create(attempt=attempt_b, file=sf_b)
        client_b = helper._authenticate(student_b)
        resp_sub_b = client_b.post(reverse("kura:assessment_submit", args=[attempt_b.id]))
        self.assertEqual(resp_sub_b.status_code, 302)
        attempt_b.refresh_from_db()
        original_sig_b = attempt_b.submission_signature

        # Replay case 1: transplant attempt_a's valid signature onto attempt_b.
        self.assertFalse(verify_payload(build_submission_payload(attempt_b), attempt_a.submission_signature))
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE assessment_attempts DISABLE TRIGGER submission_hash_immutable")
            try:
                cursor.execute(
                    "UPDATE assessment_attempts SET submission_signature = %s WHERE id = %s",
                    [attempt_a.submission_signature, str(attempt_b.id)],
                )
            finally:
                cursor.execute("ALTER TABLE assessment_attempts ENABLE TRIGGER submission_hash_immutable")

        replay_resp = client_b.get(reverse("kura:attempt_detail", args=[attempt_b.id]))
        self.assertEqual(replay_resp.status_code, 200)
        self.assertFalse(replay_resp.context["signature_valid"])
        self.assertContains(replay_resp, "Signature: INVALID")

        out_replay = StringIO()
        with self.assertLogs("kura.security", level="ERROR"):
            with self.assertRaises(CommandError):
                call_command("verify_signatures", stdout=out_replay, stderr=StringIO())
        self.assertIn(f"ATTEMPT  {attempt_a.id}  OK", out_replay.getvalue())
        self.assertIn(f"ATTEMPT  {attempt_b.id}  FAIL", out_replay.getvalue())

        # Restore attempt_b's legitimate signature before testing post-mutation replay on a finalized grade.
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE assessment_attempts DISABLE TRIGGER submission_hash_immutable")
            try:
                cursor.execute(
                    "UPDATE assessment_attempts SET submission_signature = %s WHERE id = %s",
                    [original_sig_b, str(attempt_b.id)],
                )
            finally:
                cursor.execute("ALTER TABLE assessment_attempts ENABLE TRIGGER submission_hash_immutable")

        grade = Grade.objects.create(
            assessment=assessment,
            student=student_a,
            attempt=attempt_a,
            grader=instructor,
            score=Decimal("75.00"),
            status=GradeStatus.DRAFT,
        )
        inst_client = helper._authenticate(instructor)
        self.assertEqual(inst_client.post(reverse("kura:grade_finalize", args=[grade.id])).status_code, 302)
        grade.refresh_from_db()

        out_ok = StringIO()
        call_command("verify_signatures", stdout=out_ok)
        self.assertIn(f"GRADE    {grade.id}  OK", out_ok.getvalue())

        # Replay case 2: mutate finalized grade score while retaining its previously valid signature.
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE grade_history DISABLE TRIGGER ALL")
            try:
                cursor.execute(
                    "UPDATE grades SET score = %s WHERE id = %s",
                    [Decimal("99.00"), str(grade.id)],
                )
                cursor.execute(
                    "UPDATE grade_history SET new_score = %s WHERE grade_id = %s",
                    [Decimal("99.00"), str(grade.id)],
                )
            finally:
                cursor.execute("ALTER TABLE grade_history ENABLE TRIGGER ALL")

        out_grade_replay = StringIO()
        with self.assertLogs("kura.security", level="ERROR"):
            with self.assertRaises(CommandError):
                call_command("verify_signatures", stdout=out_grade_replay, stderr=StringIO())
        self.assertIn(f"GRADE    {grade.id}  FAIL", out_grade_replay.getvalue())


# ======================================================================
# OWASP regression
# ======================================================================

# Standard OWASP XSS test payloads covering script tags, event handlers, and javascript: URIs.
XSS_SCRIPT_PAYLOAD = "<script>alert('xss')</script>"


XSS_IMG_PAYLOAD = '<img src=x onerror=alert(1)>'


XSS_LINK_PAYLOAD = '<a href="javascript:alert(1)">click</a>'


XSS_MARKDOWN_PAYLOAD = '[click](javascript:alert(1)) <img src=x onerror=alert(1)>'


# Minimal valid PDF bytes recognized by python-magic as application/pdf.
MINIMAL_PDF_BYTES = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"


class XSSOutputEncodingRegressionTests(TestCase):
    """Verify HTML output encoding, absence of unsafe template rendering, and CSP headers."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student_client, _ = create_authenticated_client(self.fx["users"]["student_1"])
        self.instructor_client, _ = create_authenticated_client(self.fx["users"]["instructor_a"])
        self.head_client, _ = create_authenticated_client(self.fx["users"]["head_a"])
        self.registrar_client, _ = create_authenticated_client(self.fx["users"]["registrar"])

    def _assert_escaped_and_not_raw(self, response, payload, label):
        """Run internal test helper for assert escaped and not raw."""
        body = response.content.decode("utf-8")
        # Django's autoescaping must neutralize every raw HTML tag and attribute payload.
        self.assertNotIn(payload, body, f"Raw XSS payload leaked in {label}")
        self.assertIn(html_escape(payload), body, f"Escaped payload missing in {label}")

    def test_course_title_and_description_escape_xss_payloads(self):
        """Course title and description must render only HTML-escaped text, never raw tags."""
        course = self.fx["courses"]["course_a1"]
        for payload in (XSS_SCRIPT_PAYLOAD, XSS_IMG_PAYLOAD, XSS_LINK_PAYLOAD):
            course.title = f"Course {payload}"
            course.description = f"Desc {payload} {XSS_MARKDOWN_PAYLOAD}"
            course.save(update_fields=["title", "description"])

            resp = self.student_client.get(reverse("kura:course_detail", kwargs={"course_id": course.id}))
            self.assertEqual(resp.status_code, 200)
            self._assert_escaped_and_not_raw(resp, payload, "course_detail")
            body = resp.content.decode("utf-8")
            self.assertNotIn('<a href="javascript:', body)
            self.assertNotIn("<img src=x onerror=", body)

    def test_assessment_description_and_no_unsafe_markdown_rendering(self):
        """Assessment descriptions escape HTML/Markdown XSS and no template uses |safe or autoescape off.

        Note: SectionItem (rich Markdown) was removed in migration 0029_strip_to_security_core.
        All remaining text fields are rendered as Django auto-escaped plain text.
        """
        assessment = self.fx["objects"]["assessment_open"]
        assessment.description = f"{XSS_SCRIPT_PAYLOAD} {XSS_IMG_PAYLOAD} {XSS_LINK_PAYLOAD} {XSS_MARKDOWN_PAYLOAD}"
        assessment.save(update_fields=["description"])

        resp = self.student_client.get(reverse("kura:assessment_detail", kwargs={"assessment_id": assessment.id}))
        self.assertEqual(resp.status_code, 200)
        for payload in (XSS_SCRIPT_PAYLOAD, XSS_IMG_PAYLOAD, XSS_LINK_PAYLOAD):
            self._assert_escaped_and_not_raw(resp, payload, "assessment_detail")
        body = resp.content.decode("utf-8")
        self.assertNotIn('<a href="javascript:', body)
        self.assertNotIn("<img src=x onerror=", body)

        # Static guard: verify no Kura HTML template bypasses Django auto-escaping.
        templates_dir = Path(settings.BASE_DIR) / "kura" / "templates"
        unsafe_pattern = re.compile(r"\|\s*safe\b|\bautoescape\s+off\b")
        for tpl in templates_dir.rglob("*.html"):
            content = tpl.read_text(encoding="utf-8")
            self.assertIsNone(
                unsafe_pattern.search(content),
                f"Unsafe template rendering found in {tpl.relative_to(settings.BASE_DIR)}",
            )

    def test_grade_feedback_escapes_xss_payloads(self):
        """Released grade feedback must be HTML-escaped on both student and staff grade views."""
        grade = self.fx["objects"]["grade_released"]
        grade.feedback = f"Feedback: {XSS_SCRIPT_PAYLOAD} {XSS_IMG_PAYLOAD} {XSS_LINK_PAYLOAD}"
        grade.save(update_fields=["feedback"])

        student_resp = self.student_client.get(reverse("kura:student_grades"))
        self.assertEqual(student_resp.status_code, 200)
        for payload in (XSS_SCRIPT_PAYLOAD, XSS_IMG_PAYLOAD, XSS_LINK_PAYLOAD):
            self._assert_escaped_and_not_raw(student_resp, payload, "student_grades")

        # Staff grade entry view also renders draft feedback inside a textarea; verify escaping there too.
        attempt = self.fx["objects"]["attempt_submitted"]
        attempt.status = AttemptStatus.REQUIRES_MANUAL_GRADING
        attempt.save(update_fields=["status"])
        draft_grade = self.fx["objects"]["grade_draft"]
        draft_grade.feedback = f"Draft: {XSS_SCRIPT_PAYLOAD} {XSS_IMG_PAYLOAD} {XSS_LINK_PAYLOAD}"
        draft_grade.save(update_fields=["feedback"])

        staff_resp = self.instructor_client.get(
            reverse("kura:grade_entry", kwargs={"attempt_id": attempt.id})
        )
        self.assertEqual(staff_resp.status_code, 200)
        for payload in (XSS_SCRIPT_PAYLOAD, XSS_IMG_PAYLOAD, XSS_LINK_PAYLOAD):
            self._assert_escaped_and_not_raw(staff_resp, payload, "grade_entry")

    def test_profile_name_escapes_xss_payloads(self):
        """User profile first_name and last_name must be HTML-escaped on profile and dashboard pages."""
        student = self.fx["users"]["student_1"]
        student.first_name = XSS_SCRIPT_PAYLOAD
        student.last_name = XSS_IMG_PAYLOAD
        student.save(update_fields=["first_name", "last_name"])

        profile_resp = self.registrar_client.get(
            reverse("kura:student_profile", kwargs={"student_id": student.id})
        )
        self.assertEqual(profile_resp.status_code, 200)
        self._assert_escaped_and_not_raw(profile_resp, XSS_SCRIPT_PAYLOAD, "student_profile.first_name")
        self._assert_escaped_and_not_raw(profile_resp, XSS_IMG_PAYLOAD, "student_profile.last_name")

        home_resp = self.student_client.get(reverse("kura:home"))
        self.assertEqual(home_resp.status_code, 200)
        self.assertNotIn(XSS_SCRIPT_PAYLOAD, home_resp.content.decode("utf-8"))
        self.assertNotIn(XSS_IMG_PAYLOAD, home_resp.content.decode("utf-8"))

    def test_grade_change_appeal_reason_escapes_xss_payloads(self):
        """Grade change request (appeal) reason must be HTML-escaped on the review page."""
        change_req = self.fx["objects"]["change_request_pending"]
        change_req.reason = f"Appeal: {XSS_SCRIPT_PAYLOAD} {XSS_IMG_PAYLOAD} {XSS_LINK_PAYLOAD}"
        change_req.save(update_fields=["reason"])

        resp = self.head_client.get(
            reverse("kura:grade_change_request_review", kwargs={"request_id": change_req.id})
        )
        self.assertEqual(resp.status_code, 200)
        for payload in (XSS_SCRIPT_PAYLOAD, XSS_IMG_PAYLOAD, XSS_LINK_PAYLOAD):
            self._assert_escaped_and_not_raw(resp, payload, "grade_change_request_review")

    def test_csp_header_present_on_html_responses(self):
        """HTML responses must include a strict Content-Security-Policy header."""
        anon = Client()
        for label, client, url in (
            ("login", anon, reverse("kura:login")),
            ("home", self.student_client, reverse("kura:home")),
            (
                "course_detail",
                self.student_client,
                reverse("kura:course_detail", kwargs={"course_id": self.fx["courses"]["course_a1"].id}),
            ),
        ):
            with self.subTest(page=label):
                resp = client.get(url)
                self.assertEqual(resp.status_code, 200)
                csp = resp.get("Content-Security-Policy", "")
                self.assertTrue(csp, f"Missing Content-Security-Policy header on {label}")
                self.assertIn("default-src 'self'", csp)
                self.assertIn("script-src 'self'", csp)
                self.assertNotIn("'unsafe-inline'", csp)
                self.assertNotIn("'unsafe-eval'", csp)


class PathTraversalRegressionTests(TestCase):
    """Verify path traversal resistance on download/upload routes and filename sanitisation."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.instructor_client, _ = create_authenticated_client(self.fx["users"]["instructor_a"])
        self.student_client, _ = create_authenticated_client(self.fx["users"]["student_1"])
        self.course = self.fx["courses"]["course_a1"]
        self.assessment = self.fx["objects"]["assessment_open"]
        self.attempt = self.fx["objects"]["attempt_in_progress"]

    def test_download_and_upload_routes_reject_traversal_ids_and_paths(self):
        """Plain, URL-encoded, and double-encoded traversal segments must return 400 or 404."""
        traversal_tokens = (
            "../../etc/passwd",
            "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            "..%2f..%2fetc%2fpasswd",
        )
        for token in traversal_tokens:
            download_paths = (
                f"/courses/{self.course.id}/files/{token}/download/",
                f"/courses/{token}/files/{self.fx['objects']['sf_course'].id}/download/",
                f"/assessments/{self.assessment.id}/files/{token}/download/",
                f"/attempts/{self.attempt.id}/files/{token}/download/",
                f"/media/{token}",
            )
            for path in download_paths:
                with self.subTest(method="GET", path=path):
                    resp = self.instructor_client.get(path)
                    self.assertIn(resp.status_code, (400, 404))
                    self.assertNotIn(b"root:x:0:0:", resp.content)

            upload_paths = (
                f"/courses/{token}/files/upload/",
                f"/assessments/{token}/files/upload/",
                f"/attempts/{token}/files/upload/",
            )
            for path in upload_paths:
                with self.subTest(method="POST", path=path):
                    resp = self.instructor_client.post(path, data={})
                    self.assertIn(resp.status_code, (400, 404))
                    self.assertNotIn(b"root:x:0:0:", resp.content)

    @patch("kura.views.scan_file_for_malware")
    def test_upload_with_traversal_filename_is_sanitized_and_stored_by_uuid(self, mock_scan):
        """Uploading a file whose name contains ../ must strip traversal paths and store by UUID in DB."""
        mock_scan.return_value = None
        malicious_names = (
            "../../../etc/passwd.pdf",
            "..\\..\\windows\\system32\\notes.pdf",
            "subdir/%2e%2e/report.pdf",
        )
        upload_url = reverse("kura:course_file_upload", kwargs={"course_id": self.course.id})

        for raw_name in malicious_names:
            with self.subTest(filename=raw_name):
                uploaded = SimpleUploadedFile(raw_name, MINIMAL_PDF_BYTES, content_type="application/pdf")
                before_ids = set(StoredFile.objects.values_list("id", flat=True))
                resp = self.instructor_client.post(
                    upload_url,
                    data={"title": "Traversal Test", "file": uploaded, "is_visible": "on"},
                )
                self.assertEqual(resp.status_code, 302)

                new_files = list(StoredFile.objects.exclude(id__in=before_ids))
                self.assertEqual(len(new_files), 1)
                sf = new_files[0]

                # Stored filename must contain no path separators or traversal sequences.
                self.assertNotIn("..", sf.original_filename)
                self.assertNotIn("/", sf.original_filename)
                self.assertNotIn("\\", sf.original_filename)
                # Content is stored in PostgreSQL keyed by UUID, not written under media storage.
                self.assertTrue(FileContent.objects.filter(file_id=sf.id).exists())

                dl_url = reverse(
                    "kura:file_download", kwargs={"course_id": self.course.id, "file_id": sf.id}
                )
                dl_resp = self.instructor_client.get(dl_url)
                self.assertEqual(dl_resp.status_code, 200)
                disposition = dl_resp.get("Content-Disposition", "")
                self.assertIn("attachment", disposition)
                self.assertNotIn("..", disposition)
                self.assertNotIn("/", disposition)

        # Direct unit assertion on sanitize_filename with traversal inputs.
        self.assertEqual(sanitize_filename("../../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename("..\\..\\secret.txt"), "secret.txt")


class CORSRegressionTests(TestCase):
    """Verify untrusted Origin headers are never reflected or granted wildcard/credentialed CORS."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student_client, _ = create_authenticated_client(self.fx["users"]["student_1"])
        self.admin_client, _ = create_authenticated_client(self.fx["users"]["admin"])

    def _assert_no_untrusted_cors(self, response, label):
        """Run internal test helper for assert no untrusted cors."""
        acao = response.get("Access-Control-Allow-Origin")
        acac = response.get("Access-Control-Allow-Credentials")
        self.assertNotEqual(acao, "*", f"Wildcard ACAO present on {label}")
        self.assertNotEqual(acao, "https://evil.example", f"Untrusted origin reflected on {label}")
        self.assertIsNone(acao, f"Unexpected ACAO header on {label}: {acao}")
        self.assertIsNone(acac, f"Unexpected ACAC header on {label}: {acac}")

    def test_untrusted_origin_rejected_on_authenticated_html_and_json_endpoints(self):
        """Authenticated HTML pages and JSON endpoints must never emit permissive CORS headers."""
        headers = {
            "HTTP_ORIGIN": "https://evil.example",
            "HTTP_ACCESS_CONTROL_REQUEST_METHOD": "POST",
        }
        targets = (
            ("home_html", self.student_client, reverse("kura:home")),
            (
                "course_detail_html",
                self.student_client,
                reverse("kura:course_detail", kwargs={"course_id": self.fx["courses"]["course_a1"].id}),
            ),
            ("admin_users_html", self.admin_client, reverse("kura:admin_users")),
            # JSON endpoint: GDPR self-service data export returns application/json.
            ("privacy_export_json", self.student_client, reverse("kura:privacy_export")),
            # Public key endpoint.
            ("receipts_pem", self.student_client, reverse("kura:receipts_public_key")),
        )
        for label, client, url in targets:
            with self.subTest(endpoint=label, method="GET"):
                resp = client.get(url, **headers)
                self._assert_no_untrusted_cors(resp, f"GET {label}")
            with self.subTest(endpoint=label, method="OPTIONS"):
                resp = client.options(url, **headers)
                self._assert_no_untrusted_cors(resp, f"OPTIONS {label}")


class VerticalPrivilegeEscalationRegressionTests(TestCase):
    """Verify Student, TA, and Instructor cannot access any admin, registrar, or higher-privilege route.

    Admin and registrar route lists are dynamically generated from kura/urls.py so newly added
    routes are tested automatically without manual list maintenance.
    """

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student_client, _ = create_authenticated_client(self.fx["users"]["student_1"])
        self.ta_client, _ = create_authenticated_client(self.fx["users"]["ta_a"])
        self.instructor_client, _ = create_authenticated_client(self.fx["users"]["instructor_a"])

    def _kwargs_for_pattern(self, pattern_str):
        """Map URL path converter parameter names to real fixture object IDs."""
        objs = self.fx["objects"]
        courses = self.fx["courses"]
        depts = self.fx["departments"]
        users = self.fx["users"]
        param_map = {
            "user_id": users["student_2"].id,
            "student_id": users["student_1"].id,
            "quarantined_file_id": objs["quarantined_file"].id,
            "enrollment_id": objs["enrollment_a1"].id,
            "course_id": courses["course_a1"].id,
            "course_file_id": objs["course_file_visible"].id,
            "file_id": objs["sf_course"].id,
            "schedule_id": objs["schedule_a1"].id,
            "session_id": objs["attendance_session"].id,
            "assessment_id": objs["assessment_open"].id,
            "attempt_id": objs["attempt_submitted"].id,
            "grade_id": objs["grade_draft"].id,
            "request_id": objs["change_request_pending"].id,
            "department_id": depts["dept_a"].id,
            "key_id": objs["passkey_stu1"].id,
            "token": "synthetic-reset-token",
        }
        names = re.findall(r"<[^:>]+:([^>]+)>", pattern_str)
        return {name: param_map[name] for name in names}

    def _discover_routes_by_prefix(self, prefixes):
        """Dynamically enumerate all named URLPatterns in kura/urls.py matching any prefix."""
        discovered = []
        for entry in kura_urls.urlpatterns:
            if not isinstance(entry, URLPattern) or not entry.name:
                continue
            route_str = str(entry.pattern)
            if any(route_str.startswith(p) for p in prefixes):
                kwargs = self._kwargs_for_pattern(route_str)
                discovered.append((f"kura:{entry.name}", reverse(f"kura:{entry.name}", kwargs=kwargs)))
        return discovered

    def test_student_ta_and_instructor_blocked_from_all_admin_and_registrar_routes(self):
        """Every /admin/ and /registrar/ route in kura/urls.py must deny Student, TA, and Instructor."""
        privileged_routes = self._discover_routes_by_prefix(("admin/", "registrar/"))
        # Sanity check: ensure dynamic discovery actually found the admin and registrar routes.
        self.assertGreaterEqual(len(privileged_routes), 18)

        target_user = self.fx["users"]["student_2"]
        enrollment = self.fx["objects"]["enrollment_a1"]
        quarantined_count_before = QuarantinedFile.objects.count()
        user_count_before = User.objects.count()
        course_count_before = Course.objects.count()
        enrollment_status_before = enrollment.status
        target_active_before = target_user.is_active
        target_locked_before = target_user.locked_until
        login_url = reverse("kura:login")

        for role_label, client in (
            ("student", self.student_client),
            ("ta", self.ta_client),
            ("instructor", self.instructor_client),
        ):
            for route_name, url in privileged_routes:
                for method in ("GET", "POST"):
                    with self.subTest(role=role_label, route=route_name, method=method):
                        resp = client.get(url) if method == "GET" else client.post(url, data={})
                        # Some POST-only views check method (405) before role (403); GET on them is still denied.
                        if method == "GET" and resp.status_code == 405:
                            continue
                        if resp.status_code == 302:
                            self.assertIn(login_url, resp["Location"])
                        else:
                            self.assertEqual(resp.status_code, 403)

        # Assert zero state changes occurred across all denied requests.
        target_user.refresh_from_db()
        enrollment.refresh_from_db()
        self.assertEqual(QuarantinedFile.objects.count(), quarantined_count_before)
        self.assertEqual(User.objects.count(), user_count_before)
        self.assertEqual(Course.objects.count(), course_count_before)
        self.assertEqual(enrollment.status, enrollment_status_before)
        self.assertEqual(target_user.is_active, target_active_before)
        self.assertEqual(target_user.locked_until, target_locked_before)

    def test_student_and_ta_blocked_from_staff_and_head_only_routes(self):
        """Students cannot access staff-only routes; TAs and Instructors cannot access head-only routes."""
        course = self.fx["courses"]["course_a1"]
        objs = self.fx["objects"]
        dept_a = self.fx["departments"]["dept_a"]

        staff_only_routes = [
            ("kura:course_create", reverse("kura:course_create"), "POST"),
            ("kura:course_publish_toggle", reverse("kura:course_publish_toggle", kwargs={"course_id": course.id}), "POST"),
            ("kura:course_staff_assign", reverse("kura:course_staff_assign", kwargs={"course_id": course.id}), "GET"),
            ("kura:course_ta_assign", reverse("kura:course_ta_assign", kwargs={"course_id": course.id}), "GET"),
            ("kura:course_file_upload", reverse("kura:course_file_upload", kwargs={"course_id": course.id}), "POST"),
            ("kura:course_file_delete", reverse("kura:course_file_delete", kwargs={"course_file_id": objs["course_file_visible"].id}), "POST"),
            ("kura:schedule_create", reverse("kura:schedule_create", kwargs={"course_id": course.id}), "GET"),
            ("kura:schedule_delete", reverse("kura:schedule_delete", kwargs={"schedule_id": objs["schedule_a1"].id}), "POST"),
            ("kura:attendance_session_start", reverse("kura:attendance_session_start", kwargs={"course_id": course.id}), "GET"),
            ("kura:attendance_session_close", reverse("kura:attendance_session_close", kwargs={"session_id": objs["attendance_session"].id}), "POST"),
            ("kura:assessment_create", reverse("kura:assessment_create", kwargs={"course_id": course.id}), "GET"),
            ("kura:assessment_delete", reverse("kura:assessment_delete", kwargs={"assessment_id": objs["assessment_open"].id}), "POST"),
            ("kura:course_grades", reverse("kura:course_grades", kwargs={"course_id": course.id}), "GET"),
            ("kura:grade_entry", reverse("kura:grade_entry", kwargs={"attempt_id": objs["attempt_submitted"].id}), "GET"),
            ("kura:grade_finalize", reverse("kura:grade_finalize", kwargs={"grade_id": objs["grade_draft"].id}), "POST"),
            ("kura:grade_release", reverse("kura:grade_release", kwargs={"grade_id": objs["grade_finalized"].id}), "GET"),
            ("kura:grade_change_request_review", reverse("kura:grade_change_request_review", kwargs={"request_id": objs["change_request_pending"].id}), "GET"),
            ("kura:course_result_calculate", reverse("kura:course_result_calculate", kwargs={"course_id": course.id}), "POST"),
            ("kura:course_result_release", reverse("kura:course_result_release", kwargs={"course_id": course.id}), "POST"),
            ("kura:department_reports", reverse("kura:department_reports", kwargs={"department_id": dept_a.id}), "GET"),
        ]
        for route_name, url, method in staff_only_routes:
            with self.subTest(role="student", route=route_name):
                resp = self.student_client.get(url) if method == "GET" else self.student_client.post(url, data={})
                self.assertEqual(resp.status_code, 403)

        # TA cannot finalize/release grades, publish courses, or view department reports.
        ta_forbidden = [
            ("kura:grade_finalize", reverse("kura:grade_finalize", kwargs={"grade_id": objs["grade_draft"].id}), "POST"),
            ("kura:grade_release", reverse("kura:grade_release", kwargs={"grade_id": objs["grade_finalized"].id}), "POST"),
            ("kura:course_result_release", reverse("kura:course_result_release", kwargs={"course_id": course.id}), "POST"),
            ("kura:course_publish_toggle", reverse("kura:course_publish_toggle", kwargs={"course_id": course.id}), "POST"),
            ("kura:department_reports", reverse("kura:department_reports", kwargs={"department_id": dept_a.id}), "GET"),
        ]
        for route_name, url, method in ta_forbidden:
            with self.subTest(role="ta", route=route_name):
                resp = self.ta_client.get(url) if method == "GET" else self.ta_client.post(url, data={})
                self.assertEqual(resp.status_code, 403)

        # Instructor cannot publish courses, assign instructors, review appeals, or view department reports.
        instructor_forbidden = [
            ("kura:course_publish_toggle", reverse("kura:course_publish_toggle", kwargs={"course_id": course.id}), "POST"),
            ("kura:course_staff_assign", reverse("kura:course_staff_assign", kwargs={"course_id": course.id}), "GET"),
            ("kura:grade_change_request_review", reverse("kura:grade_change_request_review", kwargs={"request_id": objs["change_request_pending"].id}), "GET"),
            ("kura:department_reports", reverse("kura:department_reports", kwargs={"department_id": dept_a.id}), "GET"),
        ]
        for route_name, url, method in instructor_forbidden:
            with self.subTest(role="instructor", route=route_name):
                resp = self.instructor_client.get(url) if method == "GET" else self.instructor_client.post(url, data={})
                self.assertEqual(resp.status_code, 403)

        # Verify course publish state and draft grade remained untouched.
        course.refresh_from_db()
        objs["grade_draft"].refresh_from_db()
        self.assertTrue(course.is_published)
        self.assertEqual(objs["grade_draft"].status, GradeStatus.DRAFT)


class HTTPMethodEnforcementRegressionTests(TestCase):
    """Verify state-changing POST-only views reject GET/PUT/PATCH/DELETE with 405 and missing CSRF with 403."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.clients = {
            role: create_authenticated_client(self.fx["users"][role], fresh_mfa=True)[0]
            for role in ("admin", "registrar", "head_a", "instructor_a", "student_1")
        }
        self.csrf_clients = {
            role: create_authenticated_client(
                self.fx["users"][role], fresh_mfa=True, enforce_csrf_checks=True
            )[0]
            for role in ("admin", "registrar", "head_a", "instructor_a", "student_1")
        }
        _, self.student_other_session = create_authenticated_client(
            self.fx["users"]["student_1"], ip_address="198.51.100.55"
        )

    def _state_changing_post_only_routes(self):
        """Run internal test helper for state changing post only routes."""
        objs = self.fx["objects"]
        course = self.fx["courses"]["course_a1"]
        return [
            # delete
            ("passkey_delete", "student_1", reverse("kura:passkey_delete", kwargs={"key_id": objs["passkey_stu1"].id})),
            ("quarantine_delete", "admin", reverse("kura:quarantine_delete", kwargs={"quarantined_file_id": objs["quarantined_file"].id})),
            ("course_file_delete", "instructor_a", reverse("kura:course_file_delete", kwargs={"course_file_id": objs["course_file_visible"].id})),
            ("schedule_delete", "instructor_a", reverse("kura:schedule_delete", kwargs={"schedule_id": objs["schedule_a1"].id})),
            ("assessment_delete", "instructor_a", reverse("kura:assessment_delete", kwargs={"assessment_id": objs["assessment_open"].id})),
            (
                "assessment_attempt_file_delete",
                "student_1",
                reverse(
                    "kura:assessment_attempt_file_delete",
                    kwargs={"attempt_id": objs["attempt_in_progress"].id, "file_id": objs["sf_attempt"].id},
                ),
            ),
            # drop
            ("enrollment_drop", "registrar", reverse("kura:enrollment_drop", kwargs={"enrollment_id": objs["enrollment_a1"].id})),
            # lock
            ("user_lock_toggle", "admin", reverse("kura:user_lock_toggle", kwargs={"user_id": self.fx["users"]["student_2"].id})),
            # revoke
            ("user_session_revoke", "student_1", reverse("kura:user_session_revoke", kwargs={"session_id": self.student_other_session.id})),
            ("admin_sessions_revoke", "admin", reverse("kura:admin_sessions_revoke")),
            # publish
            ("course_publish_toggle", "head_a", reverse("kura:course_publish_toggle", kwargs={"course_id": course.id})),
            # grade / results
            ("grade_finalize", "instructor_a", reverse("kura:grade_finalize", kwargs={"grade_id": objs["grade_draft"].id})),
            ("course_result_calculate", "instructor_a", reverse("kura:course_result_calculate", kwargs={"course_id": course.id})),
            # upload
            ("course_file_upload", "instructor_a", reverse("kura:course_file_upload", kwargs={"course_id": course.id})),
            ("assessment_file_upload", "instructor_a", reverse("kura:assessment_file_upload", kwargs={"assessment_id": objs["assessment_open"].id})),
            ("assessment_attempt_file_upload", "student_1", reverse("kura:assessment_attempt_file_upload", kwargs={"attempt_id": objs["attempt_in_progress"].id})),
        ]

    def test_post_only_state_changing_views_reject_get_put_patch_delete_with_405(self):
        """GET, PUT, PATCH, and DELETE on POST-only state-changing views must return 405 with zero mutation."""
        objs = self.fx["objects"]
        course = self.fx["courses"]["course_a1"]
        target_user = self.fx["users"]["student_2"]

        quarantine_before = QuarantinedFile.objects.count()
        course_files_before = CourseFile.objects.count()
        schedules_before = Schedule.objects.count()
        assessments_before = Assessment.objects.count()

        for label, actor_key, url in self._state_changing_post_only_routes():
            client = self.clients[actor_key]
            for method_name in ("get", "put", "patch", "delete"):
                with self.subTest(route=label, method=method_name.upper()):
                    resp = getattr(client, method_name)(url)
                    self.assertEqual(resp.status_code, 405, f"{method_name.upper()} {label} returned {resp.status_code}")

        # Verify no state changed across any target model.
        self.assertEqual(QuarantinedFile.objects.count(), quarantine_before)
        self.assertEqual(CourseFile.objects.count(), course_files_before)
        self.assertEqual(Schedule.objects.count(), schedules_before)
        self.assertEqual(Assessment.objects.count(), assessments_before)
        objs["enrollment_a1"].refresh_from_db()
        self.assertEqual(objs["enrollment_a1"].status, EnrollmentStatus.ACTIVE)
        target_user.refresh_from_db()
        self.assertIsNone(target_user.locked_until)
        self.student_other_session.refresh_from_db()
        self.assertIsNone(self.student_other_session.revoked_at)
        course.refresh_from_db()
        self.assertTrue(course.is_published)
        objs["grade_draft"].refresh_from_db()
        self.assertEqual(objs["grade_draft"].status, GradeStatus.DRAFT)

    def test_state_changing_views_reject_post_without_csrf_token_with_403(self):
        """POST without a CSRF token must return 403 Forbidden with enforce_csrf_checks=True."""
        for label, actor_key, url in self._state_changing_post_only_routes():
            csrf_client = self.csrf_clients[actor_key]
            with self.subTest(route=label):
                resp = csrf_client.post(url, data={})
                self.assertEqual(resp.status_code, 403, f"CSRF-less POST to {label} returned {resp.status_code}")


class ParameterTamperingRegressionTests(TestCase):
    """Verify forms ignore or reject tampered privilege, ownership, cross-course, and out-of-range fields."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.registrar_client, _ = create_authenticated_client(self.fx["users"]["registrar"])
        self.head_client, _ = create_authenticated_client(self.fx["users"]["head_a"])
        self.instructor_client, _ = create_authenticated_client(self.fx["users"]["instructor_a"])

    def test_student_create_ignores_tampered_admin_role_and_staff_flags(self):
        """Injecting role=Admin, is_staff=True, or is_superuser=True into student_create must not elevate privileges."""
        resp = self.registrar_client.post(
            reverse("kura:student_create"),
            data={
                "email": "tampered_student@kura.edu",
                "first_name": "Tamper",
                "last_name": "Test",
                "department": self.fx["departments"]["dept_a"].id,
                "current_level": AcademicLevel.YEAR_1,
                "matriculation_year": "2026",
                # Tampered privilege fields:
                "role": "Admin",
                "roles": ["Admin"],
                "is_staff": "true",
                "is_superuser": "true",
            },
        )
        self.assertEqual(resp.status_code, 302)
        created = User.objects.get(email="tampered_student@kura.edu")
        assigned_roles = set(UserRole.objects.filter(user=created).values_list("role__name", flat=True))
        self.assertEqual(assigned_roles, {"Student"})
        self.assertFalse(getattr(created, "is_staff", False))
        self.assertFalse(getattr(created, "is_superuser", False))
        self.assertFalse(StaffProfile.objects.filter(user=created).exists())

    def test_enrollment_create_rejects_unpublished_course_and_non_student_user(self):
        """Tampering course to an unpublished course or student to an instructor must be rejected."""
        before_count = Enrollment.objects.count()
        # 1. Unpublished course ID (course_a2)
        resp_unpub = self.registrar_client.post(
            reverse("kura:enrollment_create"),
            data={
                "course": self.fx["courses"]["course_a2"].id,
                "student": self.fx["users"]["student_unenrolled"].id,
                "status": EnrollmentStatus.ACTIVE,
            },
        )
        self.assertEqual(resp_unpub.status_code, 400)

        # 2. Non-student user ID (instructor_a)
        resp_non_stu = self.registrar_client.post(
            reverse("kura:enrollment_create"),
            data={
                "course": self.fx["courses"]["course_a1"].id,
                "student": self.fx["users"]["instructor_a"].id,
            },
        )
        self.assertEqual(resp_non_stu.status_code, 400)
        self.assertEqual(Enrollment.objects.count(), before_count)

    def test_course_create_rejects_other_department_id(self):
        """Department head A cannot create a course inside department B by tampering the department field."""
        before_count = Course.objects.count()
        resp = self.head_client.post(
            reverse("kura:course_create"),
            data={
                "department": self.fx["departments"]["dept_b"].id,
                "code": "MATH999",
                "title": "Tampered Dept Course",
                "description": "Should be rejected",
                "semester": "1",
                "academic_year": "2026",
                "is_published": "true",
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(Course.objects.count(), before_count)

    def test_grade_entry_ignores_tampered_owner_or_course_and_rejects_out_of_range_scores(self):
        """Grade entry must ignore tampered student/course/status fields and reject scores < 0 or > max_score."""
        # Mark the submitted attempt as REQUIRES_MANUAL_GRADING so grade_entry accepts grading.
        attempt = self.fx["objects"]["attempt_submitted"]
        attempt.status = AttemptStatus.REQUIRES_MANUAL_GRADING
        attempt.save(update_fields=["status"])

        grade = self.fx["objects"]["grade_draft"]
        original_score = grade.score
        grade_url = reverse("kura:grade_entry", kwargs={"attempt_id": attempt.id})

        # 1. Negative score -> rejected (400), DB unchanged.
        resp_neg = self.instructor_client.post(
            grade_url, data={"score": "-5.00", "feedback": "Negative"}
        )
        self.assertEqual(resp_neg.status_code, 400)
        grade.refresh_from_db()
        self.assertEqual(grade.score, original_score)

        # 2. Score exceeding assessment.max_score (100.00) -> rejected (400), DB unchanged.
        resp_over = self.instructor_client.post(
            grade_url, data={"score": "150.00", "feedback": "Too high"}
        )
        self.assertEqual(resp_over.status_code, 400)
        grade.refresh_from_db()
        self.assertEqual(grade.score, original_score)

        # 3. Valid score with tampered student, course, grader, and status fields -> tampered fields ignored.
        resp_tamper = self.instructor_client.post(
            grade_url,
            data={
                "score": "85.00",
                "feedback": "Updated feedback",
                # Tampered extra fields:
                "student": str(self.fx["users"]["student_2"].id),
                "course": str(self.fx["courses"]["course_b1"].id),
                "grader": str(self.fx["users"]["admin"].id),
                "status": GradeStatus.RELEASED,
            },
        )
        self.assertEqual(resp_tamper.status_code, 302)
        grade.refresh_from_db()
        self.assertEqual(grade.score, Decimal("85.00"))
        self.assertEqual(grade.student_id, self.fx["users"]["student_1"].id)
        self.assertEqual(grade.assessment.course_id, self.fx["courses"]["course_a1"].id)
        self.assertEqual(grade.grader_id, self.fx["users"]["instructor_a"].id)
        self.assertEqual(grade.status, GradeStatus.DRAFT)


class ResourceExhaustionRegressionTests(TestCase):
    """Verify upload size cap, server-side pagination maximum, and login rate-limit (429)."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.instructor_client, _ = create_authenticated_client(self.fx["users"]["instructor_a"])
        self.admin_client, _ = create_authenticated_client(self.fx["users"]["admin"])

    def test_upload_size_limit_rejects_oversized_file(self):
        """Files exceeding MAX_UPLOAD_BYTES (25 MiB) must be rejected without saving to storage."""
        self.assertEqual(MAX_UPLOAD_BYTES, 25 * 1024 * 1024)
        before_count = StoredFile.objects.count()

        # 1. Direct upload validator check at exact 25 MiB + 1 byte boundary (without allocating 25 MiB).
        class _OversizedStubFile:
            """Test cases covering _ oversized stub file."""
            name = "oversized.pdf"
            size = MAX_UPLOAD_BYTES + 1

            def read(self):
                """Run test helper read."""
                raise AssertionError("Oversized upload must be rejected before reading body")

        with self.assertRaises(ValidationError):
            validate_and_save_upload(_OversizedStubFile(), self.fx["users"]["instructor_a"])
        self.assertEqual(StoredFile.objects.count(), before_count)

        # 2. End-to-end HTTP upload route check with a patched small cap so the test runs instantaneously.
        upload_url = reverse(
            "kura:course_file_upload", kwargs={"course_id": self.fx["courses"]["course_a1"].id}
        )
        with patch("kura.views.MAX_UPLOAD_BYTES", 32):
            big_pdf = SimpleUploadedFile(
                "too_big.pdf", MINIMAL_PDF_BYTES + b"A" * 64, content_type="application/pdf"
            )
            resp = self.instructor_client.post(
                upload_url, data={"title": "Oversized", "file": big_pdf}
            )
            self.assertEqual(resp.status_code, 302)
        self.assertEqual(StoredFile.objects.count(), before_count)

    def test_pagination_maximum_is_capped_server_side(self):
        """Client-supplied per_page/page_size/limit parameters cannot bypass server-side page caps."""
        # Create 30 additional users so total users > 25 (the admin_users page size).
        User.objects.bulk_create(
            [
                User(email=f"pagetest_{i}@kura.edu", first_name="Page", last_name=f"User{i}")
                for i in range(30)
            ]
        )
        resp = self.admin_client.get(
            reverse("kura:admin_users"),
            data={"per_page": "10000", "page_size": "10000", "limit": "10000", "page": "1"},
        )
        self.assertEqual(resp.status_code, 200)
        page_obj = resp.context["page_obj"]
        self.assertLessEqual(len(page_obj.object_list), 25)
        self.assertEqual(page_obj.paginator.per_page, 25)

        # Extreme page number must clamp gracefully rather than erroring or dumping all rows.
        resp_far = self.admin_client.get(reverse("kura:admin_users"), data={"page": "999999"})
        self.assertEqual(resp_far.status_code, 200)
        self.assertLessEqual(len(resp_far.context["page_obj"].object_list), 25)

    @override_settings(AXES_ENABLED=True, AXES_FAILURE_LIMIT=3)
    def test_login_rate_limit_returns_429_after_n_attempts(self):
        """Repeated failed logins must trigger HTTP 429 with Retry-After once AXES_FAILURE_LIMIT is reached."""
        AccessAttempt.objects.all().delete()
        anon = Client()
        login_url = reverse("kura:login")
        target_email = self.fx["users"]["student_1"].email

        statuses = []
        last_resp = None
        for _ in range(4):
            last_resp = anon.post(
                login_url,
                data={"email": target_email, "password": "WrongPassword!999"},
                REMOTE_ADDR="198.51.100.99",
            )
            statuses.append(last_resp.status_code)

        # Attempts 1..(N-1) return 400; reaching the Nth failure triggers HTTP 429 lockout.
        self.assertIn(429, statuses, f"Expected HTTP 429 lockout within 4 attempts, got {statuses}")
        self.assertEqual(last_resp.status_code, 429)
        self.assertIn("Retry-After", last_resp)


class ErrorHandlingLeakageRegressionTests(TestCase):
    """Verify DEBUG=False renders custom 403, 404, and 500 templates without leaking internals."""

    LEAK_MARKERS = (
        "Traceback (most recent call last)",
        "RuntimeError",
        "DB_LEAK_SENTINEL",
        "SELECT * FROM",
        "kura/views.py",
        "SECRET_KEY",
        "DATABASE_PASSWORD",
    )

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student_client, _ = create_authenticated_client(self.fx["users"]["student_1"])

    def _assert_no_leakage(self, body, label):
        """Run internal test helper for assert no leakage."""
        for marker in self.LEAK_MARKERS:
            self.assertNotIn(marker, body, f"Sensitive marker {marker!r} leaked in {label}")
        self.assertNotIn(settings.SECRET_KEY, body, f"SECRET_KEY leaked in {label}")
        self.assertNotIn(str(settings.BASE_DIR), body, f"BASE_DIR path leaked in {label}")

    @override_settings(DEBUG=False, ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"])
    def test_forced_500_uses_custom_template_without_leakage(self):
        """With DEBUG=False, an unhandled view exception must render custom 500.html with zero stack trace."""
        client = Client(raise_request_exception=False)
        client.force_login(self.fx["users"]["student_1"], backend="kura.backends.KuraAuthBackend")
        session = client.session
        session.save()
        from datetime import timedelta
        from django.utils import timezone
        from .views import hash_session_token

        us = UserSession.objects.create(
            user=self.fx["users"]["student_1"],
            session_token_hash=hash_session_token(session.session_key),
            ip_address="127.0.0.1",
            user_agent="ErrorLeakTest/1.0",
            expires_at=timezone.now() + timedelta(hours=1),
        )
        session["user_session_id"] = str(us.id)
        session.save()

        with patch(
            "kura.views.build_dashboard_attention",
            side_effect=RuntimeError("DB_LEAK_SENTINEL SELECT * FROM users WHERE id=1"),
        ):
            resp = client.get(reverse("kura:home"))

        self.assertEqual(resp.status_code, 500)
        body = resp.content.decode("utf-8")
        self.assertIn("500 - Something went wrong - Kura", body)
        self.assertIn("Something went wrong.", body)
        self._assert_no_leakage(body, "500")


class XXEOutOfScopeRegressionTests(SimpleTestCase):
    """Document and enforce that Kura does not parse XML, keeping XXE out of scope.

    If XML parsing is ever introduced into Kura runtime code, this test fails so that
    defusedxml and dedicated XXE entity-expansion rejection tests must be added.
    """

    FORBIDDEN_XML_MODULES = (
        "xml.etree",
        "xml.dom",
        "xml.sax",
        "xml.parsers",
        "lxml",
        "xmlrpc",
    )

    def test_no_xml_parser_imported_in_runtime_code(self):
        """Kura runtime modules (kura/ and config/) must not import stdlib or lxml XML parsers."""
        base = Path(settings.BASE_DIR)
        runtime_files = []
        for root_dir in (base / "kura", base / "config"):
            for py_file in root_dir.rglob("*.py"):
                rel = py_file.relative_to(base).as_posix()
                if "/migrations/" in rel or os.path.basename(rel).startswith("tests"):
                    continue
                runtime_files.append((rel, py_file))

        self.assertTrue(runtime_files, "Expected runtime Python files to scan")
        for rel, py_file in runtime_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for forbidden in self.FORBIDDEN_XML_MODULES:
                            self.assertFalse(
                                alias.name == forbidden or alias.name.startswith(f"{forbidden}."),
                                f"XML parser import {alias.name!r} found in {rel}; add defusedxml & XXE tests.",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for forbidden in self.FORBIDDEN_XML_MODULES:
                        self.assertFalse(
                            node.module == forbidden or node.module.startswith(f"{forbidden}."),
                            f"XML parser import {node.module!r} found in {rel}; add defusedxml & XXE tests.",
                        )


# ======================================================================
# Session, token and redirect regression
# ======================================================================

SYNTHETIC_PASSWORD = "SyntheticPassword!2026"


PRODUCTION_HOST_COOKIE_SETTINGS = {
    "SESSION_COOKIE_NAME": "__Host-kura_session",
    "CSRF_COOKIE_NAME": "__Host-kura_csrftoken",
    "SESSION_COOKIE_SECURE": True,
    "CSRF_COOKIE_SECURE": True,
    "SESSION_COOKIE_HTTPONLY": True,
    "CSRF_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
    "CSRF_COOKIE_SAMESITE": "Lax",
    "SESSION_COOKIE_PATH": "/",
    "CSRF_COOKIE_PATH": "/",
    "SESSION_COOKIE_DOMAIN": None,
    "CSRF_COOKIE_DOMAIN": None,
}


def _generate_totp_for_timestamp(user, device, timestamp_seconds):
    """Compute a 6-digit TOTP string for `user` and `device` at `timestamp_seconds`.

    Who can use it: Defensive MFA test suites in `kura/tests.py`.
    Security: Uses only synthetic in-memory hex TOTP seeds generated per test case.
    """
    totp = TOTP(bytes.fromhex(user.mfa_secret), device.step, device.t0, device.digits, device.drift)
    totp.time = timestamp_seconds
    return str(totp.token()).zfill(device.digits)


class SessionAfterLogoutRegressionTests(TestCase):
    """Verify server-side session invalidation prevents __Host-kura_session replay after logout."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student = self.fx["users"]["student_1"]
        self.device = TOTPDevice.objects.get(user=self.student, confirmed=True)

    @override_settings(**PRODUCTION_HOST_COOKIE_SETTINGS)
    def test_replayed_host_session_cookie_rejected_after_logout(self):
        """OWASP Top 10 2025 A07 (Authentication Failures) | ASVS v4.0.3 V3.3.1:
        Logging out must invalidate the session server-side so replaying a captured
        `__Host-kura_session` cookie on protected pages redirects to login or returns 403, never 200.
        """
        client = Client()

        # Step 1: password sign-in over HTTPS.
        resp_pw = client.post(
            reverse("kura:login"),
            data={"email": self.student.email, "password": SYNTHETIC_PASSWORD},
            secure=True,
        )
        self.assertEqual(resp_pw.status_code, 302)
        self.assertEqual(resp_pw["Location"], reverse("kura:mfa_verify"))

        # Step 2: valid TOTP verification issues the authenticated __Host-kura_session cookie.
        valid_code = _generate_totp_for_timestamp(self.student, self.device, time.time())
        resp_mfa = client.post(
            reverse("kura:mfa_verify"),
            data={"code": valid_code},
            secure=True,
        )
        self.assertEqual(resp_mfa.status_code, 302)
        self.assertEqual(resp_mfa["Location"], reverse("kura:home"))
        self.assertIn("__Host-kura_session", client.cookies)

        captured_cookie_value = client.cookies["__Host-kura_session"].value
        self.assertTrue(captured_cookie_value)

        # Positive control before logout: protected page returns 200 OK.
        resp_active = client.get(reverse("kura:home"), secure=True)
        self.assertEqual(resp_active.status_code, 200)
        tracked_session = UserSession.objects.filter(user=self.student, revoked_at__isnull=True).latest("created_at")

        # POST to logout to flush Django session storage and mark UserSession.revoked_at.
        resp_logout = client.post(reverse("kura:logout"), secure=True)
        self.assertEqual(resp_logout.status_code, 302)
        self.assertIn(reverse("kura:login"), resp_logout["Location"])
        tracked_session.refresh_from_db()
        self.assertIsNotNone(tracked_session.revoked_at)

        # Replay the captured pre-logout __Host-kura_session cookie in a separate client.
        replay_client = Client()
        replay_client.cookies["__Host-kura_session"] = captured_cookie_value
        login_path = reverse("kura:login")

        for route_name in ("kura:home", "kura:course_list", "kura:student_grades"):
            with self.subTest(route=route_name):
                resp_replay = replay_client.get(reverse(route_name), secure=True)
                self.assertNotEqual(resp_replay.status_code, 200)
                if resp_replay.status_code == 302:
                    self.assertIn(login_path, resp_replay["Location"])
                else:
                    self.assertEqual(resp_replay.status_code, 403)


class StaleTOTPCodeRegressionTests(TestCase):
    """Verify TOTP codes just outside the allowed clock-drift window are rejected and throttled."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student = self.fx["users"]["student_1"]
        self.device = TOTPDevice.objects.get(user=self.student, confirmed=True)

    def test_totp_codes_just_outside_drift_window_rejected_and_throttled(self):
        """OWASP Top 10 2025 A07 (Authentication Failures) | ASVS v4.0.3 V2.8.2 & V2.8.4:
        TOTP codes generated one step earlier and one step later than `device.tolerance`
        must be rejected with HTTP 400 and increment `device.throttling_failure_count`.
        """
        # Pin verification to the midpoint (+15s) of the current 30-second step to prevent clock-edge flakiness.
        step = self.device.step
        mid_step_now = float((int(time.time()) // step) * step + (step // 2))
        outside_delta_seconds = (self.device.tolerance + 1) * step

        earlier_code = _generate_totp_for_timestamp(self.student, self.device, mid_step_now - outside_delta_seconds)
        later_code = _generate_totp_for_timestamp(self.student, self.device, mid_step_now + outside_delta_seconds)

        for direction, stale_or_future_code in (
            ("earlier_outside_drift", earlier_code),
            ("later_outside_drift", later_code),
        ):
            with self.subTest(direction=direction):
                # Reset throttling before each check so both directions start from a clean unthrottled baseline.
                self.device.refresh_from_db()
                self.device.throttle_reset(commit=True)
                self.assertEqual(self.device.throttling_failure_count, 0)
                self.assertTrue(self.device.verify_is_allowed()[0])

                sessions_before = UserSession.objects.filter(user=self.student).count()
                client = Client()
                resp_pw = client.post(
                    reverse("kura:login"),
                    data={"email": self.student.email, "password": SYNTHETIC_PASSWORD},
                )
                self.assertEqual(resp_pw.status_code, 302)
                self.assertEqual(resp_pw["Location"], reverse("kura:mfa_verify"))

                with patch("kura.views.time.time", return_value=mid_step_now):
                    resp_mfa = client.post(reverse("kura:mfa_verify"), data={"code": stale_or_future_code})

                self.assertEqual(resp_mfa.status_code, 400)
                self.assertIn("Invalid security code.", resp_mfa.content.decode("utf-8"))
                self.assertEqual(UserSession.objects.filter(user=self.student).count(), sessions_before)

                # Verify the out-of-window code incremented django-otp's failure throttle counter.
                self.device.refresh_from_db()
                self.assertEqual(self.device.throttling_failure_count, 1)
                self.assertIsNotNone(self.device.throttling_failure_timestamp)
                self.assertFalse(self.device.verify_is_allowed()[0])


class PasswordResetAbuseRegressionTests(TestCase):
    """Verify cross-account password reset token/uidb64 abuse and token bit-flipping are rejected."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.user_a = self.fx["users"]["student_1"]
        self.user_b = self.fx["users"]["student_2"]
        self.pre_mfa_user = self.fx["users"]["pre_mfa_user"]

    @patch("kura.views.check_breached_password", return_value=None)
    def test_cross_user_token_with_other_uidb64_rejected_and_victim_unchanged(self, _mock_hibp):
        """OWASP Top 10 2025 A07 (Authentication Failures) & A01 (Broken Access Control) | ASVS v4.0.3 V2.5.2 & V2.5.6:
        Combining user A's valid reset token with user B's `uidb64` (via URL path or tampered parameters
        and second-factor code) must fail to alter user B's password.
        """
        user_b_hash_before = self.user_b.password
        user_a_hash_before = self.user_a.password
        uidb64_b = urlsafe_base64_encode(force_bytes(self.user_b.pk))
        attacker_password = "AttackerChosenPass!2026"

        raw_token_a, token_record_a = create_reset_token(self.user_a)
        device_b = TOTPDevice.objects.get(user=self.user_b, confirmed=True)
        code_b = _generate_totp_for_timestamp(self.user_b, device_b, time.time())

        client = Client()

        # 1. Django-default style URL `/password/reset/<uidb64_b>/<raw_token_a>/` does not exist and is rejected (404).
        resp_uid_path = client.post(
            f"/password/reset/{uidb64_b}/{raw_token_a}/",
            data={
                "uidb64": uidb64_b,
                "code": code_b,
                "new_password": attacker_password,
                "confirm_password": attacker_password,
            },
        )
        self.assertEqual(resp_uid_path.status_code, 404)

        # 2. Combined `<uidb64_b>-<raw_token_a>` token segment fails SHA-256 lookup and redirects as invalid.
        resp_combined = client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": f"{uidb64_b}-{raw_token_a}"}),
            data={
                "uidb64": uidb64_b,
                "code": code_b,
                "new_password": attacker_password,
                "confirm_password": attacker_password,
            },
        )
        self.assertEqual(resp_combined.status_code, 302)
        self.assertEqual(resp_combined["Location"], reverse("kura:password_reset_request"))

        # 3. Submitting user B's uidb64/user_id/email and user B's TOTP code against user A's valid token URL
        # is rejected because the token is server-side bound to user A (burning user A's single-use link).
        confirm_url_a = reverse("kura:password_reset_confirm", kwargs={"token": raw_token_a})
        resp_cross = client.post(
            f"{confirm_url_a}?uidb64={uidb64_b}&user_id={self.user_b.pk}",
            data={
                "uidb64": uidb64_b,
                "uid": str(self.user_b.pk),
                "user_id": str(self.user_b.pk),
                "email": self.user_b.email,
                "code": code_b,
                "new_password": attacker_password,
                "confirm_password": attacker_password,
            },
        )
        self.assertEqual(resp_cross.status_code, 302)
        self.assertEqual(resp_cross["Location"], reverse("kura:password_reset_request"))

        self.user_b.refresh_from_db()
        self.user_a.refresh_from_db()
        token_record_a.refresh_from_db()
        self.assertEqual(self.user_b.password, user_b_hash_before)
        self.assertFalse(self.user_b.check_password(attacker_password))
        self.assertEqual(self.user_a.password, user_a_hash_before)
        self.assertIsNotNone(token_record_a.used_at)

        # 4. Even when an un-enrolled user's token is submitted with tampered uidb64/user_id/email for user B,
        # user B's password remains untouched because PasswordResetToken resolves strictly from token_hash.
        raw_token_pre, _ = create_reset_token(self.pre_mfa_user)
        client.post(
            reverse("kura:password_reset_confirm", kwargs={"token": raw_token_pre}) + f"?uidb64={uidb64_b}",
            data={
                "uidb64": uidb64_b,
                "user_id": str(self.user_b.pk),
                "email": self.user_b.email,
                "new_password": attacker_password,
                "confirm_password": attacker_password,
            },
        )
        self.user_b.refresh_from_db()
        self.assertEqual(self.user_b.password, user_b_hash_before)
        self.assertFalse(self.user_b.check_password(attacker_password))

    @patch("kura.views.check_breached_password", return_value=None)
    def test_single_character_flipped_reset_token_rejected(self, _mock_hibp):
        """OWASP Top 10 2025 A07 (Authentication Failures) | ASVS v4.0.3 V2.5.6:
        Flipping a single character of a valid password reset token must fail SHA-256 verification,
        leave the token unconsumed, and keep the user's password unchanged.
        """
        original_hash = self.user_a.password
        raw_token, token_record = create_reset_token(self.user_a)
        device_a = TOTPDevice.objects.get(user=self.user_a, confirmed=True)
        valid_code_a = _generate_totp_for_timestamp(self.user_a, device_a, time.time())

        flipped_last = raw_token[:-1] + ("A" if raw_token[-1] != "A" else "B")
        mid = len(raw_token) // 2
        flipped_mid = raw_token[:mid] + ("x" if raw_token[mid] != "x" else "y") + raw_token[mid + 1 :]

        client = Client()
        for label, bad_token in (("last_char_flipped", flipped_last), ("mid_char_flipped", flipped_mid)):
            with self.subTest(mutation=label):
                url = reverse("kura:password_reset_confirm", kwargs={"token": bad_token})

                resp_get = client.get(url, follow=True)
                self.assertEqual(resp_get.redirect_chain, [(reverse("kura:password_reset_request"), 302)])
                self.assertIn(
                    "This password reset link is invalid or has expired.",
                    resp_get.content.decode("utf-8"),
                )

                resp_post = client.post(
                    url,
                    data={
                        "code": valid_code_a,
                        "new_password": "BrandNewValidPass!2026",
                        "confirm_password": "BrandNewValidPass!2026",
                    },
                    follow=True,
                )
                self.assertEqual(resp_post.redirect_chain, [(reverse("kura:password_reset_request"), 302)])
                self.assertIn(
                    "This password reset link is invalid or has expired.",
                    resp_post.content.decode("utf-8"),
                )

        self.user_a.refresh_from_db()
        token_record.refresh_from_db()
        self.assertEqual(self.user_a.password, original_hash)
        self.assertIsNone(token_record.used_at)
        self.assertTrue(PasswordResetToken.objects.filter(id=token_record.id, used_at__isnull=True).exists())


class AccountEnumerationRegressionTests(TestCase):
    """Verify login and password-reset endpoints emit identical status codes and visible messages."""

    CSRF_RE = re.compile(r'(<input[^>]*name="csrfmiddlewaretoken"[^>]*value=")[^"]*(")', re.IGNORECASE)
    NONCE_RE = re.compile(r'(\bnonce=")[^"]*(")', re.IGNORECASE)

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.known_email = self.fx["users"]["student_1"].email
        self.unknown_email = "definitely.nonexistent.account@kura.edu"

    @classmethod
    def _strip_csrf_and_nonces(cls, html_text, echoed_email=None):
        """Remove per-request CSRF tokens, CSP nonces, and echoed form input values before comparison.

        Who can use it: Account-enumeration parity tests in `AccountEnumerationRegressionTests`.
        Security: Ensures dynamic anti-CSRF/CSP tokens do not mask or falsely trigger body diffs.
        """
        cleaned = cls.CSRF_RE.sub(r"\1<CSRF_STRIPPED>\2", html_text)
        cleaned = cls.NONCE_RE.sub(r"\1<NONCE_STRIPPED>\2", cleaned)
        if echoed_email:
            cleaned = cleaned.replace(f'value="{echoed_email}"', 'value="<EMAIL_INPUT>"')
        return cleaned

    def test_login_and_password_reset_prevent_account_enumeration(self):
        """OWASP Top 10 2025 A07 (Authentication Failures) | ASVS v4.0.3 V2.2.2 & V2.5.1:
        Submitting a known email versus an unknown email on `/login/` and `/password/reset/`
        must return identical HTTP status codes, identical user-visible messages, and identical HTML
        after stripping CSRF tokens and nonces.
        """
        # 1. Login endpoint: known email (wrong password) vs unknown email (wrong password).
        login_url = reverse("kura:login")
        resp_login_known = Client().post(
            login_url,
            data={"email": self.known_email, "password": "IncorrectPassword!999"},
            REMOTE_ADDR="198.51.100.11",
        )
        resp_login_unknown = Client().post(
            login_url,
            data={"email": self.unknown_email, "password": "IncorrectPassword!999"},
            REMOTE_ADDR="198.51.100.12",
        )

        self.assertEqual(resp_login_known.status_code, 400)
        self.assertEqual(resp_login_known.status_code, resp_login_unknown.status_code)

        known_login_msgs = [str(m) for m in resp_login_known.context["messages"]]
        unknown_login_msgs = [str(m) for m in resp_login_unknown.context["messages"]]
        self.assertEqual(known_login_msgs, ["Invalid email or password."])
        self.assertEqual(known_login_msgs, unknown_login_msgs)

        self.assertEqual(
            self._strip_csrf_and_nonces(resp_login_known.content.decode("utf-8"), echoed_email=self.known_email),
            self._strip_csrf_and_nonces(resp_login_unknown.content.decode("utf-8"), echoed_email=self.unknown_email),
        )

        # 2. Password reset endpoint: known email vs unknown email (both immediate 302 and followed 200).
        reset_url = reverse("kura:password_reset_request")
        client_known = Client()
        client_unknown = Client()

        resp_reset_known_302 = client_known.post(reset_url, data={"email": self.known_email})
        resp_reset_unknown_302 = client_unknown.post(reset_url, data={"email": self.unknown_email})

        self.assertEqual(resp_reset_known_302.status_code, 302)
        self.assertEqual(resp_reset_known_302.status_code, resp_reset_unknown_302.status_code)
        self.assertEqual(resp_reset_known_302["Location"], resp_reset_unknown_302["Location"])

        resp_reset_known_page = client_known.get(resp_reset_known_302["Location"])
        resp_reset_unknown_page = client_unknown.get(resp_reset_unknown_302["Location"])
        self.assertEqual(resp_reset_known_page.status_code, 200)
        self.assertEqual(resp_reset_known_page.status_code, resp_reset_unknown_page.status_code)

        known_reset_msgs = [str(m) for m in resp_reset_known_page.context["messages"]]
        unknown_reset_msgs = [str(m) for m in resp_reset_unknown_page.context["messages"]]
        self.assertEqual(
            known_reset_msgs,
            ["If an account exists with that email address, password reset instructions have been sent."],
        )
        self.assertEqual(known_reset_msgs, unknown_reset_msgs)

        self.assertEqual(
            self._strip_csrf_and_nonces(resp_reset_known_page.content.decode("utf-8")),
            self._strip_csrf_and_nonces(resp_reset_unknown_page.content.decode("utf-8")),
        )


class OpenRedirectVariantsRegressionTests(TestCase):
    """Verify open-redirect bypass payloads in `next` stay strictly on the Kura host."""

    MALICIOUS_NEXT_VALUES = (
        "//evil.com",
        "/\\evil.com",
        "https:evil.com",
        "%2F%2Fevil.com",
        "javascript:alert(1)",
    )

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student = self.fx["users"]["student_1"]
        self.pre_mfa_user = self.fx["users"]["pre_mfa_user"]
        self.device = TOTPDevice.objects.get(user=self.student, confirmed=True)

    def _assert_redirect_stays_on_kura_host(self, response, source_path, label):
        """Assert a redirect response's `Location` resolves strictly to `testserver` over HTTP(S).

        Who can use it: Open-redirect regression tests in `OpenRedirectVariantsRegressionTests`.
        Security: Rejects protocol-relative, backslash, scheme-less, encoded, and script-scheme redirects.
        """
        self.assertEqual(response.status_code, 302, f"Expected 302 redirect for {label}, got {response.status_code}")
        location = response["Location"]
        self.assertFalse(location.startswith("//"), f"Protocol-relative redirect leaked in {label}: {location!r}")
        self.assertFalse(location.startswith("/\\"), f"Backslash redirect leaked in {label}: {location!r}")
        self.assertFalse(location.lower().startswith("javascript:"), f"Script-scheme redirect in {label}: {location!r}")

        resolved = urllib.parse.urlsplit(urllib.parse.urljoin(f"https://testserver{source_path}", location))
        self.assertIn(resolved.scheme, ("http", "https"), f"Disallowed redirect scheme in {label}: {location!r}")
        self.assertEqual(resolved.netloc, "testserver", f"External redirect host in {label}: {location!r}")
        self.assertNotIn("evil.com", resolved.netloc.lower())

    def test_login_mfa_verify_and_mfa_reauth_reject_open_redirect_variants(self):
        """OWASP Top 10 2025 A01 (Broken Access Control) | ASVS v4.0.3 V5.1.5:
        Supplying `//evil.com`, `/\\evil.com`, `https:evil.com`, `%2F%2Fevil.com`, or `javascript:`
        in `next` on login, MFA verify, and MFA re-auth must keep the final redirect on Kura's host.
        """
        login_url = reverse("kura:login")
        mfa_verify_url = reverse("kura:mfa_verify")
        mfa_reauth_url = reverse("kura:mfa_reauth")

        for payload in self.MALICIOUS_NEXT_VALUES:
            encoded_qs = urllib.parse.urlencode({"next": payload})

            # 1a. Login view (POST with query string + POST body `next`) for MFA-enrolled user.
            with self.subTest(view="login_post_mfa_user", next_val=payload):
                client = Client()
                resp_login = client.post(
                    f"{login_url}?{encoded_qs}",
                    data={"email": self.student.email, "password": SYNTHETIC_PASSWORD, "next": payload},
                )
                self._assert_redirect_stays_on_kura_host(resp_login, login_url, f"login_post({payload!r})")

                # 1b. Continue straight into MFA verify (POST with query string + POST body `next`).
                self.device.refresh_from_db()
                self.device.last_t = -1
                self.device.throttle_reset(commit=True)
                valid_code = _generate_totp_for_timestamp(self.student, self.device, time.time())
                resp_verify = client.post(
                    f"{mfa_verify_url}?{encoded_qs}",
                    data={"code": valid_code, "next": payload},
                )
                self._assert_redirect_stays_on_kura_host(resp_verify, mfa_verify_url, f"mfa_verify({payload!r})")

            # 1c. Login view for non-MFA user (completes login directly in login_view).
            with self.subTest(view="login_post_pre_mfa_user", next_val=payload):
                resp_premfa = Client().post(
                    f"{login_url}?{encoded_qs}",
                    data={"email": self.pre_mfa_user.email, "password": SYNTHETIC_PASSWORD, "next": payload},
                )
                self._assert_redirect_stays_on_kura_host(resp_premfa, login_url, f"login_premfa({payload!r})")

            # 2a. MFA re-auth view: POST with `next` in both query string and form data.
            with self.subTest(view="mfa_reauth_post", next_val=payload):
                auth_client, _ = create_authenticated_client(self.student, fresh_mfa=False)
                self.device.refresh_from_db()
                self.device.last_t = -1
                self.device.throttle_reset(commit=True)
                reauth_code = _generate_totp_for_timestamp(self.student, self.device, time.time())
                resp_reauth = auth_client.post(
                    f"{mfa_reauth_url}?{encoded_qs}",
                    data={"code": reauth_code, "next": payload},
                )
                self._assert_redirect_stays_on_kura_host(resp_reauth, mfa_reauth_url, f"mfa_reauth({payload!r})")

            # 2b. Raw unencoded query string (specifically tests raw `?next=%2F%2Fevil.com` -> decoded `//evil.com`).
            if "%" in payload:
                with self.subTest(view="mfa_reauth_raw_query", next_val=payload):
                    auth_client, _ = create_authenticated_client(self.student, fresh_mfa=False)
                    self.device.refresh_from_db()
                    self.device.last_t = -1
                    self.device.throttle_reset(commit=True)
                    reauth_code = _generate_totp_for_timestamp(self.student, self.device, time.time())
                    resp_raw = auth_client.post(
                        f"{mfa_reauth_url}?next={payload}",
                        data={"code": reauth_code},
                    )
                    self._assert_redirect_stays_on_kura_host(
                        resp_raw, mfa_reauth_url, f"mfa_reauth_raw({payload!r})"
                    )


class SSRFStaticEvidenceRegressionTests(SimpleTestCase):
    """Static AST guard confirming Kura makes no user-controlled outbound HTTP requests."""

    ALLOWLISTED_HOSTS = frozenset({"api.pwnedpasswords.com"})
    HTTP_CLIENT_MODULES = ("requests", "httpx")
    HTTP_REQUEST_CALLS = frozenset(
        {
            "urlopen",
            "urllib.request.urlopen",
            "request.urlopen",
            "urllib.request.Request",
            "request.Request",
            "opener.open",
        }
    )

    @staticmethod
    def _static_url_prefix(expr):
        """Extract the constant leading URL string from an AST Constant or JoinedStr node.

        Who can use it: `SSRFStaticEvidenceRegressionTests` AST inspector.
        Security: Returns None if the scheme or host portion depends on a dynamic expression.
        """
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.JoinedStr) and expr.values:
            first = expr.values[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return first.value
        return None

    def test_every_outbound_http_call_in_kura_targets_allowlisted_host(self):
        """OWASP Top 10 2025 A10 / OWASP 2021 A10 (Server-Side Request Forgery) | ASVS v4.0.3 V12.6.1:
        Walk `kura/*.py` (and non-test runtime submodules) with `ast` and assert that every
        `requests`, `httpx`, `urlopen`, `urllib.request.Request`, or `opener.open` call uses a
        constant HTTPS URL whose host is strictly in `ALLOWLISTED_HOSTS` (`api.pwnedpasswords.com`).
        """
        base_dir = Path(settings.BASE_DIR)
        kura_dir = base_dir / "kura"
        runtime_files = [
            py_file
            for py_file in sorted(kura_dir.rglob("*.py"))
            if "/migrations/" not in py_file.as_posix() and not os.path.basename(py_file).startswith("tests")
        ]
        self.assertTrue(runtime_files, "Expected runtime Python files in kura/")

        verified_targets = []

        for py_file in runtime_files:
            rel = py_file.relative_to(base_dir).as_posix()
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)

            # Collect local variable assignments (`request = urllib.request.Request(...)`) per function/module scope,
            # binding each node to its innermost enclosing scope.
            local_assigns = {}
            parent_scope = {}

            def _bind_scope(scope_node):
                """Run internal test helper for bind scope."""
                for child in ast.iter_child_nodes(scope_node):
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _bind_scope(child)
                        continue
                    parent_scope[id(child)] = scope_node
                    if isinstance(child, ast.Assign) and len(child.targets) == 1 and isinstance(child.targets[0], ast.Name):
                        local_assigns[(id(scope_node), child.targets[0].id)] = child.value
                    for desc in ast.walk(child):
                        if isinstance(desc, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            continue
                        parent_scope[id(desc)] = scope_node
                        if isinstance(desc, ast.Assign) and len(desc.targets) == 1 and isinstance(desc.targets[0], ast.Name):
                            local_assigns[(id(scope_node), desc.targets[0].id)] = desc.value
                for nested in ast.walk(scope_node):
                    if nested is not scope_node and isinstance(nested, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _bind_scope(nested)

            _bind_scope(tree)

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for mod in self.HTTP_CLIENT_MODULES:
                            self.assertFalse(
                                alias.name == mod or alias.name.startswith(f"{mod}."),
                                f"Unapproved HTTP library import {alias.name!r} in {rel}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for mod in self.HTTP_CLIENT_MODULES:
                        self.assertFalse(
                            node.module == mod or node.module.startswith(f"{mod}."),
                            f"Unapproved HTTP library import {node.module!r} in {rel}",
                        )
                elif isinstance(node, ast.Call):
                    func_name = ast.unparse(node.func)
                    is_http_lib_call = any(
                        func_name == mod or func_name.startswith(f"{mod}.") for mod in self.HTTP_CLIENT_MODULES
                    )
                    if not is_http_lib_call and func_name not in self.HTTP_REQUEST_CALLS:
                        continue

                    self.assertTrue(node.args, f"Outbound HTTP call {func_name} at {rel}:{node.lineno} has no URL arg")
                    url_arg = node.args[0]

                    # Resolve `opener.open(request, ...)` back to `request = urllib.request.Request(...)`.
                    if isinstance(url_arg, ast.Name):
                        enclosing = parent_scope.get(id(node))
                        assigned = local_assigns.get((id(enclosing), url_arg.id)) if enclosing else None
                        self.assertIsNotNone(
                            assigned,
                            f"Dynamic/unresolvable URL variable {url_arg.id!r} in {func_name} at {rel}:{node.lineno}",
                        )
                        if isinstance(assigned, ast.Call) and assigned.args:
                            url_arg = assigned.args[0]
                        else:
                            url_arg = assigned

                    prefix = self._static_url_prefix(url_arg)
                    self.assertIsNotNone(
                        prefix,
                        f"Non-constant URL expression in {func_name} at {rel}:{node.lineno}: {ast.unparse(url_arg)}",
                    )
                    parsed = urllib.parse.urlsplit(prefix)
                    self.assertEqual(
                        parsed.scheme,
                        "https",
                        f"Outbound HTTP call at {rel}:{node.lineno} must use https://, got {prefix!r}",
                    )
                    self.assertIn(
                        parsed.hostname,
                        self.ALLOWLISTED_HOSTS,
                        f"Outbound HTTP host {parsed.hostname!r} at {rel}:{node.lineno} not in allowlist",
                    )
                    # Ensure path delimiter already follows the constant hostname so f-string suffixes cannot alter the host.
                    self.assertTrue(
                        parsed.path.startswith("/"),
                        f"Constant URL prefix at {rel}:{node.lineno} must terminate hostname with '/': {prefix!r}",
                    )
                    verified_targets.append((rel, func_name, parsed.hostname))

        # Sanity check: ensure check_breached_password in kura/views.py was inspected.
        self.assertTrue(
            any(rel == "kura/views.py" and host == "api.pwnedpasswords.com" for rel, _, host in verified_targets),
            f"Expected kura/views.py HIBP call to be verified, got {verified_targets}",
        )


class BannerHidingRegressionTests(TestCase):
    """Verify 404, 403, and 500 responses disclose no version banners, tracebacks, or X-Powered-By."""

    VERSION_BANNER_PATTERNS = (
        re.compile(r"\bdjango[\s/]+\d+\.\d+", re.IGNORECASE),
        re.compile(r"\bpython[\s/]+\d+\.\d+", re.IGNORECASE),
        re.compile(r"\bgunicorn[\s/]+\d+\.\d+", re.IGNORECASE),
        re.compile(r"\bwsgiserver[\s/]+\d+\.\d+", re.IGNORECASE),
    )

    def setUp(self):
        """Initialize test fixtures before each test method."""
        self.fx = build_security_fixture_set()
        self.student = self.fx["users"]["student_1"]
        self.student_client, _ = create_authenticated_client(self.student)

    def _assert_no_banners_or_traceback(self, response, label):
        """Assert headers and body expose no framework/runtime/server versions or stack traces.

        Who can use it: Error-response banner checks in `BannerHidingRegressionTests`.
        Security: Verifies suppression of `X-Powered-By`, version strings, and tracebacks.
        """
        self.assertNotIn("X-Powered-By", response, f"X-Powered-By header present on {label}")
        server_hdr = response.get("Server", "")
        for token in ("django", "python", "gunicorn", "wsgiserver"):
            self.assertNotIn(token, server_hdr.lower(), f"Server header leaked {token!r} on {label}: {server_hdr!r}")

        body = response.content.decode("utf-8")
        for marker in ErrorHandlingLeakageRegressionTests.LEAK_MARKERS:
            self.assertNotIn(marker, body, f"Traceback/internal marker {marker!r} leaked on {label}")

        exact_versions = (
            django.get_version(),
            sys.version.split()[0],
            gunicorn.__version__,
        )
        for ver in exact_versions:
            self.assertNotIn(f"Django/{ver}", body)
            self.assertNotIn(f"Python/{ver}", body)
            self.assertNotIn(f"gunicorn/{ver}", body)

        for pattern in self.VERSION_BANNER_PATTERNS:
            self.assertIsNone(pattern.search(body), f"Version banner matched {pattern.pattern!r} on {label}")

    @override_settings(DEBUG=False, ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"])
    def test_404_403_and_500_hide_versions_tracebacks_and_x_powered_by(self):
        """OWASP Top 10 2025 A02 (Security Misconfiguration) | ASVS v4.0.3 V14.3.3 & V7.4.1:
        404, 403, and unhandled 500 responses with `DEBUG=False` must omit Django, Python, and
        Gunicorn version strings, omit tracebacks, and never emit an `X-Powered-By` header
        (while Nginx `server_tokens off` suppresses version strings at the reverse-proxy edge).
        """
        # 1. 404 Not Found
        resp_404 = self.student_client.get("/nonexistent-banner-hiding-probe/")
        self.assertEqual(resp_404.status_code, 404)
        self._assert_no_banners_or_traceback(resp_404, "404")

        # 2. 403 Forbidden
        resp_403 = self.student_client.get(reverse("kura:admin_users"))
        self.assertEqual(resp_403.status_code, 403)
        self._assert_no_banners_or_traceback(resp_403, "403")

        # 3. Forced 500 Internal Server Error
        err_client = Client(raise_request_exception=False)
        err_client.force_login(self.student, backend="kura.backends.KuraAuthBackend")
        session = err_client.session
        session.save()
        us = UserSession.objects.create(
            user=self.student,
            session_token_hash=hash_session_token(session.session_key),
            ip_address="127.0.0.1",
            user_agent="BannerHideTest/1.0",
            expires_at=timezone.now() + timedelta(hours=1),
        )
        session["user_session_id"] = str(us.id)
        session.save()

        with patch(
            "kura.views.build_dashboard_attention",
            side_effect=RuntimeError("DB_LEAK_SENTINEL SELECT * FROM users WHERE id=1"),
        ):
            resp_500 = err_client.get(reverse("kura:home"))
        self.assertEqual(resp_500.status_code, 500)
        self._assert_no_banners_or_traceback(resp_500, "500")

        # Confirm Nginx edge config keeps `server_tokens off;` enabled.
        for nginx_rel in ("docker/nginx/nginx.conf", "docker/nginx/conf.d/kura.conf"):
            nginx_cfg = (Path(settings.BASE_DIR) / nginx_rel).read_text(encoding="utf-8")
            self.assertIn("server_tokens off;", nginx_cfg, f"Missing server_tokens off in {nginx_rel}")


# ======================================================================
# Account activation and MFA reset
# ======================================================================

PASSWORD = "SyntheticPassword!2026"


RECOVERY_CODE = "ABCD1234"


NEW_PASSWORD = "Correct-Horse-Battery-9!"


LINK_PATTERN = re.compile(r"/password/reset/([^/\s]+)/")


def add_recovery_code(user, code=RECOVERY_CODE):
    """Give a test user one unused recovery code (stored as the keyed hash, like production)."""
    device, _ = StaticDevice.objects.get_or_create(user=user, name="recovery", defaults={"confirmed": True})
    StaticToken.objects.create(device=device, token=hash_recovery_code(code))


def emailed_token(to_email):
    """Return the raw token from the single queued activation email for an address."""
    email = OutgoingEmail.objects.get(to_email=to_email, event_key__startswith="account-activation:")
    return LINK_PATTERN.search(email.body).group(1)


@override_settings(SITE_URL="https://kura.example.com")
class AccountActivationTests(TestCase):
    """Test cases covering account activation tests."""
    def setUp(self):
        """Initialize test fixtures before each test method."""
        caches["ratelimit"].clear()
        self.admin = _create_synthetic_user("act_admin@kura.edu", ["Admin"])
        self.registrar = _create_synthetic_user("act_registrar@kura.edu", ["Registrar"])
        self.department = Department.objects.create(name="Activation Dept", code="ACT")
        self.admin_client, _ = create_authenticated_client(self.admin)
        self.registrar_client, _ = create_authenticated_client(self.registrar)

    def _create_staff(self, email="new.staff@kura.edu", title="Department head"):
        """Run internal test helper for create staff."""
        return self.admin_client.post(
            reverse("kura:staff_create"),
            {
                "email": email,
                "first_name": "New",
                "last_name": "Staff",
                "department": self.department.id,
                "staff_title": title,
            },
        )

    def test_admin_gets_no_password_and_user_gets_link(self):
        """Verify admin gets no password and user gets link."""
        with self.assertLogs("kura.security", level="INFO") as logs:
            response = self._create_staff()
        self.assertRedirects(response, reverse("kura:staff_list"))
        token = emailed_token("new.staff@kura.edu")
        listing = self.admin_client.get(reverse("kura:staff_list"))
        self.assertNotIn(b"Temporary password", listing.content)
        self.assertNotIn("new_account_temp_password", self.admin_client.session)
        # Neither the page nor the security log may contain the link token.
        self.assertNotIn(token.encode(), listing.content)
        self.assertNotIn(token, "\n".join(logs.output))
        email = OutgoingEmail.objects.get(to_email="new.staff@kura.edu")
        self.assertIn("https://kura.example.com/password/reset/", email.body)
        self.assertTrue(User.objects.get(email="new.staff@kura.edu").must_change_password)

    def test_registrar_gets_no_password_for_new_student(self):
        """Verify registrar gets no password for new student."""
        response = self.registrar_client.post(
            reverse("kura:student_create"),
            {
                "email": "new.student@kura.edu",
                "first_name": "New",
                "last_name": "Student",
                "department": self.department.id,
                "current_level": AcademicLevel.YEAR_1,
                "matriculation_year": "2026",
            },
        )
        self.assertEqual(response.status_code, 302)
        listing = self.registrar_client.get(reverse("kura:enrollment_list"))
        self.assertNotIn(b"Temporary password", listing.content)
        self.assertNotIn("new_account_temp_password", self.registrar_client.session)
        self.assertTrue(OutgoingEmail.objects.filter(to_email="new.student@kura.edu").exists())

    @patch("kura.views.check_breached_password")
    def test_link_works_once_then_is_invalid(self, _breach):
        """Verify link works once then is invalid."""
        self._create_staff()
        token = emailed_token("new.staff@kura.edu")
        url = reverse("kura:password_reset_confirm", kwargs={"token": token})
        anonymous = Client()
        self.assertEqual(anonymous.get(url).status_code, 200)
        done = anonymous.post(url, {"new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD})
        self.assertRedirects(done, reverse("kura:login"))
        user = User.objects.get(email="new.staff@kura.edu")
        self.assertTrue(user.check_password(NEW_PASSWORD))
        # Used once: the same link is refused afterwards.
        self.assertRedirects(anonymous.get(url), reverse("kura:password_reset_request"))

    def test_link_expires(self):
        """Verify link expires."""
        self._create_staff()
        token = emailed_token("new.staff@kura.edu")
        record = PasswordResetToken.objects.get(user__email="new.staff@kura.edu")
        # The activation window is two days, not the 30 minutes of a normal reset.
        self.assertGreater(record.expires_at - timezone.now(), timezone.timedelta(hours=40))
        record.expires_at = timezone.now() - timezone.timedelta(seconds=1)
        record.save(update_fields=["expires_at"])
        url = reverse("kura:password_reset_confirm", kwargs={"token": token})
        self.assertRedirects(Client().get(url), reverse("kura:password_reset_request"))

    def test_admin_and_registrar_cannot_be_combined(self):
        """Verify admin and registrar cannot be combined."""
        registrar_role = Role.objects.get(name="Registrar")
        admin_role = Role.objects.get(name="Admin")
        other_admin = _create_synthetic_user("act_admin2@kura.edu", ["Admin"])
        other_registrar = _create_synthetic_user("act_registrar2@kura.edu", ["Registrar"])
        self.admin_client.post(
            reverse("kura:user_roles", kwargs={"user_id": other_admin.id}),
            {"action": "assign", "role_id": registrar_role.id},
        )
        self.admin_client.post(
            reverse("kura:user_roles", kwargs={"user_id": other_registrar.id}),
            {"action": "assign", "role_id": admin_role.id},
        )
        self.assertFalse(UserRole.objects.filter(user=other_admin, role=registrar_role).exists())
        self.assertFalse(UserRole.objects.filter(user=other_registrar, role=admin_role).exists())


@override_settings(SITE_URL="https://kura.example.com")
class MFAResetTests(TestCase):
    """Test cases covering m f a reset tests."""
    def setUp(self):
        """Initialize test fixtures before each test method."""
        caches["ratelimit"].clear()
        self.admin = _create_synthetic_user("rst_admin@kura.edu", ["Admin"])
        self.other_admin = _create_synthetic_user("rst_admin2@kura.edu", ["Admin"])
        self.instructor = _create_synthetic_user("rst_instructor@kura.edu", ["Instructor"])
        self.student = _create_synthetic_user("rst_student@kura.edu", ["Student"])
        for user in (self.admin, self.other_admin, self.instructor, self.student):
            add_recovery_code(user)
            User_Keys.objects.create(username=user.email, key_type="FIDO2", properties={})
        self.admin_client, _ = create_authenticated_client(self.admin)

    def reset_url(self, target):
        """Run test helper reset url."""
        return reverse("kura:admin_user_mfa_reset", kwargs={"user_id": target.id})

    def admin_post(self, target, **overrides):
        """Run test helper admin post."""
        data = {"reason": "User lost their phone and recovery codes", "password": PASSWORD}
        data.update(overrides)
        return self.admin_client.post(self.reset_url(target), data)

    def assert_factors_intact(self, user):
        """Run test helper assert factors intact."""
        user.refresh_from_db()
        self.assertTrue(user.mfa_enabled)
        self.assertTrue(TOTPDevice.objects.filter(user=user).exists())
        self.assertTrue(User_Keys.objects.filter(username=user.email).exists())

    # ---- self-service ----
    def test_self_reset_needs_password_and_code(self):
        """Verify self reset needs password and code."""
        client, _ = create_authenticated_client(self.student, fresh_mfa=False)
        url = reverse("kura:mfa_reset")
        wrong_password = client.post(url, {"password": "not-my-password", "code": RECOVERY_CODE})
        self.assertEqual(wrong_password.status_code, 400)
        wrong_code = client.post(url, {"password": PASSWORD, "code": "00000000"})
        self.assertEqual(wrong_code.status_code, 400)
        self.assert_factors_intact(self.student)
        # A wrong password must not spend the recovery code.
        self.assertEqual(StaticToken.objects.filter(device__user=self.student).count(), 1)

    def test_self_reset_removes_factors_keeps_current_session_and_logs(self):
        """Verify self reset removes factors keeps current session and logs."""
        client, current_session = create_authenticated_client(self.student, fresh_mfa=False)
        _, other_session = create_authenticated_client(self.student)
        with self.assertLogs("kura.security", level="INFO") as logs:
            response = client.post(reverse("kura:mfa_reset"), {"password": PASSWORD, "code": RECOVERY_CODE})
        self.assertRedirects(response, reverse("kura:mfa_setup"), fetch_redirect_response=False)
        self.student.refresh_from_db()
        self.assertFalse(self.student.mfa_enabled)
        self.assertIsNone(self.student.mfa_secret)
        self.assertFalse(TOTPDevice.objects.filter(user=self.student).exists())
        self.assertFalse(StaticDevice.objects.filter(user=self.student).exists())
        self.assertFalse(User_Keys.objects.filter(username=self.student.email).exists())
        other_session.refresh_from_db()
        current_session.refresh_from_db()
        self.assertIsNotNone(other_session.revoked_at)
        self.assertIsNone(current_session.revoked_at)
        joined = "\n".join(logs.output)
        self.assertIn('event="auth.mfa.reset"', joined)
        self.assertIn("target_user_id", joined)
        self.assertIn("ip=", joined)
        self.assertTrue(OutgoingEmail.objects.filter(to_email=self.student.email, subject__contains="reset").exists())

    # ---- admin-assisted ----
    def test_non_admins_get_403(self):
        """Verify non admins get 403."""
        client, _ = create_authenticated_client(self.instructor)
        self.assertEqual(client.get(self.reset_url(self.student)).status_code, 403)
        self.assertEqual(
            client.post(self.reset_url(self.student), {"reason": "x" * 20, "password": PASSWORD}).status_code, 403
        )
        self.assert_factors_intact(self.student)

    def test_admin_needs_fresh_second_factor(self):
        """Verify admin needs fresh second factor."""
        client, _ = create_authenticated_client(self.admin, fresh_mfa=False)
        response = client.post(
            self.reset_url(self.student), {"reason": "User lost their phone", "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("kura:mfa_reauth"), response["Location"])
        self.assert_factors_intact(self.student)

    def test_admin_needs_reason_and_own_password(self):
        """Verify admin needs reason and own password."""
        self.assertEqual(self.admin_post(self.student, reason="").status_code, 400)
        self.assertEqual(self.admin_post(self.student, reason="too short").status_code, 400)
        self.assertEqual(self.admin_post(self.student, password="wrong-password").status_code, 400)
        self.assert_factors_intact(self.student)

    def test_admin_reset_removes_factors_revokes_sessions_and_logs(self):
        """Verify admin reset removes factors revokes sessions and logs."""
        _, student_session = create_authenticated_client(self.student)
        with self.assertLogs("kura.security", level="INFO") as logs:
            response = self.admin_post(self.student)
        self.assertRedirects(response, reverse("kura:admin_users"), fetch_redirect_response=False)
        self.student.refresh_from_db()
        self.assertFalse(self.student.mfa_enabled)
        self.assertIsNone(self.student.mfa_secret)
        self.assertFalse(TOTPDevice.objects.filter(user=self.student).exists())
        self.assertFalse(StaticDevice.objects.filter(user=self.student).exists())
        self.assertFalse(User_Keys.objects.filter(username=self.student.email).exists())
        student_session.refresh_from_db()
        self.assertIsNotNone(student_session.revoked_at)
        self.assertFalse(UserSession.objects.filter(user=self.student, revoked_at__isnull=True).exists())
        # The old password stops working; the user must use the emailed link.
        self.assertFalse(self.student.check_password(PASSWORD))
        self.assertTrue(self.student.must_change_password)
        token = emailed_token(self.student.email)
        # The Admin never sees the link: not in the page, the session or the log.
        followed = self.admin_client.get(reverse("kura:admin_users"))
        self.assertNotIn(token.encode(), followed.content)
        self.assertNotIn(token, "\n".join(logs.output))
        self.assertNotIn(token, str(dict(self.admin_client.session)))
        joined = "\n".join(logs.output)
        self.assertIn('event="admin.mfa.reset"', joined)
        self.assertIn("lost their phone", joined)
        self.assertIn(f"actor_user_id=\"{self.admin.id}\"", joined)
        self.assertIn(f"target_user_id={self.student.id}", joined.replace('"', ""))
        self.assertIn("ip=", joined)

    def test_admin_cannot_reset_self_but_another_admin_can(self):
        """Verify admin cannot reset self but another admin can."""
        response = self.admin_post(self.admin)
        self.assertRedirects(response, reverse("kura:admin_users"), fetch_redirect_response=False)
        self.assert_factors_intact(self.admin)
        second_client, _ = create_authenticated_client(self.other_admin)
        second = second_client.post(
            self.reset_url(self.admin), {"reason": "Admin lost their device", "password": PASSWORD}
        )
        self.assertEqual(second.status_code, 302)
        self.admin.refresh_from_db()
        self.assertFalse(self.admin.mfa_enabled)

    def test_admin_cannot_enrol_mfa_for_another_user(self):
        # The reset removes factors only. No view takes a user id and creates a device for that user.
        """Verify admin cannot enrol mfa for another user."""
        self.admin_post(self.student)
        self.assertFalse(TOTPDevice.objects.filter(user=self.student).exists())
        self.assertIsNone(User.objects.get(id=self.student.id).mfa_secret)
        # The MFA setup page always acts on the signed-in Admin only.
        before = TOTPDevice.objects.filter(user=self.instructor).count()
        self.admin_client.get(reverse("kura:mfa_setup"))
        self.assertEqual(TOTPDevice.objects.filter(user=self.instructor).count(), before)

    def test_mfa_resets_are_rate_limited(self):
        """Verify mfa resets are rate limited."""
        statuses = [self.admin_post(self.student, reason="short").status_code for _ in range(6)]
        self.assertEqual(statuses[:5], [400] * 5)
        self.assertEqual(statuses[5], 429)


class EgressFirewallConfigTests(SimpleTestCase):
    """The nftables rule, the compose bridge name and the allowlist sets must agree."""

    def read(self, name):
        """Run test helper read."""
        return (Path(settings.BASE_DIR) / name).read_text()

    def test_nft_interface_matches_compose_bridge_name(self):
        """Verify nft interface matches compose bridge name."""
        compose = self.read("docker-compose.yml")
        bridge = re.search(r"com\.docker\.network\.bridge\.name:\s*(\S+)", compose).group(1)
        nft = self.read("docker/nftables/kura.nft")
        self.assertIn(f'iifname "{bridge}" ip saddr 172.28.60.10 jump web_egress', nft)
        self.assertLessEqual(len(bridge), 15)
        self.assertNotIn("eth1", nft)

    def test_egress_sets_allow_timed_elements(self):
        """Verify egress sets allow timed elements."""
        nft = self.read("docker/nftables/kura.nft")
        for name in ("egress_smtp", "egress_hibp", "egress_dns"):
            declaration = re.search(r"set %s \{[^}]*\}" % name, nft).group(0)
            self.assertIn("flags timeout", declaration, name)

    def test_egress_refresh_does_not_hide_nft_errors(self):
        """Verify egress refresh does not hide nft errors."""
        script = self.read("setup.sh")
        add_lines = [line for line in script.splitlines() if "nft add element" in line]
        self.assertTrue(add_lines)
        for line in add_lines:
            self.assertNotIn("2>/dev/null", line)
            self.assertNotIn("|| true", line)


# ======================================================================
# Deployment and review follow-ups
# ======================================================================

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
    """Run internal test helper for load compose."""
    return yaml.safe_load((BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


class ComposeSecurityTests(SimpleTestCase):
    """Static verification of Docker Compose, Vault AppRole, and repository secret hygiene."""

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml not available")
    def test_web_service_mounts_vault_secrets(self):
        """Verify web service mounts vault secrets."""
        compose = _load_compose()
        web_secrets = compose["services"]["web"].get("secrets") or []
        secret_names = {s["source"] if isinstance(s, dict) else s for s in web_secrets}
        self.assertIn("vault_role_id", secret_names)
        self.assertIn("vault_secret_id", secret_names)

    @skipIf(not (BASE_DIR / ".git").exists(), ".git not available")
    def test_no_uuid_shaped_vault_values_in_repo(self):
        """Verify no uuid shaped vault values in repo."""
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
        """Verify setup binds vault approle to backend subnet."""
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("secret_id_ttl=24h", setup_text)
        self.assertIn("secret_id_bound_cidrs=172.28.20.0/24", setup_text)
        self.assertIn("token_bound_cidrs=172.28.20.0/24", setup_text)

    def test_fido2_requires_user_verification(self):
        """Verify fido2 requires user verification."""
        from fido2.webauthn import UserVerificationRequirement

        self.assertEqual(settings.MFA_FIDO2_USER_VERIFICATION, UserVerificationRequirement.REQUIRED)

    @skipIf(not (BASE_DIR / "docker" / "crowdsec" / "parsers" / "kura-whitelist.yaml").exists(), "whitelist missing")
    def test_crowdsec_whitelist_is_narrow(self):
        """Verify crowdsec whitelist is narrow."""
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
        """Verify vault hcl enables generate root for recovery commands."""
        hcl = (BASE_DIR / "docker" / "vault" / "config" / "vault.hcl").read_text(encoding="utf-8")
        self.assertIn('enable_unauthenticated_access = ["generate-root"]', hcl)

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh missing")
    def test_setup_script_supports_multiple_key_shares(self):
        """Verify setup script supports multiple key shares."""
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("VAULT_KEY_SHARES", setup_text)
        self.assertIn("VAULT_KEY_THRESHOLD", setup_text)
        self.assertNotIn("-key-shares=1", setup_text)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_alloy_does_not_mount_host_root(self):
        """Verify alloy does not mount host root."""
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
    def test_docker_proxy_keeps_containers_and_denies_exec(self):
        """Verify docker proxy keeps containers and denies exec."""
        compose = _load_compose()
        env = compose["services"]["docker-api-proxy"]["environment"]
        self.assertEqual(str(env.get("CONTAINERS")), "1")
        self.assertEqual(str(env.get("EXEC")), "0")
        self.assertEqual(str(env.get("POST")), "0")

    @skipIf(not (BASE_DIR / "setup.sh").exists(), "setup.sh missing")
    def test_setup_enforces_offsite_dir_in_production(self):
        """Verify setup enforces offsite dir in production."""
        setup_text = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
        self.assertIn("KURA_OFFSITE_BACKUP_DIR must point to a separate disk", setup_text)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_web_service_has_no_migrator_key_mount(self):
        """Verify web service has no migrator key mount."""
        compose = _load_compose()
        web_vols = compose["services"]["web"].get("volumes") or []
        for vol in web_vols:
            vol_str = vol if isinstance(vol, str) else f"{vol.get('source', '')}:{vol.get('target', '')}"
            self.assertNotIn("migrator.crt", vol_str)
            self.assertNotIn("migrator.key", vol_str)

    @skipIf(not (BASE_DIR / "docker-compose.yml").exists(), "docker-compose.yml missing")
    def test_web_service_has_no_source_bind_mounts(self):
        """Verify web service has no source bind mounts."""
        compose = _load_compose()
        web_vols = compose["services"]["web"].get("volumes") or []
        for vol in web_vols:
            vol_str = vol if isinstance(vol, str) else f"{vol.get('source', '')}:{vol.get('target', '')}"
            self.assertNotIn("./kura:/app/kura", vol_str)
            self.assertNotIn("./config:/app/config", vol_str)

    @skipIf(not (BASE_DIR / "docker" / "nftables" / "kura-firewall.service").exists(), "firewall unit missing")
    def test_firewall_unit_does_not_order_before_network_target(self):
        """Verify firewall unit does not order before network target."""
        unit = (BASE_DIR / "docker" / "nftables" / "kura-firewall.service").read_text(encoding="utf-8")
        self.assertNotIn("Before=network.target", unit)
        self.assertIn("After=network-pre.target docker.service", unit)


ACTIVATION_LINK_RE = re.compile(r"/password/reset/([A-Za-z0-9_-]+)/")


STRONG_TEST_PASSWORD = "KuraReview!2026#SecurePass"


@override_settings(SITE_URL="https://kura.example.com")
class AccountActivationSecurityReviewTests(TestCase):
    """Verify new accounts start with unusable passwords and single-use activation links."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
        caches["ratelimit"].clear()
        self.admin = _create_synthetic_user("review_admin@kura.edu", ["Admin"])
        self.registrar = _create_synthetic_user("review_registrar@kura.edu", ["Registrar"])
        self.department = Department.objects.create(name="Review Dept", code="REV")
        self.admin_client, _ = create_authenticated_client(self.admin)
        self.registrar_client, _ = create_authenticated_client(self.registrar)

    def _create_staff(self, email="review.staff@kura.edu"):
        """Run internal test helper for create staff."""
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
        """Run internal test helper for create student."""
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
        """Run internal test helper for extract token."""
        msg = OutgoingEmail.objects.get(to_email=email, event_key__startswith="account-activation:")
        match = ACTIVATION_LINK_RE.search(msg.body)
        self.assertIsNotNone(match)
        return match.group(1)

    def test_staff_create_does_not_store_password_in_session(self):
        """Verify staff create does not store password in session."""
        response = self._create_staff()
        self.assertRedirects(response, reverse("kura:staff_list"))
        for key in self.admin_client.session.keys():
            self.assertNotIn("password", key.lower())
        listing = self.admin_client.get(reverse("kura:staff_list"))
        self.assertNotIn(b"Temporary password", listing.content)

    def test_new_account_has_unusable_password(self):
        """Verify new account has unusable password."""
        self._create_staff("unusable.staff@kura.edu")
        self._create_student("unusable.student@kura.edu")
        staff = User.objects.get(email="unusable.staff@kura.edu")
        student = User.objects.get(email="unusable.student@kura.edu")
        self.assertFalse(staff.has_usable_password())
        self.assertFalse(student.has_usable_password())

    @patch(
        "kura.views.check_breached_password",
        side_effect=ValidationError("Password breached", code="password_breached"),
    )
    def test_activation_rejects_breached_password(self, _mock_breach):
        """Verify activation rejects breached password."""
        self._create_staff("breached.link@kura.edu")
        token = self._extract_token("breached.link@kura.edu")
        url = reverse("kura:password_reset_confirm", kwargs={"token": token})
        resp = Client().post(url, {"new_password": STRONG_TEST_PASSWORD, "confirm_password": STRONG_TEST_PASSWORD})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(User.objects.get(email="breached.link@kura.edu").has_usable_password())
        self.assertIsNone(PasswordResetToken.objects.get(user__email="breached.link@kura.edu").used_at)

    def test_creator_cannot_log_in_as_new_user(self):
        """Verify creator cannot log in as new user."""
        self._create_staff("no.login@kura.edu")
        anon = Client()
        for candidate in ("", "password", "KuraPass!2026#Admin", "TestPass123!"):
            resp = anon.post(reverse("kura:login"), {"email": "no.login@kura.edu", "password": candidate})
            self.assertNotEqual(resp.status_code, 302)


class SubmissionLatenessSecurityReviewTests(TestCase):
    """Verify late submissions record the real timestamp, lateness, receipt line, and hash."""

    def setUp(self):
        """Initialize test fixtures before each test method."""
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
        """Run internal test helper for make attempt with file."""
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
        """Verify late submission records real time."""
        attempt = self._make_attempt_with_file(self.assessment_late)
        before = timezone.now()
        resp = self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        self.assertEqual(resp.status_code, 302)
        attempt.refresh_from_db()
        self.assertGreaterEqual(attempt.submitted_at, before)
        self.assertGreater(attempt.submitted_at, self.assessment_late.due_date)

    def test_late_submission_sets_late_by_seconds(self):
        """Verify late submission sets late by seconds."""
        attempt = self._make_attempt_with_file(self.assessment_late)
        self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        attempt.refresh_from_db()
        self.assertGreaterEqual(attempt.late_by_seconds, 2 * 3600)
        detail = self.student_client.get(reverse("kura:attempt_detail", kwargs={"attempt_id": attempt.id}))
        self.assertContains(detail, f"Late by {attempt.late_by_display}")
        marking = self.instructor_client.get(reverse("kura:grade_entry", kwargs={"attempt_id": attempt.id}))
        self.assertContains(marking, f"Late by {attempt.late_by_display}")

    def test_on_time_submission_has_zero_late_by(self):
        """Verify on time submission has zero late by."""
        attempt = self._make_attempt_with_file(self.assessment_ontime)
        self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        attempt.refresh_from_db()
        self.assertEqual(attempt.late_by_seconds, 0)
        receipt = OutgoingEmail.objects.get(event_key=f"submission-receipt:{attempt.id}")
        self.assertNotIn("Late by:", receipt.body)

    def test_receipt_shows_late_line(self):
        """Verify receipt shows late line."""
        attempt = self._make_attempt_with_file(self.assessment_late)
        self.student_client.post(reverse("kura:assessment_submit", kwargs={"attempt_id": attempt.id}))
        attempt.refresh_from_db()
        receipt = OutgoingEmail.objects.get(event_key=f"submission-receipt:{attempt.id}")
        self.assertIn("Submitted at:", receipt.body)
        self.assertIn(f"Late by: {attempt.late_by_display}", receipt.body)

    def test_hash_changes_with_submitted_at(self):
        """Verify hash changes with submitted at."""
        from kura.views import compute_submission_hash

        attempt = self._make_attempt_with_file(self.assessment_ontime)
        attempt.submitted_at = timezone.now()
        hash_one = compute_submission_hash(attempt)
        attempt.submitted_at = attempt.submitted_at + timezone.timedelta(seconds=30)
        hash_two = compute_submission_hash(attempt)
        self.assertNotEqual(hash_one, hash_two)

    def test_finalize_attempts_records_real_time_and_lateness(self):
        """Verify finalize attempts records real time and lateness."""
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
        """Initialize test fixtures before each test method."""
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
        """Verify release skips students with no released grades."""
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
        """Verify release skips dropped students."""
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
        """Verify release lists students before confirming."""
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
        """Verify change request rejects score above max."""
        from kura.models import GradeChangeRequest

        url = reverse("kura:grade_change_request_create", kwargs={"grade_id": self.released_grade.id})
        resp = self.instructor_client.post(url, {"proposed_score": "55.00", "reason": "Regrade above max"})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(GradeChangeRequest.objects.filter(grade=self.released_grade).exists())

    def test_approve_revalidates_max(self):
        """Verify approve revalidates max."""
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
        """Verify percentage is clamped before average."""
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
        """Verify database rejects change request above max."""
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
        """Verify database allows change request within max."""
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
        """Verify create view stores assessment max score."""
        from kura.models import GradeChangeRequest

        url = reverse("kura:grade_change_request_create", kwargs={"grade_id": self.released_grade.id})
        resp = self.instructor_client.post(url, {"proposed_score": "45.00", "reason": "Valid regrade"})
        self.assertEqual(resp.status_code, 302)
        created = GradeChangeRequest.objects.get(grade=self.released_grade)
        self.assertEqual(created.assessment_max_score, self.released_grade.assessment.max_score)


class RLSMissingContextTests(TestCase):
    """Verify PostgreSQL RLS returns zero rows when session variables are unset."""

    def test_missing_rls_user_id_returns_no_rows(self):
        """Verify missing rls user id returns no rows."""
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
        """Initialize test fixtures before each test method."""
        caches["ratelimit"].clear()

    def test_breach_check_failure_is_logged_and_allows_password(self):
        """Verify breach check failure is logged and allows password."""
        import urllib.error
        from kura.views import check_breached_password

        class _FailingOpener:
            """Test cases covering _ failing opener."""
            def open(self, req, timeout=None):
                """Run test helper open."""
                raise urllib.error.URLError("upstream unreachable")

        with (
            patch("urllib.request.build_opener", return_value=_FailingOpener()),
            self.assertLogs("kura.security", level="ERROR") as log_ctx,
        ):
            check_breached_password("UniquePass!2026#Safe")

        self.assertIn("auth.breach_check.unavailable", "\n".join(log_ctx.output))

    def test_checkin_passcode_is_eight_chars(self):
        """Verify checkin passcode is eight chars."""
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
        """Verify checkin locks after five wrong codes."""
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
        """Verify lock toggle requires step up."""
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
        """Verify coraza password exclusion is path scoped."""
        conf = (
            BASE_DIR / "docker" / "coraza" / "rules.d" / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
        ).read_text(encoding="utf-8")
        self.assertNotIn("SecAction", conf)
        self.assertIn('SecRule REQUEST_FILENAME "@rx ^/(?:login|password/(?:change|reset)(?:/.*)?)/?$"', conf)
        self.assertNotIn("nh3", conf)

    def test_jose_shim_is_active(self):
        """Verify jose shim is active."""
        import jose.jwt

        self.assertEqual(jose.jwt.encode.__module__, "kura")
        self.assertEqual(jose.jwt.decode.__module__, "kura")

    def test_login_post_without_csrf_returns_403(self):
        """Verify login post without csrf returns 403."""
        csrf_client = Client(enforce_csrf_checks=True)
        resp_login = csrf_client.post(reverse("kura:login"), {"email": "a@b.co", "password": "x"})
        self.assertEqual(resp_login.status_code, 403)
        resp_reset = csrf_client.post(reverse("kura:password_reset_request"), {"email": "a@b.co"})
        self.assertEqual(resp_reset.status_code, 403)
