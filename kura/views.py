"""HTTP view handlers and shared security helpers for Kura.

Provides breach-password checks (HaveIBeenPwned), Vault Transit file and TOTP
encryption, ClamAV INSTREAM upload scanning, custom error and honeypot views,
session and MFA management, and role-scoped CRUD views for administration,
registrar enrollments, courses, attendance, assessments, and signed grades.
LoginRequiredMiddleware gates every route unless decorated with
@login_not_required, and each handler enforces object-level permissions and
security audit logging via kura.logging_utils.
"""

import csv
import base64
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import time
import unicodedata
import urllib.parse
import urllib.request
import uuid
from base64 import b32encode
from datetime import datetime, timedelta, timezone as datetime_timezone
from decimal import Decimal
import magic
import qrcode
import qrcode.image.svg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_not_required, login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Avg, Count, Q, Value
from django.db.models.functions import Concat
from django.http import Http404, HttpResponse, HttpResponseNotAllowed, JsonResponse, UnreadablePostError
from django.shortcuts import get_object_or_404, redirect, render
from django.template import loader
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.http import content_disposition_header, url_has_allowed_host_and_scheme
from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
from django_otp.oath import TOTP
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp.util import random_hex
from axes.handlers.proxy import AxesProxyHandler

from .forms import (
    AdminCourseForm,
    AdminCourseFilterForm,
    AdminStaffFilterForm,
    AdminUserFilterForm,
    AdminSessionFilterForm,
    AdminSessionRevokeForm,
    AssessmentCreateForm,
    AssessmentFileUploadForm,
    AttendanceHistoryFilterForm,
    AttendanceSessionStartForm,
    CourseCreateForm,
    CourseFileForm,
    CourseGradesFilterForm,
    CourseStaffAssignForm,
    DeleteConfirmationForm,
    EnrollmentForm,
    EnrollmentFilterForm,
    GradeChangeRequestForm,
    GradeChangeRequestReviewForm,
    GradeEntryForm,
    GradeReleaseForm,
    LoginForm,
    AdminMFAResetForm,
    MFAResetForm,
    MFAVerifyForm,
    ManualAttendanceForm,
    PasswordChangeForm,
    PasswordResetConfirmForm,
    PasswordResetRequestForm,
    PrivacyErasureForm,
    ScheduleFilterForm,
    ScheduleForm,
    SecurityPolicyForm,
    StaffCreateForm,
    DepartmentForm,
    DepartmentHeadAssignForm,
    BuildingForm,
    RoomForm,
    StudentCheckinForm,
    StudentCreateForm,
    StudentFilterForm,
    TAAssignForm,
    UserRoleChangeForm,
)
from .logging_utils import get_client_ip, hash_login_identifier, log_invalid_form, log_security_event
from .text_safety import BIDI_AND_INVISIBLE
from .signing import (
    build_grade_payload,
    build_submission_payload,
    parse_signature_version,
    public_key_pem,
    sign_payload,
    verify_payload,
)
from .models import (
    ALLOWED_UPLOAD_MIME_TYPES,
    MAX_UPLOAD_BYTES,
    OutgoingEmail,
    QuarantinedFile,
    Assessment,
    AssessmentAttempt,
    AssessmentFile,
    AttemptFile,
    AttemptStatus,
    AttendanceMethod,
    AttendanceRecord,
    AttendanceStatus,
    ChangeRequestStatus,
    Course,
    CourseFile,
    CourseResult,
    CourseStaff,
    CourseStaffRole,
    DayOfWeek,
    Department,
    Building,
    Room,
    Enrollment,
    EnrollmentStatus,
    FileContent,
    Grade,
    GradeChangeRequest,
    GradeHistory,
    GradeStatus,
    ModuleAttendanceSession,
    PasswordHistory,
    PasswordResetToken,
    Role,
    Schedule,
    SecurityPolicy,
    StaffProfile,
    StoredFile,
    StudentProfile,
    User,
    UserRole,
    UserSession,
    get_security_policy,
)
from .permissions import (
    FRESH_SECOND_FACTOR_SECONDS,
    can_access_learning_records,
    can_manage_quarantine,
    can_release_grades,
    has_fresh_second_factor,
    has_role,
    is_course_instructor,
    is_course_staff,
    is_admin_course_manager,
    is_department_head,
    is_enrolled,
    is_lead_instructor,
    student_can_see_course,
)
from .base import get_vault_client


def nav_roles(request):
    """Return the role names used to show the current user's navigation."""
    if not hasattr(request, "user") or not request.user.is_authenticated:
        return {"nav_roles": set()}
    return {"nav_roles": set(request.user.user_roles.values_list("role__name", flat=True))}


def check_breached_password(password):
    """Reject breached passwords while sending only a five-character hash prefix."""
    # SHA-1 is the lookup format required by the breach service, not a password hash for storage.
    password_hash = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{password_hash[:5]}",
        headers={"User-Agent": "Kura-LMS-BreachedPasswordValidator"},
    )
    try:
        # Check HaveIBeenPwned's certificate against Python's normal public CA list.
        # An empty ProxyHandler stops proxy variables in the environment from redirecting the request.
        tls_context = ssl.create_default_context()
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=tls_context),
            urllib.request.ProxyHandler({}),
        )
        with opener.open(request, timeout=2.5) as response:
            for line in response.read().decode("utf-8").splitlines():
                if line.split(":", 1)[0].strip() == password_hash[5:]:
                    raise ValidationError(
                        "This password has appeared in a known data breach. Choose a different, unique password.",
                        code="password_breached",
                    )
    except OSError as error:
        # Preserve the existing fail-open behavior without logging a password or hash.
        log_security_event(None, "auth.breach_check.unavailable", {"error_type": type(error).__name__}, level=logging.ERROR)


def encrypt_mfa_secret(secret_plaintext):
    """Encrypt an authenticator secret with Vault when enabled."""
    if not secret_plaintext:
        return None
    if not getattr(settings, "VAULT_ENABLED", False):
        return secret_plaintext
    # Send the plaintext TOTP seed to Vault Transit so it is stored as ciphertext in User.mfa_secret.
    try:
        client = get_vault_client()
        response = client.secrets.transit.encrypt_data(
            name=settings.VAULT_TRANSIT_KEY,
            mount_point=settings.VAULT_TRANSIT_MOUNT,
            plaintext=base64.b64encode(secret_plaintext.encode("utf-8")).decode("utf-8"),
        )
        return response["data"]["ciphertext"]
    except Exception as error:
        log_security_event(None, "vault.error", {"operation": "encrypt_mfa_secret"}, level=logging.ERROR)
        raise ValidationError("MFA secret encryption failed. The security vault is unreachable.") from error


def decrypt_mfa_secret(ciphertext):
    """Decrypt a Vault-protected authenticator secret in memory."""
    if not ciphertext:
        return None
    if not getattr(settings, "VAULT_ENABLED", False):
        return ciphertext
    # Reject plaintext or malformed seeds when Vault is enabled so unencrypted secrets are never used.
    if not ciphertext.startswith("vault:"):
        log_security_event(None, "vault.error", {"operation": "decrypt_mfa_secret_invalid_ciphertext"}, level=logging.ERROR)
        raise ValidationError("MFA secret is not encrypted.")
    # Decrypt the TOTP seed in memory via Vault Transit; the plaintext is never persisted.
    try:
        client = get_vault_client()
        response = client.secrets.transit.decrypt_data(
            name=settings.VAULT_TRANSIT_KEY, mount_point=settings.VAULT_TRANSIT_MOUNT, ciphertext=ciphertext,
        )
        return base64.b64decode(response["data"]["plaintext"].encode("utf-8")).decode("utf-8")
    except Exception as error:
        log_security_event(None, "vault.error", {"operation": "decrypt_mfa_secret"}, level=logging.ERROR)
        raise ValidationError("MFA secret decryption failed. The security vault is unreachable.") from error


def encrypt_file_content(content_bytes, stored_file_id):
    """Encrypt a file with AES-GCM and wrap its data key with Vault."""
    raw_bytes = bytes(content_bytes)
    if not getattr(settings, "VAULT_ENABLED", False):
        return {"content": raw_bytes, "wrapped_key": "", "nonce": b"", "encryption_version": 0}

    # Envelope encryption: a fresh AES-256 key per file encrypts the bytes, and Vault encrypts that key.
    # The file ID is bound in as authenticated data, so ciphertext cannot be swapped between files.
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, raw_bytes, str(stored_file_id).encode("utf-8"))
    try:
        client = get_vault_client()
        response = client.secrets.transit.encrypt_data(
            name=settings.VAULT_FILES_KEY,
            mount_point=settings.VAULT_TRANSIT_MOUNT,
            plaintext=base64.b64encode(data_key).decode("utf-8"),
        )
        wrapped_key = response["data"]["ciphertext"]
    except Exception as error:
        log_security_event(None, "vault.error", {"operation": "encrypt_file_content"}, level=logging.ERROR)
        raise ValidationError("File encryption failed. The security vault is unreachable.") from error
    return {"content": ciphertext, "wrapped_key": wrapped_key, "nonce": nonce, "encryption_version": 1}


def decrypt_file_content(file_content):
    """Unwrap the file key with Vault and authenticate the encrypted file."""
    version = file_content.encryption_version
    if not getattr(settings, "VAULT_ENABLED", False):
        if version == 0:
            return bytes(file_content.content)
        log_security_event(None, "file.decrypt_failed", {"file_id": file_content.file_id, "reason": "vault_disabled"}, level=logging.ERROR)
        raise ValidationError("Encrypted files cannot be read while Vault is disabled.")
    # Fail closed on legacy plaintext rows unless ALLOW_LEGACY_UNENCRYPTED_FILE_READS is explicitly enabled.
    if version == 0:
        if getattr(settings, "ALLOW_LEGACY_UNENCRYPTED_FILE_READS", False):
            return bytes(file_content.content)
        log_security_event(None, "file.decrypt_failed", {"file_id": file_content.file_id, "reason": "unencrypted_legacy_file"}, level=logging.ERROR)
        raise ValidationError("File decryption failed.")
    if version != 1:
        log_security_event(None, "file.decrypt_failed", {"file_id": file_content.file_id, "reason": "unsupported_version"}, level=logging.ERROR)
        raise ValidationError("File decryption failed.")

    # Verify envelope format (Vault ciphertext prefix and 96-bit GCM nonce) before calling Vault Transit.
    wrapped_key = file_content.wrapped_key or ""
    nonce = bytes(file_content.nonce)
    if not wrapped_key.startswith("vault:") or len(nonce) != 12:
        log_security_event(None, "file.decrypt_failed", {"file_id": file_content.file_id, "reason": "invalid_envelope"}, level=logging.ERROR)
        raise ValidationError("File decryption failed.")
    # Unwrap the per-file AES-256 data key in memory via Vault Transit.
    try:
        client = get_vault_client()
        response = client.secrets.transit.decrypt_data(
            name=settings.VAULT_FILES_KEY, mount_point=settings.VAULT_TRANSIT_MOUNT, ciphertext=wrapped_key,
        )
        data_key = base64.b64decode(response["data"]["plaintext"].encode("utf-8"))
    except Exception as error:
        log_security_event(None, "file.decrypt_failed", {"file_id": file_content.file_id, "reason": "vault_unwrap_failed"}, level=logging.ERROR)
        raise ValidationError("File decryption failed.") from error
    # Authenticate and decrypt the bytea payload using stored_file_id as associated data (AAD).
    try:
        return AESGCM(data_key).decrypt(nonce, bytes(file_content.content), str(file_content.file_id).encode("utf-8"))
    except (InvalidTag, ValueError, TypeError) as error:
        log_security_event(None, "file.decrypt_failed", {"file_id": file_content.file_id, "reason": "gcm_auth_failed"}, level=logging.ERROR)
        raise ValidationError("File decryption failed.") from error


# Require matching MIME types and extensions so a PDF renamed to .html cannot pass as a web page.
# Include Office and OpenDocument extensions under application/zip because libmagic can report them that way.
ALLOWED_EXTENSIONS_BY_MIME = {
    "application/pdf": {".pdf"},
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {".docx"},
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": {".pptx"},
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {".xlsx"},
    "application/msword": {".doc", ".dot"},
    "application/vnd.ms-powerpoint": {".ppt", ".pps"},
    "application/vnd.ms-excel": {".xls"},
    "application/vnd.oasis.opendocument.text": {".odt"},
    "application/vnd.oasis.opendocument.presentation": {".odp"},
    "application/vnd.oasis.opendocument.spreadsheet": {".ods"},
    "image/png": {".png"},
    "image/jpeg": {".jpg", ".jpeg"},
    "image/gif": {".gif"},
    "image/webp": {".webp"},
    # Plain text is what libmagic reports for .txt, .md and sometimes .csv.
    "text/plain": {".txt", ".csv", ".md"},
    "text/csv": {".csv"},
    "text/markdown": {".md"},
    "video/mp4": {".mp4", ".m4v"},
    "audio/mpeg": {".mp3"},
    "application/zip": {".zip", ".docx", ".pptx", ".xlsx", ".odt", ".odp", ".ods"},
}


def sanitize_filename(filename, request=None):
    """Strip traversal paths, NFKC-normalize, remove bidi/control characters, and cap length.
    Returns 'download' if the name becomes empty, logging file.name_sanitized on change.
    """
    raw_base = (filename or "").replace("\\", "/").split("/")[-1].strip()
    nfkc = unicodedata.normalize("NFKC", raw_base)
    filtered = "".join(
        ch for ch in nfkc if ch not in BIDI_AND_INVISIBLE and unicodedata.category(ch) not in ("Cc", "Cf")
    )
    collapsed = " ".join(filtered.split())
    if len(collapsed) > 200:
        stem, ext = os.path.splitext(collapsed)
        if ext and len(ext) < 32:
            collapsed = f"{stem[: 200 - len(ext)]}{ext}"
        else:
            collapsed = collapsed[:200]
    clean_name = collapsed or "download"
    if raw_base and clean_name != raw_base:
        log_security_event(request, "file.name_sanitized", {"changed": True})
    return clean_name


def scan_file_for_malware(content_bytes):
    """Stream file bytes to ClamAV over a TCP socket before saving anything.
    Raises ValidationError if malware is found or if the scanner is required but unreachable.
    When ClamAV rejects the file, the error has code "malware" and carries what
    ClamAV reported (params["detection"]), so validate_and_save_upload can quarantine it.
    """
    clamav_host = getattr(settings, "CLAMAV_HOST", "clamav")
    clamav_port = getattr(settings, "CLAMAV_PORT", 3310)
    scanner_is_required = getattr(settings, "CLAMAV_REQUIRED", not settings.DEBUG)
    scanner_timeout = getattr(settings, "CLAMAV_TIMEOUT_SECONDS", 10)

    clamav_socket = None
    try:
        clamav_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        clamav_socket.settimeout(scanner_timeout)
        clamav_socket.connect((clamav_host, clamav_port))

        # Send the zINSTREAM command (null-terminated chunk format).
        clamav_socket.sendall(b"zINSTREAM\x00")

        # Stream the file content in chunks (64 KiB at a time).
        # Each chunk starts with a 4-byte unsigned integer indicating the chunk size.
        chunk_size = 64 * 1024
        for offset in range(0, len(content_bytes), chunk_size):
            chunk = content_bytes[offset : offset + chunk_size]
            length_header = struct.pack("!I", len(chunk))
            clamav_socket.sendall(length_header + chunk)

        # Terminate the stream by sending a zero-length integer (0x00000000).
        clamav_socket.sendall(struct.pack("!I", 0))

        scanner_response = b""
        while True:
            chunk = clamav_socket.recv(4096)
            if not chunk:
                break
            scanner_response += chunk
            if b"\x00" in scanner_response or b"\n" in scanner_response:
                break

    except (OSError, socket.timeout) as error:
        # In production (or when required), fail closed to keep the system safe.
        if scanner_is_required:
            log_security_event(None, "clamav.unavailable", {"error_type": type(error).__name__}, level=logging.ERROR)
            raise ValidationError("Antivirus service is unavailable. Upload rejected for safety.")
        # In development mode, allow the upload with a warning so offline development works.
        log_security_event(None, "clamav.unavailable", {"error_type": type(error).__name__}, level=logging.ERROR)
        return
    finally:
        if clamav_socket:
            try:
                clamav_socket.close()
            except OSError:
                pass

    scanner_response_text = scanner_response.decode("utf-8", errors="replace").strip("\x00\r\n ")

    # If ClamAV rejects the file, the response ends with "FOUND", for example "stream: Eicar-Test-Signature FOUND" or "stream: Heuristics.Encrypted.Zip FOUND".
    # The words in between are the detection name; keep them for the quarantine record.
    if scanner_response_text.endswith("FOUND"):
        detection = scanner_response_text.removeprefix("stream:").removesuffix("FOUND").strip()
        # The user only ever sees this generic message (never the detection name).
        raise ValidationError(
            "The uploaded file failed security scanning.",
            code="malware",
            params={"detection": detection[:255] or "unknown"},
        )

    # If ClamAV encountered an internal scanning error (e.g. stream size limit exceeded).
    if "ERROR" in scanner_response_text:
        log_security_event(None, "clamav.unavailable", {"error_type": "ScannerError"}, level=logging.ERROR)
        if scanner_is_required:
            raise ValidationError("Security scanner encountered an error. Upload rejected.")
        return

    # A closed connection or malformed reply is not a successful clean scan.
    if not scanner_response.endswith((b"\x00", b"\n")) or scanner_response_text != "stream: OK":
        log_security_event(None, "clamav.unavailable", {"error_type": "InvalidScannerResponse"}, level=logging.ERROR)
        if scanner_is_required:
            raise ValidationError("Security scanner encountered an error. Upload rejected.")


def check_signature_age():
    """Ask ClamAV how old its virus signatures are and log a warning when they
    are more than 3 days old (signature updates are probably failing).
    Kura policy: uploads continue with old signatures; this only warns.
    Any problem talking to ClamAV here is ignored: the scan itself already
    decides whether the scanner is usable.
    """
    clamav_socket = None
    try:
        # "zVERSION" answers e.g. "ClamAV 1.5.4/27812/Thu Nov  5 09:27:46 2026".
        clamav_socket = socket.create_connection(
            (getattr(settings, "CLAMAV_HOST", "clamav"), getattr(settings, "CLAMAV_PORT", 3310)),
            timeout=getattr(settings, "CLAMAV_TIMEOUT_SECONDS", 10),
        )
        clamav_socket.sendall(b"zVERSION\x00")
        version_reply = clamav_socket.recv(1024).decode("utf-8", errors="replace").strip("\x00\r\n ")
    except OSError as error:
        # Report an unavailable scanner without logging network details or user data.
        log_security_event(None, "clamav.unavailable", {"error_type": type(error).__name__}, level=logging.ERROR)
        return
    finally:
        if clamav_socket:
            clamav_socket.close()

    # The third part (after the second "/") is the date of the newest signatures.
    reply_parts = version_reply.split("/")
    if len(reply_parts) != 3:
        log_security_event(None, "clamav.unavailable", {"error_type": "InvalidVersionResponse"}, level=logging.WARNING)
        return
    try:
        signature_date = datetime.strptime(reply_parts[2].strip(), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        log_security_event(None, "clamav.unavailable", {"error_type": "InvalidSignatureDate"}, level=logging.WARNING)
        return

    # ClamAV reports the date in UTC.
    # Warn when it is more than 3 days old.
    signature_age = datetime.now(datetime_timezone.utc).replace(tzinfo=None) - signature_date
    if signature_age > timedelta(days=3):
        log_security_event(None, "clamav.signatures_old", {"age_days": signature_age.days}, level=logging.WARNING)


def validate_and_save_upload(uploaded_file, user, request=None, log_context=None):
    """Validate file size (up to 25 MiB), checks bytes for malware with ClamAV,
    detects real MIME type with python-magic, computes a SHA-256 digest,
    and stores the metadata and binary content in PostgreSQL.
    """
    # Enforce file size limits: between 1 byte and 25 MiB.
    file_size = uploaded_file.size
    if file_size <= 0:
        log_security_event(request, "file.upload_rejected", {"reason": "empty_file"}, level=logging.WARNING)
        raise ValidationError("Uploaded file is empty.")
    if file_size > MAX_UPLOAD_BYTES:
        log_security_event(request, "file.upload_rejected", {"reason": "size_limit"}, level=logging.WARNING)
        raise ValidationError(f"File size exceeds the maximum limit of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB.")

    # Read binary content to detect real MIME type and compute hash.
    content_bytes = uploaded_file.read()

    # Scan binary content for malware with ClamAV before storing.
    try:
        scan_file_for_malware(content_bytes)
    except ValidationError as error:
        # Only a file ClamAV rejected is quarantined; scanner outages are not.
        if error.code != "malware":
            # Scanner failures also reject the upload, but are not malware quarantines.
            log_security_event(request, "file.upload_rejected", {"reason": "scanner_unavailable"}, level=logging.WARNING)
            raise
        detection = error.params["detection"]
        original_filename = sanitize_filename(uploaded_file.name, request=request)
        content_sha256 = hashlib.sha256(content_bytes).hexdigest()

        # Keep the rejected file for 7 days so an Admin can investigate.
        # .using("quarantine") saves on a separate database connection that commits immediately, so the record survives even though the upload's own transaction is about to be rolled back (see config/settings.py).
        QuarantinedFile.objects.using("quarantine").create(
            uploaded_by_id=user.id,
            original_filename=original_filename,
            size_bytes=file_size,
            sha256_hash=content_sha256,
            detection=detection,
            content=content_bytes,
        )

        # Log only safe file identifiers; omit original_filename to keep PII out of logs.
        log_security_event(
            request,
            "file.quarantined",
            {
                "user_id": user.id,
                "sha256": content_sha256,
                "size": file_size,
                "detection": detection[:500],
            },
            level=logging.WARNING,
        )
        raise

    # Warn (but carry on) if ClamAV's virus signatures are out of date.
    check_signature_age()

    # Inspect the actual file bytes using python-magic (do not trust user extension).
    detected_mime_type = magic.from_buffer(content_bytes, mime=True)

    # Validate against allowed MIME types.
    if detected_mime_type not in ALLOWED_UPLOAD_MIME_TYPES:
        log_security_event(request, "file.upload_rejected", {"reason": "mime_type"}, level=logging.WARNING)
        raise ValidationError(
            "This file type isn't allowed. Allowed: PDF, Word, PowerPoint, Excel, "
            "OpenDocument, CSV, text, Markdown, images (PNG, JPEG, GIF, WebP), MP4, MP3, ZIP."
        )

    content_sha256 = hashlib.sha256(content_bytes).hexdigest()

    # The extension must match the detected type, so a valid PDF named .html cannot be stored and later downloaded under a web-page extension (INP-01).
    original_filename = sanitize_filename(uploaded_file.name, request=request)
    extension = os.path.splitext(original_filename)[1].lower()
    if extension not in ALLOWED_EXTENSIONS_BY_MIME.get(detected_mime_type, set()):
        log_security_event(request, "file.upload_rejected", {"reason": "extension_mismatch"}, level=logging.WARNING)
        raise ValidationError("The file extension does not match the detected file type.")

    # Save metadata and encrypted file content atomically so Vault failure leaves no orphan row.
    with transaction.atomic():
        stored_file = StoredFile.objects.create(
            uploaded_by=user,
            original_filename=original_filename,
            mime_type=detected_mime_type,
            size_bytes=file_size,
            sha256_hash=content_sha256,
        )

        encrypted = encrypt_file_content(content_bytes, stored_file.id)
        FileContent.objects.create(
            file=stored_file,
            content=encrypted["content"],
            wrapped_key=encrypted["wrapped_key"],
            nonce=encrypted["nonce"],
            encryption_version=encrypted["encryption_version"],
        )

    # Record safe metadata after both the file record and its content are stored.
    upload_details = {
        "file_id": stored_file.id,
        "sha256": content_sha256,
        "size": file_size,
        "mime": detected_mime_type,
    }
    if log_context:
        upload_details.update(log_context)
    log_security_event(request, "file.uploaded", upload_details)

    return stored_file


def create_download_response(stored_file):
    """Build an HTTP download response with forced attachment disposition,
    MIME type, nosniff, and no-store caching headers after decrypting and re-verifying SHA-256.
    """
    # Decrypt FileContent in memory and fail closed with a generic error on crypto failure.
    try:
        binary_content = decrypt_file_content(stored_file.content)
    except ValidationError:
        return HttpResponse("File decryption failed.", status=500)

    actual_sha256 = hashlib.sha256(binary_content).hexdigest()
    if not hmac.compare_digest(actual_sha256, stored_file.sha256_hash):
        log_security_event(
            None,
            "file.integrity_failed",
            {"file_id": stored_file.id, "expected_sha256": stored_file.sha256_hash},
            level=logging.ERROR,
        )
        return HttpResponse("File integrity verification failed.", status=500)

    response = HttpResponse(binary_content, content_type=stored_file.mime_type)
    safe_filename = sanitize_filename(stored_file.original_filename)

    # Force browser download instead of inline execution.
    # Django's helper quotes and escapes the name and adds filename*=UTF-8'' for non-ASCII names, so a stored filename containing a quote or semicolon cannot inject extra header parameters.
    response["Content-Disposition"] = content_disposition_header(True, safe_filename)

    # Prevent MIME confusion attacks.
    response["X-Content-Type-Options"] = "nosniff"

    # Keep sensitive materials out of shared caches.
    response["Cache-Control"] = "no-store"

    return response


# Keep work-area links on the dashboard and only show areas for assigned roles.
DASHBOARD_CARDS_BY_ROLE = {
    "Admin": [
        {"title": "Staff", "description": "Create and manage staff accounts.", "url": "/admin/staff/"},
        {"title": "Users", "description": "Lock, unlock, deactivate, or update roles for any account.", "url": "/admin/users/"},
        {"title": "Courses", "description": "Browse and manage university courses.", "url": "/courses/"},
        {
            "title": "Active sessions",
            "description": "Review and manage active user sessions.",
            "url": "/admin/sessions/",
        },
        {
            "title": "Security policy",
            "description": "Review the password, sign-in, session and upload rules in force.",
            "url": "/admin/security-policy/",
        },
        {
            "title": "Security log",
            # Grafana listens only on the server's loopback address, so this link works only while the admin's SSH tunnel forwards localhost:3000.
            "description": "Open the private Grafana dashboards (needs the SSH tunnel).",
            "url": "http://localhost:3000",
            "external": True,
        },
    ],
    "Registrar": [
        {"title": "Students", "description": "Find and manage student accounts.", "url": "/registrar/students/"},
        {
            "title": "Enrollments",
            "description": "View and manage course enrollments.",
            "url": "/registrar/enrollments/",
        },
    ],
    "Department head": [
        {"title": "Courses", "description": "Manage courses in your department.", "url": "/courses/"},
        {"title": "Schedule", "description": "Review class schedules.", "url": "/schedules/"},
    ],
    "Instructor": [
        {"title": "Courses", "description": "Open your assigned courses.", "url": "/courses/"},
        {"title": "Schedule", "description": "Review class schedules.", "url": "/schedules/"},
        {
            "title": "Attendance",
            "description": "Review attendance records for your courses.",
            "url": "/attendance/history/",
        },
    ],
    "Teaching assistant": [
        {"title": "Courses", "description": "Open your assigned courses.", "url": "/courses/"},
        {"title": "Schedule", "description": "Review class schedules.", "url": "/schedules/"},
        {
            "title": "Attendance",
            "description": "Review attendance records for your courses.",
            "url": "/attendance/history/",
        },
    ],
    "Student": [
        {"title": "Courses", "description": "Open your enrolled courses.", "url": "/courses/"},
        {"title": "Class schedule", "description": "Review your class timetable.", "url": "/schedules/"},
        {"title": "Attendance", "description": "Review your attendance history.", "url": "/attendance/history/"},
        {"title": "Grades", "description": "View grades released to you.", "url": "/grades/my/"},
        {"title": "Transcript", "description": "View your released course results.", "url": "/transcript/"},
    ],
}


def get_axes_failure_limit(request=None, credentials=None):
    """Return the live failed-login limit from SecurityPolicy for django-axes (O6)."""
    return get_security_policy()["axes_failure_limit"]


def get_axes_cooloff_timedelta(request=None):
    """Return the live lockout cool-off duration from SecurityPolicy for django-axes (O6)."""
    return timezone.timedelta(hours=get_security_policy()["axes_cooloff_hours"])


def axes_lockout_callable(request, credentials=None):
    """Called by django-axes when an IP or account exceeds failure limits.
    Security: Returns a 429 response with Retry-After and generic messaging to prevent enumeration.
    """
    # Axes returns this lockout response directly, so log it here instead of relying on handler403.
    log_security_event(request, "access.denied", {"reason": "axes_lockout"}, logging.WARNING)
    cooloff_hours = get_security_policy()["axes_cooloff_hours"]
    retry_after = int(cooloff_hours * 3600)
    response = HttpResponse(
        "Account temporarily locked due to repeated failures. Please try again later.",
        status=429,
    )
    response["Retry-After"] = str(max(1, retry_after))
    return response


@login_not_required
def permission_denied_view(request, exception):
    """Show a generic denial page and record the denied request.

    Who can reach it: Any user whose request is denied, including anonymous users.
    Security: Logs a bounded reason and request context without revealing details.
    """
    # Keep the exception detail short so unexpected messages cannot flood logs.
    reason = str(exception)[:200]
    log_security_event(request, "access.denied", {"reason": reason}, logging.WARNING)
    return render(request, "403.html", status=403)


@login_not_required
def csrf_failure_view(request, reason=""):
    """Show a generic page when Django rejects a request's CSRF token.

    Who can reach it: Any user submitting a request that fails CSRF validation.
    Security: Logs only a short framework reason and never displays it to the user.
    """
    # Record the CSRF denial for investigation without exposing the reason in the page.
    log_security_event(request, "access.csrf_failed", {"reason": str(reason)[:200]}, logging.WARNING)
    return render(request, "403.html", status=403)


@login_not_required
def not_found_view(request, exception):
    """Show a generic 404 page and record missing-object lookups for probing detection.

    Who can reach it: Any visitor hitting an unknown route or missing scoped record.
    Security: Logs the requested path and correlation ID without leaking object details.
    """
    log_security_event(request, "access.not_found", {}, logging.INFO)
    return render(request, "404.html", status=404)


# High-signal deception routes that no legitimate Kura workflow ever hits (G09).
HONEYPOT_PATHS = (
    "wp-login.php",
    "wp-admin/",
    ".env",
    ".git/config",
    "phpmyadmin/",
    "admin/login/",
    "backup.sql",
    "api/v1/users",
)


# nosemgrep: python.django.security.audit.csrf-exempt.no-csrf-exempt
@login_not_required
@csrf_exempt
def honeypot_view(request):
    """Return a normal 404 page for deception lure paths while logging high-confidence scanner alerts.

    Who can use it: Anyone (registered without URL names specifically to trap unauthorized probing).
    Security: Exempt from CSRF and login middleware so unauthenticated scanner GET/POST probes log
    security.honeypot.hit cleanly for CrowdSec/Loki blocking while mutating zero application state (G09).
    """
    # path and method are automatically added by log_security_event(request, ...); pass empty details to avoid duplicate keys.
    log_security_event(
        request,
        "security.honeypot.hit",
        {},
        level=logging.WARNING,
    )
    return render(request, "404.html", status=404)


@login_not_required
def server_error_view(request):
    """Show a generic 500 page and record unexpected server errors without touching the database.

    Who can reach it: Any visitor whose request triggers an unhandled exception.
    Security: Skips actor/database lookups and omits exception details from logs and HTML.
    """
    log_security_event(request, "server.error", {}, logging.ERROR, include_actor=False)
    html_body = loader.get_template("500.html").render({})
    # Template 500.html is rendered with empty context so no user input can reach HttpResponse.
    return HttpResponse(html_body, status=500)  # nosemgrep: python.django.security.audit.xss.direct-use-of-httpresponse.direct-use-of-httpresponse


@login_not_required
def receipts_public_key_view(request):
    """Serve the public verification key used for offline receipt signature checks.

    Who can use it: Anyone (anonymous students, staff, or external examiners).
    Security: GET-only endpoint returning only non-secret ECDSA/Ed25519 public key PEM
    bytes with public caching enabled so private signing keys remain isolated inside Vault.
    """
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])
    try:
        pem_text = public_key_pem()
    except ValidationError:
        return HttpResponse("Public verification key unavailable.", status=503, content_type="text/plain")  # nosemgrep: python.django.security.audit.xss.direct-use-of-httpresponse.direct-use-of-httpresponse
    # Returns static PEM public key bytes with explicit non-HTML content type.
    response = HttpResponse(pem_text, content_type="application/x-pem-file")  # nosemgrep: python.django.security.audit.xss.direct-use-of-httpresponse.direct-use-of-httpresponse
    response["Cache-Control"] = "public, max-age=3600"
    return response

def queue_email(event_key, to_email, subject, body):
    """Queue a password-reset email or notification in OutgoingEmail.

    send_queued_emails handles delivery. A unique event_key, such as
    "reminder-24h:<assessment>:<student>", prevents duplicate rows even when
    requests or jobs run concurrently. Keep the subject on one line so a
    title cannot inject email headers.
    """
    # One line only, at most 200 characters.
    one_line_subject = " ".join(subject.split())[:200]

    # Create each notification only once, and report only when this call created it.
    email_record, created = OutgoingEmail.objects.get_or_create(
        event_key=event_key[:255],
        defaults={"to_email": to_email, "subject": one_line_subject, "body": body},
    )
    if created:
        event_key_prefix = email_record.event_key.split(":", 1)[0]
        log_security_event(None, "email.queued", {"event_key_prefix": event_key_prefix})
    return created


def queue_assessment_notification(assessment, event_name, subject, opening_line):
    """Queue assessment notices for active students enrolled in its course.

    Notify students when an assessment is created or its dates change.
    Require a published course, and omit scores. The event_key
    "<event_name>:<assessment>:<student>" limits each student to one email per event.
    """
    course = assessment.course

    # Hidden work stays hidden: no email until the course is published.
    if not course.is_published:
        return

    # The same text for every student.
    # The link uses the fixed SITE_URL, never the Host header of the request.
    link = settings.SITE_URL + reverse("kura:assessment_detail", kwargs={"assessment_id": assessment.id})
    opens_text = timezone.localtime(assessment.opens_at).strftime("%d %b %Y, %H:%M")
    due_text = timezone.localtime(assessment.due_date).strftime("%d %b %Y, %H:%M")
    body = (
        f"Hello,\n\n{opening_line}\n\n"
        f"{assessment.get_component_type_display()}: {assessment.title}\n"
        f"Course: {course.code} {course.title}\n"
        f"Opens: {opens_text}\n"
        f"Due: {due_text}\n\n"
        f"Log in to Kura to see the details:\n{link}\n\n"
        "This is an automatic message from Kura. Please do not reply."
    )

    # One email per actively enrolled student.
    enrollments = Enrollment.objects.filter(
        course=course, status=EnrollmentStatus.ACTIVE, student__is_active=True
    ).select_related("student")
    for enrollment in enrollments:
        queue_email(
            f"{event_name}:{assessment.id}:{enrollment.student_id}",
            enrollment.student.email,
            subject,
            body,
        )


def verify_totp_code(device, user, code):
    """Check a 6-digit TOTP code for login, MFA setup or grade release.

    Decrypt User.mfa_secret in memory through Vault; TOTPDevice.key holds a
    random placeholder. Keep django-otp's delay after wrong guesses and its
    protection against reusing accepted codes. Refuse the code if Vault is
    unavailable; recovery codes work independently (see hash_recovery_code).
    """
    # django-otp throttling: after wrong codes, the user must wait before trying again.
    verify_allowed, _ = device.verify_is_allowed()
    if not verify_allowed:
        return False

    # decrypt_mfa_secret logs Vault failures; do not count them as wrong codes.
    try:
        seed_hex = decrypt_mfa_secret(user.mfa_secret)
    except ValidationError:
        # Vault errors are system failures, not failed user verification attempts.
        log_security_event(None, "auth.mfa.vault_unavailable", {}, logging.ERROR)
        return False

    # The user must have a seed, and the code must be plain digits.
    if not seed_hex or not (code.isascii() and code.isdigit()):
        device.throttle_increment(commit=True)
        return False

    # Check the current 30-second window and allowed clock drift; min_t excludes previously accepted windows.
    totp = TOTP(bytes.fromhex(seed_hex), device.step, device.t0, device.digits, device.drift)
    totp.time = time.time()
    if not totp.verify(int(code), device.tolerance, device.last_t + 1):
        device.throttle_increment(commit=True)
        return False

    # Save the accepted window and drift, reset throttling and record the device's last use.
    device.last_t = totp.t()
    device.drift = totp.drift
    device.throttle_reset(commit=False)
    device.set_last_used_timestamp(commit=False)
    device.save()
    return True


def hash_recovery_code(code):
    """Hash a recovery code for storage in StaticToken.token.

    MFA setup saves these hashes; login and grade release compare typed codes
    against them. HMAC-SHA256 uses Django's SECRET_KEY to prevent testing the
    roughly 4 billion possible 8-character hex codes against a stolen database.
    Plain SHA-256 would allow those guesses without a secret.

    Recovery codes work without Vault. Changing SECRET_KEY invalidates saved
    codes, so users must generate replacements on the MFA setup page.
    """
    # Ignore spaces and letter case, so "abcd 1234" matches the code shown as "ABCD1234".
    normalized_code = code.replace(" ", "").upper()

    # Django's salted_hmac computes HMAC-SHA256 with SECRET_KEY.
    # The first argument (the "salt") keeps this hash different from Django's other uses of SECRET_KEY, such as session and password-reset signatures.
    full_hash = salted_hmac("kura.recovery_code", normalized_code, algorithm="sha256").hexdigest()

    # StaticToken.token holds at most 16 characters, so keep the first 16 hex characters (64 bits): far more than enough to tell 10 codes apart.
    return full_hash[:16]


def hash_attendance_passcode(code):
    """Return a keyed HMAC-SHA256 digest for a short attendance check-in passcode."""
    return salted_hmac(
        "kura.attendance.passcode",
        (code or "").strip().upper(),
        algorithm="sha256",
    ).hexdigest()


PRE_MFA_WINDOW_SECONDS = 300


def has_valid_pre_mfa_window(request):
    """Return True if step-1 password authentication happened within the last 5 minutes."""
    started_at = request.session.get("pre_mfa_started_at")
    if started_at is None:
        return False
    try:
        age = timezone.now().timestamp() - float(started_at)
    except (ValueError, TypeError):
        return False
    return age <= PRE_MFA_WINDOW_SECONDS


def hash_session_token(session_key):
    """Return a 64-hex keyed HMAC-SHA256 digest binding UserSession to a Django session key."""
    return salted_hmac("kura.user_session_token", str(session_key), algorithm="sha256").hexdigest()


# ACL-06: concurrent sessions are allowed by owner decision; users can see and revoke them at account/sessions/
def create_user_session(request, user, method="password"):
    """Create a new tracked UserSession record for an authenticated user.
    Records client IP address, browser user-agent, and the absolute expiry (ACL-07).
    """
    # Make sure the session has a key, then bind session_token_hash to it (W7).
    if not request.session.session_key:
        request.session.save()
    token_hash = hash_session_token(request.session.session_key)

    # Read the real visitor's IP address (not the WAF's).
    ip_address = get_client_ip(request)

    user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]

    # Set absolute session expiry from active SecurityPolicy (ACL-07, O6).
    expires_at = timezone.now() + timezone.timedelta(hours=get_security_policy()["session_absolute_hours"])

    user_session = UserSession.objects.create(
        user=user,
        session_token_hash=token_hash,
        ip_address=ip_address,
        user_agent=user_agent,
        expires_at=expires_at,
    )

    # Store session id in the Django request session and emit session lifecycle event.
    request.session["user_session_id"] = str(user_session.id)
    log_security_event(
        request,
        "session.created",
        {"session_id": user_session.id, "method": method},
    )
    return user_session


def _safe_post_data(request):
    """Read request.POST safely so malformed encoding or unreadable bodies return HTTP 400.

    Who can use it: Public POST views before form instantiation.
    Security: Prevents malformed client byte sequences from causing unhandled 500 errors (G04).
    """
    try:
        return request.POST
    except (UnreadablePostError, UnicodeDecodeError, ValueError):
        return None


@login_not_required
@never_cache
def login_view(request):
    """Authenticate users using email and password.
    Who can use it: Public unauthenticated users.
    Security: Generic error messages, brute-force tracking via axes,
    lockout checks on locked_until and is_active, and redirect to MFA.
    """
    # Redirect already-logged-in users straight to the dashboard.
    if request.user.is_authenticated:
        return redirect("kura:home")

    if request.method == "POST":
        post_data = _safe_post_data(request)
        if post_data is None:
            log_security_event(request, "input.invalid", {"form": "LoginForm", "fields": ["__all__"]}, logging.WARNING)
            messages.error(request, "Invalid email or password.")
            return render(request, "kura/accounts/login.html", {"form": LoginForm()}, status=400)
        form = LoginForm(post_data)
    else:
        form = LoginForm()

    if request.method == "POST":
        if form.is_valid():
            email = form.cleaned_data["email"].strip().lower()
            password = form.cleaned_data["password"]

            # Authenticate credentials against configured backends and axes.
            user = authenticate(request, email=email, password=password)

            # AUTH-01 / AUTH-04: every failed sign-in gets the same message and costs the same work.
            # Kura does not check the password a second time to explain a lock or deactivation, because that told an attacker the password was right and made known emails slower to answer than unknown ones.
            # The real reason goes to the log only.
            if user is None:
                reason = "bad_credentials"
                known_user = User.objects.filter(email__iexact=email).first()
                if known_user and not known_user.is_active:
                    reason = "inactive"
                elif known_user and known_user.locked_until and known_user.locked_until > timezone.now():
                    reason = "locked"
                elif AxesProxyHandler.is_locked(request, {"username": email}):
                    reason = "axes_lockout"
                log_security_event(
                    request,
                    "auth.login.failed",
                    {"login_identifier_hash": hash_login_identifier(email), "reason": reason},
                    logging.WARNING,
                )
                honeytoken_email = getattr(settings, "KURA_HONEYTOKEN_EMAIL", "").strip().lower()
                if honeytoken_email and hmac.compare_digest(email, honeytoken_email):
                    log_security_event(
                        request,
                        "security.honeytoken.used",
                        {"login_identifier_hash": hash_login_identifier(email), "reason": reason},
                        logging.ERROR,
                    )
                messages.error(request, "Invalid email or password.")
                return render(request, "kura/accounts/login.html", {"form": form}, status=400)

            # Catch an account status change that happened just after authentication.
            # Same generic message as above.
            locked_now = user.locked_until and user.locked_until > timezone.now()
            if not user.is_active or locked_now:
                log_security_event(
                    request,
                    "auth.login.failed",
                    {"login_identifier_hash": hash_login_identifier(email), "reason": "status_changed"},
                    logging.WARNING,
                )
                messages.error(request, "Invalid email or password.")
                return render(request, "kura/accounts/login.html", {"form": form}, status=400)

            log_security_event(request, "auth.login.password_ok", {"user_id": user.id})

            # If user has MFA enabled, require second factor verification within 5 minutes.
            if user.mfa_enabled:
                request.session["pre_mfa_user_id"] = str(user.id)
                request.session["pre_mfa_started_at"] = timezone.now().timestamp()
                return redirect("kura:mfa_verify")

            # Complete login for users without MFA configured yet.
            login(request, user)
            user.last_login = timezone.now()
            user.save(update_fields=["last_login"])
            create_user_session(request, user, method="password")

            # Force first-login password change if required.
            if user.must_change_password:
                return redirect("kura:password_change")

            # Direct new users to set up mandatory MFA.
            return redirect("kura:mfa_setup")

        log_invalid_form(request, form)

    return render(
        request,
        "kura/accounts/login.html",
        {"form": form},
        status=400 if request.method == "POST" else 200,
    )


@login_not_required
@never_cache
def mfa_verify_view(request):
    """Verify the TOTP code, backup code, or WebAuthn/FIDO2 Passkey during two-factor login.
    Who can use it: Users who successfully passed password authentication.
    Security: Validates one-time code or WebAuthn assertion challenge against enrolled credentials.
    Recovery codes are compared by keyed hash and deleted after one use.
    """
    # Retrieve user ID stored during step 1 authentication and verify 5-minute window.
    user_id = request.session.get("pre_mfa_user_id")
    if not user_id or not has_valid_pre_mfa_window(request):
        if user_id:
            log_security_event(
                request,
                "auth.mfa.failed",
                {"method_tried": "totp_or_recovery_code", "reason": "expired"},
                logging.WARNING,
            )
            messages.error(request, "Verification timed out. Please sign in again.")
        request.session.pop("pre_mfa_user_id", None)
        request.session.pop("pre_mfa_started_at", None)
        request.session.pop("base_username", None)
        return redirect("kura:login")

    user = get_object_or_404(User, id=user_id)
    # Store base_username so django-mfa2 WebAuthn endpoints know which user is authenticating
    request.session["base_username"] = user.email

    from mfa.models import User_Keys

    has_passkeys = User_Keys.objects.filter(username=user.email, key_type="FIDO2", enabled=True).exists()

    form = MFAVerifyForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        code = form.cleaned_data["code"].strip()

        # Check TOTP devices first.
        verified = False
        verification_method = "totp"
        for device in TOTPDevice.objects.filter(user=user, confirmed=True):
            if verify_totp_code(device, user, code):
                verified = True
                break

        # Check static recovery backup codes if TOTP did not match.
        if not verified:
            verification_method = "recovery_code"
            # Codes are saved only as keyed hashes, so hash the typed code and look for that. django-otp's verify_token still deletes the used code (single use) and slows down repeated wrong guesses (throttling).
            code_hash = hash_recovery_code(code)
            for static_device in StaticDevice.objects.filter(user=user, confirmed=True):
                if static_device.verify_token(code_hash):
                    verified = True
                    break

        # Reject invalid codes with generic error.
        if not verified:
            log_security_event(
                request,
                "auth.mfa.failed",
                {"method_tried": "totp_or_recovery_code"},
                logging.WARNING,
            )
            messages.error(request, "Invalid security code.")
            return render(
                request,
                "kura/accounts/mfa_verify.html",
                {"form": form, "has_passkeys": has_passkeys},
                status=400,
            )

        # Complete login and clean up pre-mfa session marker.
        log_security_event(request, "auth.mfa.ok", {"method": verification_method})
        request.session.pop("pre_mfa_user_id", None)
        request.session.pop("pre_mfa_started_at", None)
        request.session.pop("base_username", None)
        login(request, user, backend="kura.backends.KuraAuthBackend")
        user.last_login = timezone.now()
        user.save(update_fields=["last_login"])
        create_user_session(request, user, method=verification_method)

        # Handle first-login password rotation if needed.
        if user.must_change_password:
            return redirect("kura:password_change")

        return redirect("kura:home")

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/accounts/mfa_verify.html",
        {"form": form, "has_passkeys": has_passkeys},
        status=400 if request.method == "POST" else 200,
    )


@login_not_required
def mfa_login_callback(request, username):
    """Callback executed by django-mfa2 upon successful FIDO2 / Passkey authentication.
    Who can use it: System internal auth callback.
    Security: Establishes session for the authenticated user and cleans up pre-mfa markers.
    Refuses the login unless the passkey belongs to the same user who passed the
    password step (pre_mfa_user_id), and that user is still active and not locked.
    """
    user = get_object_or_404(User, email=username)

    # django-mfa2 works out the user from the passkey itself, and its sign-in endpoints are public.
    # Without this check a passkey alone could sign in (skipping the password step), or sign in as a different user than the one who typed their password.
    # The spec requires password plus second factor.
    pre_mfa_user_id = request.session.get("pre_mfa_user_id")
    locked = user.locked_until and user.locked_until > timezone.now()
    if pre_mfa_user_id != str(user.id) or not has_valid_pre_mfa_window(request) or not user.is_active or locked:
        log_security_event(
            request,
            "auth.mfa.failed",
            {"method": "passkey", "reason": "not_allowed"},
            level=logging.WARNING,
        )
        request.session.pop("pre_mfa_user_id", None)
        request.session.pop("pre_mfa_started_at", None)
        request.session.pop("base_username", None)
        messages.error(request, "Sign-in failed. Please start again.")
        return redirect("kura:login")

    login(request, user, backend="kura.backends.KuraAuthBackend")
    user.last_login = timezone.now()
    user.save(update_fields=["last_login"])
    create_user_session(request, user, method="passkey")

    request.session.pop("pre_mfa_user_id", None)
    request.session.pop("pre_mfa_started_at", None)
    request.session.pop("base_username", None)

    log_security_event(request, "auth.mfa.ok", {"method": "passkey"})

    if user.must_change_password:
        return redirect("kura:password_change")

    return redirect("kura:home")


def redirect_to_reauth(request, next_url):
    """Send the user to the "confirm your identity" page, then back to next_url.
    Used by every view that needs a fresh second factor (AUTH-02, ACL-05).
    """
    messages.info(request, "Confirm your identity to continue.")
    return redirect(reverse("kura:mfa_reauth") + "?" + urllib.parse.urlencode({"next": next_url}))


@login_required
def mfa_reauth_view(request):
    """Ask a signed-in user for a fresh authenticator or recovery code before a
    sensitive action, then sends them back to the page they came from.
    Who can use it: Any authenticated user.
    Security: POST with CSRF; the code is checked by verify_second_factor; the
    "next" address must be on this site, so it cannot be used as an open redirect.
    """
    # Only accept a return address on this site.
    next_url = request.POST.get("next") or request.GET.get("next") or ""
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        next_url = reverse("kura:home")

    form = MFAVerifyForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        method = verify_second_factor(request.user, form.cleaned_data["code"].strip())
        if method:
            # Remember when the check passed; has_fresh_second_factor reads this.
            request.session["mfa_reauth_at"] = timezone.now().timestamp()
            log_security_event(request, "auth.mfa.reauth_ok", {"method": method})
            return redirect(next_url)
        log_security_event(request, "auth.mfa.reauth_failed", {}, level=logging.WARNING)
        messages.error(request, "Invalid security code. Please try again.")

    return render(
        request,
        "kura/accounts/mfa_reauth.html",
        {"form": form, "next_url": next_url},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def passkey_manage_view(request):
    """Show the user's WebAuthn / FIDO2 passkeys and allow new enrollments.
    Who can use it: Any authenticated user.
    Security: Strictly filters User_Keys by request.user.email. Requires a fresh
    second factor (AUTH-02), because adding a passkey gives a new way to sign in.
    """
    if not has_fresh_second_factor(request):
        return redirect_to_reauth(request, reverse("kura:passkey_manage"))

    from mfa.models import User_Keys

    keys = User_Keys.objects.filter(username=request.user.email, key_type="FIDO2").order_by("-added_on")
    return render(request, "kura/accounts/passkeys.html", {"keys": keys})


def normalize_fido2_response(response, generic_error_message):
    """Normalize django-mfa2 JSON error status codes and strip raw exception text."""
    if response is None:
        return JsonResponse({"status": "ERR", "message": generic_error_message}, status=500)

    content_type = response.get("Content-Type", "")
    if "application/json" not in content_type.lower():
        return response

    try:
        body = json.loads(response.content)
    except (ValueError, TypeError):
        return JsonResponse({"status": "ERR", "message": generic_error_message}, status=500)

    if not isinstance(body, dict):
        return response

    if body.get("status") == "ERR":
        status_code = 400 if response.status_code in (200, 400) else 500
        return JsonResponse({"status": "ERR", "message": generic_error_message}, status=status_code)

    return response


@login_required
def passkey_register_complete_view(request):
    """Finish adding a new passkey, then record it in the security log.
    Who can use it: Any authenticated user adding a passkey to their own account.
    Security: all the real checks (the FIDO2 challenge kept in the session and
    the authenticator's signature) are done by django-mfa2's own
    FIDO2.complete_reg, which this view calls. Returns 400/500 on ERR
    without leaking raw exception details.
    """
    from mfa import FIDO2
    from mfa.models import User_Keys

    # AUTH-02: the passkeys page already asked for a fresh second factor; check again here because this address can be called directly.
    if not has_fresh_second_factor(request):
        return JsonResponse({"status": "ERR", "message": "Confirm your identity first."}, status=403)

    # Let django-mfa2 verify and save the new key, then normalize status codes and errors.
    response = FIDO2.complete_reg(request)
    normalized = normalize_fido2_response(response, "Passkey registration failed. Please try again.")

    if "application/json" in normalized.get("Content-Type", "").lower():
        try:
            body = json.loads(normalized.content)
        except (ValueError, TypeError):
            body = {}
        if isinstance(body, dict) and body.get("status") in ("OK", "RECOVERY"):
            newest_key = (
                User_Keys.objects.filter(username=request.user.username, key_type="FIDO2").order_by("-id").first()
            )
            key_id = newest_key.id if newest_key else "-"
            log_security_event(request, "auth.passkey.added", {"key_id": key_id})
    return normalized


def _allowed_passkey_origins():
    """Return allowed scheme+host origin strings for WebAuthn passkey completion."""
    parsed_site = urllib.parse.urlsplit(settings.SITE_URL)
    allowed = set()
    if parsed_site.scheme and parsed_site.netloc:
        allowed.add(f"{parsed_site.scheme}://{parsed_site.netloc}".lower())
    if settings.DEBUG:
        allowed.update(
            {
                "https://localhost",
                "http://localhost",
                "http://localhost:8000",
                "http://127.0.0.1:8000",
                "https://127.0.0.1",
                "http://testserver",
                "https://testserver",
            }
        )
    return allowed


def _request_origin(request):
    """Extract scheme://host from Origin, falling back to Referer when Origin is absent."""
    raw_origin = request.META.get("HTTP_ORIGIN", "").strip()
    if raw_origin and raw_origin.lower() != "null":
        parsed = urllib.parse.urlsplit(raw_origin)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}".lower()
        return ""
    raw_referer = request.META.get("HTTP_REFERER", "").strip()
    if raw_referer:
        parsed = urllib.parse.urlsplit(raw_referer)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}".lower()
    return ""


# nosemgrep: python.django.security.audit.csrf-exempt.no-csrf-exempt
@login_not_required
@csrf_exempt
def passkey_auth_complete_view(request):
    """Complete FIDO2 / WebAuthn passkey authentication through django-mfa2.
    Who can use it: Users completing step 2 passkey login.
    Security: Kept csrf_exempt to match django-mfa2's JS; enforces POST-only,
    explicit Origin/Referer matching against SITE_URL, and an active 5-minute
    pre-MFA password window before calling FIDO2.authenticate_complete (G12).
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    origin = _request_origin(request)
    if not origin or origin not in _allowed_passkey_origins():
        log_security_event(request, "access.csrf_failed", {"reason": "passkey_origin"}, logging.WARNING)
        return JsonResponse({"status": "ERR", "message": "Sign-in failed. Please start again."}, status=403)

    if not request.session.get("pre_mfa_user_id") or not has_valid_pre_mfa_window(request):
        log_security_event(
            request,
            "auth.mfa.failed",
            {"method": "passkey", "reason": "missing_pre_mfa"},
            logging.WARNING,
        )
        return JsonResponse({"status": "ERR", "message": "Sign-in failed. Please start again."}, status=403)

    from mfa import FIDO2

    response = FIDO2.authenticate_complete(request)
    return normalize_fido2_response(response, "Sign-in failed. Please start again.")


@login_required
def passkey_delete_view(request, key_id):
    """Delete an enrolled passkey (FIDO2 / WebAuthn key).
    Who can use it: The owner of the passkey.
    Security: Checks key belongs to request.user.email, POST only with CSRF.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    from mfa.models import User_Keys

    # AUTH-02: removing a sign-in method needs a fresh second factor.
    if not has_fresh_second_factor(request):
        return redirect_to_reauth(request, reverse("kura:passkey_manage"))

    key = get_object_or_404(User_Keys, id=key_id, username=request.user.email)
    key.delete()
    log_security_event(request, "auth.passkey.removed", {"key_id": key_id})
    messages.success(request, "Passkey removed successfully.")
    return redirect("kura:passkey_manage")


@login_required
def logout_view(request):
    """Log out the user and revoke their active session record.
    Who can use it: Authenticated users.
    Security: POST only with CSRF token to prevent forced logout attacks.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Revoke current UserSession in database.
    log_security_event(request, "auth.logout", {})
    session_id = request.session.get("user_session_id")
    if session_id:
        revoked_count = UserSession.objects.filter(id=session_id, user=request.user).update(revoked_at=timezone.now())
        if revoked_count:
            log_security_event(
                request,
                "session.revoked",
                {"target_user_id": request.user.id, "count": revoked_count, "by": "self"},
            )

    # Clear Django authentication session.
    logout(request)
    messages.success(request, "You have been logged out.")
    return redirect("kura:login")


def paginate_queryset(request, queryset, per_page=25):
    """Paginate a queryset and preserve active GET filters without the page parameter."""
    paginator = Paginator(queryset, per_page)
    page_obj = paginator.get_page(request.GET.get("page"))
    params = request.GET.copy()
    params.pop("page", None)
    return page_obj, params.urlencode()


def build_dashboard_attention(user, role_names, head_departments):
    """Collects up to three role-scoped urgent items for the home dashboard."""
    if has_role(user, "Admin") or has_role(user, "Registrar"):
        return []
    now = timezone.now()
    items = []

    # Department heads see pending post-release grade change requests they may review.
    if "Department head" in role_names and head_departments.exists():
        pending_changes = (
            GradeChangeRequest.objects.filter(
                grade__assessment__course__department__in=head_departments,
                status=ChangeRequestStatus.PENDING,
            )
            .exclude(requested_by=user)
            .exclude(grade__student=user)
            .select_related("grade__assessment__course")
            .order_by("created_at")[:3]
        )
        for req in pending_changes:
            course = req.grade.assessment.course
            items.append(
                {
                    "text": f"Grade change request waiting in {course.code} ({req.grade.assessment.title})",
                    "url": reverse("kura:grade_change_request_review", args=[req.id]),
                    "action_label": "Review",
                }
            )

    # Instructors and TAs see submitted attempts waiting for manual marking in their courses.
    if len(items) < 3 and ("Instructor" in role_names or "Teaching assistant" in role_names):
        staff_roles = []
        if "Instructor" in role_names:
            staff_roles.extend([CourseStaffRole.LEAD_INSTRUCTOR, CourseStaffRole.CO_INSTRUCTOR])
        if "Teaching assistant" in role_names:
            staff_roles.append(CourseStaffRole.TEACHING_ASSISTANT)
        assigned_course_ids = CourseStaff.objects.filter(user=user, staff_role__in=staff_roles).values_list(
            "course_id", flat=True
        )
        needs_marking = (
            AssessmentAttempt.objects.filter(
                assessment__course_id__in=assigned_course_ids,
                status=AttemptStatus.REQUIRES_MANUAL_GRADING,
            )
            .exclude(student=user)
            .select_related("assessment__course")
            .order_by("submitted_at")[: 3 - len(items)]
        )
        for attempt in needs_marking:
            course = attempt.assessment.course
            items.append(
                {
                    "text": f"Attempt needs marking in {course.code} ({attempt.assessment.title})",
                    "url": reverse("kura:course_grades", args=[course.id]),
                    "action_label": "Open gradebook",
                }
            )

    # Students see open assessments closing within the next 48 hours.
    if len(items) < 3 and "Student" in role_names:
        enrolled_course_ids = Enrollment.objects.filter(student=user, status=EnrollmentStatus.ACTIVE).values_list(
            "course_id", flat=True
        )
        open_sessions = (
            ModuleAttendanceSession.objects.filter(
                course_id__in=enrolled_course_ids,
                course__is_published=True,
                is_active=True,
                expires_at__gt=now,
            )
            .exclude(records__student=user)
            .select_related("course")
            .order_by("expires_at")[: 3 - len(items)]
        )
        for att_session in open_sessions:
            items.append(
                {
                    "text": f"Attendance open in {att_session.course.code}: {att_session.title}",
                    "url": reverse("kura:student_checkin", args=[att_session.id]),
                    "action_label": "Check in",
                }
            )
        closing_soon = (
            Assessment.objects.filter(
                course_id__in=enrolled_course_ids,
                course__is_published=True,
                opens_at__lte=now,
                due_date__gte=now,
                due_date__lte=now + timezone.timedelta(hours=48),
            )
            .select_related("course")
            .order_by("due_date")[: 3 - len(items)]
        )
        for assessment in closing_soon:
            course = assessment.course
            due_local = timezone.localtime(assessment.due_date).strftime("%-d %b, %H:%M")
            items.append(
                {
                    "text": f"{assessment.title} in {course.code} closes {due_local}",
                    "url": reverse("kura:assessment_detail", args=[assessment.id]),
                    "action_label": "Open",
                }
            )

    return items[:3]


@login_required
def home_view(request):
    """Main dashboard displaying the work areas available to the user's roles.
    Who can use it: All authenticated users.
    Security: Requires login and active MFA.
    """
    user_roles = UserRole.objects.filter(user=request.user).select_related("role")
    role_names = [ur.role.name for ur in user_roles]
    # Find the department or departments this user leads for the dashboard card.
    head_departments = Department.objects.filter(head_user=request.user)

    # Collect one dashboard card for each work area available to the user's roles.
    dashboard_cards = []
    for role_name in role_names:
        for card in DASHBOARD_CARDS_BY_ROLE.get(role_name, []):
            if card not in dashboard_cards:
                dashboard_cards.append(card)

    # Give each department head a direct link to reports for their own department.
    for department in head_departments:
        dashboard_cards.append(
            {
                "title": f"Reports: {department.name}",
                "description": f"View enrollment and performance reports for {department.name}.",
                "url": reverse("kura:department_reports", args=[department.id]),
            }
        )

    # Load simple counts and recent records only from data the signed-in roles may access.
    dashboard_summaries, recent_activity = dashboard_home_data(request.user, role_names, head_departments)
    attention_items = build_dashboard_attention(request.user, role_names, head_departments)

    # Compute Cairo-local greeting and account security summary for the dashboard strip.
    local_now = timezone.localtime()
    if local_now.hour < 12:
        greeting = "Good morning"
    elif local_now.hour < 17:
        greeting = "Good afternoon"
    else:
        greeting = "Good evening"

    from mfa.models import User_Keys

    passkey_count = User_Keys.objects.filter(username=request.user.email, key_type="FIDO2", enabled=True).count()
    latest_password = PasswordHistory.objects.filter(user=request.user).order_by("-created_at").first()
    account_status = {
        "mfa_enabled": request.user.mfa_enabled,
        "passkey_count": passkey_count,
        "password_changed_at": latest_password.created_at if latest_password else request.user.created_at,
    }

    return render(
        request,
        "kura/accounts/home.html",
        {
            "user": request.user,
            "roles": role_names,
            "head_departments": head_departments,
            "dashboard_cards": dashboard_cards,
            "dashboard_summaries": dashboard_summaries,
            "recent_activity": recent_activity,
            "greeting": greeting,
            "today_date": local_now,
            "attention_items": attention_items,
            "account_status": account_status,
        },
    )


def dashboard_home_data(user, role_names, head_departments):
    """Build dashboard summaries and recent activity allowed for the user's roles."""
    now = timezone.now()
    activity = []
    summaries = []

    # Admin summaries contain account and course counts, never learning or grade data.
    if "Admin" in role_names:
        staff_roles = ["Admin", "Registrar", "Department head", "Instructor", "Teaching assistant"]
        staff_user_ids = UserRole.objects.filter(role__name__in=staff_roles).values_list("user_id", flat=True)
        staff_users = User.objects.filter(id__in=staff_user_ids)
        courses = Course.objects.all()
        active_sessions = UserSession.objects.filter(revoked_at__isnull=True, expires_at__gt=now).count()
        summaries.append(
            {
                "role": "Admin",
                "items": [
                    {
                        "label": "Active staff",
                        "value": staff_users.filter(is_active=True).exclude(locked_until__gt=now).count(),
                        "url": reverse("kura:staff_list"),
                    },
                    {
                        "label": "Locked staff",
                        "value": staff_users.filter(is_active=True, locked_until__gt=now).count(),
                        "url": reverse("kura:staff_list"),
                    },
                    {
                        "label": "Inactive staff",
                        "value": staff_users.filter(is_active=False).count(),
                        "url": reverse("kura:staff_list"),
                    },
                    {
                        "label": "Published courses",
                        "value": courses.filter(is_published=True).count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Draft courses",
                        "value": courses.filter(is_published=False).count(),
                        "url": reverse("kura:course_list"),
                    },
                    {"label": "Active sessions", "value": active_sessions, "url": reverse("kura:admin_sessions")},
                ],
            }
        )
        for account in User.objects.order_by("-created_at")[:5]:
            add_dashboard_activity(activity, "New account created", account.created_at)
        for assignment in UserRole.objects.select_related("role").order_by("-assigned_at")[:5]:
            add_dashboard_activity(activity, f"Role assigned: {assignment.role.name}", assignment.assigned_at)
        for session in UserSession.objects.order_by("-created_at")[:5]:
            add_dashboard_activity(activity, "User session started", session.created_at)

    # Registrar summaries use student profiles and course enrollment records only.
    if "Registrar" in role_names:
        students = StudentProfile.objects.select_related("user")
        enrollments = Enrollment.objects.all()
        summaries.append(
            {
                "role": "Registrar",
                "items": [
                    {
                        "label": "Active student accounts",
                        "value": students.filter(user__is_active=True).exclude(user__locked_until__gt=now).count(),
                        "url": reverse("kura:student_list"),
                    },
                    {
                        "label": "Locked student accounts",
                        "value": students.filter(user__is_active=True, user__locked_until__gt=now).count(),
                        "url": reverse("kura:student_list"),
                    },
                    {
                        "label": "Inactive student accounts",
                        "value": students.filter(user__is_active=False).count(),
                        "url": reverse("kura:student_list"),
                    },
                    {
                        "label": "Active enrollments",
                        "value": enrollments.filter(status=EnrollmentStatus.ACTIVE).count(),
                        "url": reverse("kura:enrollment_list"),
                    },
                    {
                        "label": "Other enrollment statuses",
                        "value": enrollments.exclude(status=EnrollmentStatus.ACTIVE).count(),
                        "url": reverse("kura:enrollment_list"),
                    },
                ],
            }
        )
        for profile in students.order_by("-user__created_at")[:5]:
            add_dashboard_activity(activity, "Student account created", profile.user.created_at)
        for enrollment in enrollments.select_related("course").order_by("-enrolled_at")[:5]:
            add_dashboard_activity(activity, f"Enrollment added to {enrollment.course.code}", enrollment.enrolled_at)

    # Department heads see only courses, enrollments, and aggregate results in their departments.
    if "Department head" in role_names:
        department_courses = Course.objects.filter(department__in=head_departments)
        course_ids = department_courses.values_list("id", flat=True)
        department_enrollments = Enrollment.objects.filter(course_id__in=course_ids)
        pending_requests = GradeChangeRequest.objects.filter(
            grade__assessment__course_id__in=course_ids,
            status=ChangeRequestStatus.PENDING,
        )
        result_average = CourseResult.objects.filter(
            course_id__in=course_ids,
            status=GradeStatus.RELEASED,
        ).aggregate(average=Avg("final_score"))["average"]
        if result_average is not None:
            formatted_result_average = f"{result_average:.1f}%"
        else:
            formatted_result_average = "—"
        summaries.append(
            {
                "role": "Department head",
                "items": [
                    {
                        "label": "Department courses",
                        "value": department_courses.count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Upcoming class meetings",
                        "value": count_upcoming_classes(course_ids, now),
                        "url": reverse("kura:schedule_list"),
                    },
                    {
                        "label": "Active enrollments",
                        "value": department_enrollments.filter(status=EnrollmentStatus.ACTIVE).count(),
                        "url": None,
                    },
                    {"label": "Pending grade-change requests", "value": pending_requests.count(), "url": None},
                    {"label": "Average released result", "value": formatted_result_average, "url": None},
                ],
            }
        )
        for course in department_courses.order_by("-created_at")[:5]:
            add_dashboard_activity(activity, f"Course created: {course.code}", course.created_at)
        staff_assignments = CourseStaff.objects.filter(course__department__in=head_departments)
        for assignment in staff_assignments.order_by("-assigned_at")[:5]:
            add_dashboard_activity(activity, "Staff assigned to a department course", assignment.assigned_at)
        for request_record in pending_requests.select_related("grade__assessment").order_by("-created_at")[:5]:
            add_dashboard_activity(activity, "Grade-change request submitted", request_record.created_at)
        for approved_request in GradeChangeRequest.objects.filter(
            grade__assessment__course_id__in=course_ids,
            reviewed_at__isnull=False,
        ).order_by("-reviewed_at")[:5]:
            add_dashboard_activity(activity, "Grade-change request reviewed", approved_request.reviewed_at)

    # Teaching staff summaries use only their own assigned courses and never show grade details.
    if "Instructor" in role_names or "Teaching assistant" in role_names:
        staff_roles = []
        if "Instructor" in role_names:
            staff_roles.extend([CourseStaffRole.LEAD_INSTRUCTOR, CourseStaffRole.CO_INSTRUCTOR])
        if "Teaching assistant" in role_names:
            staff_roles.append(CourseStaffRole.TEACHING_ASSISTANT)
        assignments = CourseStaff.objects.filter(user=user, staff_role__in=staff_roles)
        assigned_course_ids = assignments.values_list("course_id", flat=True)
        upcoming_assessments = Assessment.objects.filter(
            course_id__in=assigned_course_ids,
            due_date__gte=now,
        )
        draft_grades = Grade.objects.filter(
            assessment__course_id__in=assigned_course_ids,
            status=GradeStatus.DRAFT,
        )
        attendance_sessions = ModuleAttendanceSession.objects.filter(
            course_id__in=assigned_course_ids,
            is_active=True,
            expires_at__gt=now,
        )
        summaries.append(
            {
                "role": "Teaching staff",
                "items": [
                    {
                        "label": "Assigned courses",
                        "value": assignments.values("course_id").distinct().count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Upcoming class meetings",
                        "value": count_upcoming_classes(assigned_course_ids, now),
                        "url": reverse("kura:schedule_list"),
                    },
                    {
                        "label": "Upcoming assessments",
                        "value": upcoming_assessments.count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Draft grades to review",
                        "value": draft_grades.count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Open attendance sessions",
                        "value": attendance_sessions.count(),
                        "url": reverse("kura:attendance_history"),
                    },
                ],
            }
        )
        for assessment in upcoming_assessments.order_by("-updated_at")[:5]:
            add_dashboard_activity(activity, "Assessment updated", assessment.updated_at)
        for session in attendance_sessions.order_by("-created_at")[:5]:
            add_dashboard_activity(activity, "Attendance session opened", session.created_at)
        for grade in draft_grades.order_by("-graded_at")[:5]:
            add_dashboard_activity(activity, "Draft grading activity", grade.graded_at)

    # Students see only their own enrolled courses, attendance, attempts, and released-grade count.
    if "Student" in role_names:
        active_enrollments = Enrollment.objects.filter(student=user, status=EnrollmentStatus.ACTIVE)
        enrolled_course_ids = active_enrollments.values_list("course_id", flat=True)
        upcoming_assessments = Assessment.objects.filter(
            course_id__in=enrolled_course_ids,
            due_date__gte=now,
        )
        student_attendance = AttendanceRecord.objects.filter(student=user)
        new_released_grades = Grade.objects.filter(
            student=user,
            status=GradeStatus.RELEASED,
            released_at__gte=now - timezone.timedelta(days=7),
        ).count()
        summaries.append(
            {
                "role": "Student",
                "items": [
                    {
                        "label": "Active courses",
                        "value": active_enrollments.count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Upcoming class meetings",
                        "value": count_upcoming_classes(enrolled_course_ids, now),
                        "url": reverse("kura:schedule_list"),
                    },
                    {
                        "label": "Upcoming assessments",
                        "value": upcoming_assessments.count(),
                        "url": reverse("kura:course_list"),
                    },
                    {
                        "label": "Present or late classes",
                        "value": student_attendance.filter(
                            status__in=[AttendanceStatus.PRESENT, AttendanceStatus.LATE]
                        ).count(),
                        "url": reverse("kura:attendance_history"),
                    },
                    {
                        "label": "Absent classes",
                        "value": student_attendance.filter(status=AttendanceStatus.ABSENT).count(),
                        "url": reverse("kura:attendance_history"),
                    },
                    {
                        "label": "New released grades",
                        "value": new_released_grades,
                        "url": reverse("kura:student_grades"),
                    },
                ],
            }
        )
        for attempt in (
            AssessmentAttempt.objects.filter(student=user).select_related("assessment").order_by("-started_at")[:5]
        ):
            add_dashboard_activity(activity, "Assessment attempt activity", attempt.started_at)
        for record in student_attendance.order_by("-verified_at")[:5]:
            add_dashboard_activity(activity, "Attendance recorded", record.verified_at)

    # One activity list shows the five newest records regardless of the user's assigned roles.
    activity.sort(key=lambda item: item["date"], reverse=True)
    return summaries, activity[:5]


def add_dashboard_activity(activity, label, happened_at):
    """Add a short activity label without including sensitive record details."""
    activity.append({"label": label, "date": happened_at})


def count_upcoming_classes(course_ids, now):
    """Counts course meetings scheduled to occur in the next seven days."""
    today = timezone.localdate(now)
    last_day = today + timezone.timedelta(days=7)
    weekday_names = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
    schedules = Schedule.objects.filter(
        course_id__in=course_ids,
        recurrence_start__lte=last_day,
        recurrence_end__gte=today,
    )
    upcoming_count = 0

    # Find the next matching weekday and skip schedules that begin after that first occurrence.
    for schedule in schedules:
        if schedule.day not in weekday_names:
            continue
        weekday_index = weekday_names.index(schedule.day)
        days_ahead = (weekday_index - today.weekday()) % 7
        next_meeting = today + timezone.timedelta(days=days_ahead)
        if next_meeting < schedule.recurrence_start:
            next_meeting += timezone.timedelta(days=7)
        if next_meeting <= schedule.recurrence_end and next_meeting <= last_day:
            upcoming_count += 1

    return upcoming_count


@login_required
def password_change_view(request):
    """Allow a user to rotate their password.
    Who can use it: All authenticated users (mandatory on first login).
    Security: Validates current password, checks minimum 12 chars and breaches.
    """
    form = PasswordChangeForm(request.user, request.POST or None, request=request)

    # Check the chosen password before changing the account or its sessions.
    if request.method == "POST" and form.is_valid():
        try:
            check_breached_password(form.cleaned_data["new_password"])
        except ValidationError as error:
            form.add_error("new_password", error)

    if request.method == "POST" and form.is_valid():
        new_password = form.cleaned_data["new_password"]

        # Record the previous password hash and keep only the newest PASSWORD_HISTORY_COUNT rows (AUTH-06).
        with transaction.atomic():
            if request.user.password:
                PasswordHistory.objects.create(user=request.user, password_hash=request.user.password)
                history_limit = get_security_policy()["password_history_count"]
                keep_ids = list(
                    PasswordHistory.objects.filter(user=request.user)
                    .order_by("-created_at", "-id")
                    .values_list("id", flat=True)[:history_limit]
                )
                PasswordHistory.objects.filter(user=request.user).exclude(id__in=keep_ids).delete()

            # Password policy and HIBP check run in PasswordChangeForm.clean() before saving.
            request.user.set_password(new_password)  # nosemgrep: python.django.security.audit.unvalidated-password.unvalidated-password
            request.user.must_change_password = False
            request.user.password_changed_at = timezone.now()
            request.user.save()

        # Keep current session logged in after password hash changes, update its token hash after cycle_key(), and revoke all other sessions (W7).
        update_session_auth_hash(request, request.user)
        current_session_id = request.session.get("user_session_id")
        if current_session_id and request.session.session_key:
            UserSession.objects.filter(id=current_session_id, user=request.user, revoked_at__isnull=True).update(
                session_token_hash=hash_session_token(request.session.session_key)
            )
        other_sessions = UserSession.objects.filter(user=request.user, revoked_at__isnull=True)
        if current_session_id:
            other_sessions = other_sessions.exclude(id=current_session_id)
        revoked_count = other_sessions.update(revoked_at=timezone.now())
        if revoked_count:
            log_security_event(
                request,
                "session.revoked",
                {"by": "password_change", "count": revoked_count},
            )
        log_security_event(request, "auth.password.changed", {})

        queue_email(
            f"password-changed:{request.user.id}:{secrets.token_hex(8)}",
            request.user.email,
            "Your Kura password was changed",
            "Hello,\n\nYour Kura password was changed. If this was not you, contact an administrator.\n\n"
            "This is an automatic message from Kura. Please do not reply.",
        )

        # Mark the success message so the next page can show a clear confirmation card.
        messages.success(request, "Password updated successfully.", extra_tags="password_changed")

        # If MFA is not yet enabled, send user to set it up.
        if not request.user.mfa_enabled:
            return redirect("kura:mfa_setup")

        return redirect("kura:home")

    # A rejected password submission is logged without any typed value (LOG-03).
    if request.method == "POST" and not form.is_valid():
        log_invalid_form(request, form)

    # Record a wrong current password without logging the submitted value (AUTH-07).
    if request.method == "POST" and "old_password" in form.errors:
        log_security_event(request, "auth.password_change.old_password_failed", {}, logging.WARNING)

    return render(
        request,
        "kura/accounts/password_change.html",
        {"form": form},
        status=400 if request.method == "POST" else 200,
    )


def verify_second_factor(user, code):
    """Check a typed authenticator-app code or recovery code for one user.
    Used by the password reset page. Returns "totp", "recovery_code", or None.
    Security: same checks as the login MFA step. django-otp throttles repeated
    wrong guesses, and a used recovery code is deleted (single use).
    """
    for device in TOTPDevice.objects.filter(user=user, confirmed=True):
        if verify_totp_code(device, user, code):
            return "totp"
    code_hash = hash_recovery_code(code)
    for static_device in StaticDevice.objects.filter(user=user, confirmed=True):
        if static_device.verify_token(code_hash):
            return "recovery_code"
    return None


def create_reset_token(user, lifetime_minutes=30):
    """Make a single-use password reset token, valid for 30 minutes unless told otherwise.
    Used by the reset email, account activation and the admin MFA reset.
    Returns (raw_token, token_record). Only the SHA-256 hash is saved.
    """
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    record = PasswordResetToken.objects.create(
        user=user,
        token_hash=token_hash,
        expires_at=timezone.now() + timezone.timedelta(minutes=lifetime_minutes),
    )
    log_security_event(
        None,
        "password_reset.token_created",
        {"user_id": user.id, "expires_at": record.expires_at.isoformat()},
    )
    return raw_token, record


# How long a new account's set-password link, or an admin MFA reset link, stays valid (2 days).
ACCOUNT_ACTIVATION_MINUTES = 2 * 24 * 60


def queue_account_activation_email(new_user, subject, intro):
    """Email a new or recovering user a single-use link to set their own password.

    Who can use it: Admin and Registrar account creation, and the Admin MFA reset.
    Security: Only the user's mailbox receives the link, so the Admin or Registrar who
    created the account never learns a credential. The token is stored as a SHA-256
    hash, works once and expires after ACCOUNT_ACTIVATION_MINUTES. The link goes to the
    normal password page, and the user then signs in and must enrol their own MFA.
    """
    raw_token, token_record = create_reset_token(new_user, lifetime_minutes=ACCOUNT_ACTIVATION_MINUTES)
    link = settings.SITE_URL.rstrip("/") + reverse("kura:password_reset_confirm", kwargs={"token": raw_token})
    hours = ACCOUNT_ACTIVATION_MINUTES // 60
    queue_email(
        f"account-activation:{token_record.id}",
        new_user.email,
        subject,
        f"Hello,\n\n{intro}\n\nSet your password here:\n{link}\n\n"
        f"The link works once and expires in {hours} hours. After you sign in, Kura asks you to set up "
        "two-step verification on your own device.\n\n"
        "If you did not expect this email, ignore it and contact an administrator.\n\n"
        "This is an automatic message from Kura. Please do not reply.",
    )
    return token_record


def reset_user_mfa(user, keep_session_id=None):
    """Remove every second factor of one user so they must enrol again.

    Who can use it: mfa_reset_view (the user's own reset) and admin_user_mfa_reset_view.
    Security: Deletes authenticator devices, recovery codes, passkeys and any
    remembered-device records (django-mfa2 keeps them all in User_Keys), clears the
    encrypted seed, and revokes the user's sessions. The next sign-in goes to the
    mandatory MFA setup page. Returns the counts, never any secret value.
    """
    from mfa.models import User_Keys

    with transaction.atomic():
        authenticators_removed = TOTPDevice.objects.filter(user=user).delete()[0]
        recovery_removed = StaticDevice.objects.filter(user=user).delete()[0]
        passkeys_removed = User_Keys.objects.filter(username=user.email).delete()[0]
        user.mfa_secret = None
        user.mfa_enabled = False
        user.save(update_fields=["mfa_secret", "mfa_enabled"])
        sessions = UserSession.objects.filter(user=user, revoked_at__isnull=True)
        if keep_session_id:
            sessions = sessions.exclude(id=keep_session_id)
        sessions_revoked = sessions.update(revoked_at=timezone.now())
    return {
        "authenticators_removed": authenticators_removed,
        "recovery_rows_removed": recovery_removed,
        "passkeys_removed": passkeys_removed,
        "sessions_revoked": sessions_revoked,
    }


@login_not_required
@never_cache
def password_reset_request_view(request):
    """Start a password reset by emailing a single-use, 30-minute link.
    Who can use it: Public unauthenticated users.
    Security: Unknown and known emails get the same generic answer, so the page
    cannot be used to find out which accounts exist. Accounts with MFA must also
    give a second-factor code on the confirm page (AUTH-03).
    """
    if request.method == "POST":
        post_data = _safe_post_data(request)
        if post_data is None:
            log_security_event(
                request,
                "input.invalid",
                {"form": "PasswordResetRequestForm", "fields": ["__all__"]},
                logging.WARNING,
            )
            return render(
                request,
                "kura/accounts/password_reset_request.html",
                {"form": PasswordResetRequestForm()},
                status=400,
            )
        form = PasswordResetRequestForm(post_data)
    else:
        form = PasswordResetRequestForm()

    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"].strip().lower()
        # G13: Always execute the exact same single outbox write during the HTTP request so
        # known and unknown email addresses cannot be distinguished via response timing or query count.
        OutgoingEmail.objects.create(
            event_key=f"password-reset-lookup:{secrets.token_hex(16)}",
            to_email=email,
            subject="Kura Password Reset Request",
            body="",
            status="pending_lookup",
        )
        log_security_event(
            request,
            "auth.password.reset_requested",
            {"queued": True, "reason": "pending_lookup"},
        )

        messages.success(
            request, "If an account exists with that email address, password reset instructions have been sent."
        )
        return redirect("kura:login")

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/accounts/password_reset_request.html",
        {"form": form},
        status=400 if request.method == "POST" else 200,
    )


@login_not_required
@never_cache
def password_reset_confirm_view(request, token):
    """Complete password reset using a token from the email.
    Who can use it: Public users with a valid token.
    Security: Validates SHA-256 hash, 30-min window, single-use, and revokes all user sessions.
    Accounts with MFA must also give a valid authenticator or recovery code, so
    the emailed link alone cannot take over the account (AUTH-03). A wrong code
    uses up the link, which stops guessing codes against one link.
    """
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    # Look up unused, unexpired reset token.
    reset_record = PasswordResetToken.objects.filter(
        token_hash=token_hash,
        used_at__isnull=True,
        expires_at__gt=timezone.now(),
    ).first()

    # Reject invalid or expired tokens.
    if not reset_record:
        # The URL contains a secret token, so log only the redacted request path.
        log_security_event(request, "auth.password.reset_invalid_token", {}, logging.WARNING)
        messages.error(request, "This password reset link is invalid or has expired.")
        return redirect("kura:password_reset_request")

    form = PasswordResetConfirmForm(reset_record.user, request.POST or None)

    # Do not consume the reset token if the chosen password is breached.
    if request.method == "POST" and form.is_valid():
        try:
            check_breached_password(form.cleaned_data["new_password"])
        except ValidationError as error:
            form.add_error("new_password", error)

    if request.method == "POST" and form.is_valid():
        new_password = form.cleaned_data["new_password"]

        # Lock the reset token row inside atomic() and re-verify unused + unexpired (P1).
        with transaction.atomic():
            reset_record = (
                PasswordResetToken.objects.select_for_update()
                .select_related("user")
                .filter(
                    id=reset_record.id,
                    used_at__isnull=True,
                    expires_at__gt=timezone.now(),
                )
                .first()
            )
            if not reset_record:
                log_security_event(request, "auth.password.reset_invalid_token", {}, logging.WARNING)
                messages.error(request, "This password reset link is invalid or has expired.")
                return redirect("kura:password_reset_request")

            user = reset_record.user

            # Second factor: required for accounts with MFA. A wrong code spends the link inside the locked transaction so concurrent guesses cannot race.
            if user.mfa_enabled:
                method_used = verify_second_factor(user, form.cleaned_data["code"].strip())
                if not method_used:
                    reset_record.used_at = timezone.now()
                    reset_record.save(update_fields=["used_at"])
                    log_security_event(request, "auth.password.reset_2fa_failed", {}, logging.WARNING)
                    messages.error(request, "Invalid security code. Please request a new reset link.")
                    return redirect("kura:password_reset_request")
                log_security_event(request, "auth.password.reset_2fa_ok", {"method": method_used})

            # Record the previous password hash and keep only the newest PASSWORD_HISTORY_COUNT rows (AUTH-06).
            if user.password:
                PasswordHistory.objects.create(user=user, password_hash=user.password)
                history_limit = get_security_policy()["password_history_count"]
                keep_ids = list(
                    PasswordHistory.objects.filter(user=user)
                    .order_by("-created_at", "-id")
                    .values_list("id", flat=True)[:history_limit]
                )
                PasswordHistory.objects.filter(user=user).exclude(id__in=keep_ids).delete()

            # Password policy and HIBP check run in PasswordResetConfirmForm.clean() before saving.
            user.set_password(new_password)  # nosemgrep: python.django.security.audit.unvalidated-password.unvalidated-password
            user.must_change_password = False
            user.password_changed_at = timezone.now()
            user.save()

            reset_record.used_at = timezone.now()
            reset_record.save(update_fields=["used_at"])

            sessions_revoked = UserSession.objects.filter(user=user, revoked_at__isnull=True).update(
                revoked_at=timezone.now()
            )

        # Record the account whose password changed and how many sessions were ended.
        log_security_event(
            request,
            "auth.password.reset_completed",
            {"user_id": user.id, "sessions_revoked": sessions_revoked},
        )

        queue_email(
            f"password-reset-complete:{user.id}:{secrets.token_hex(8)}",
            user.email,
            "Your Kura password was changed",
            "Hello,\n\nYour Kura password was changed. If this was not you, contact an administrator.\n\n"
            "This is an automatic message from Kura. Please do not reply.",
        )

        messages.success(request, "Your password has been reset. Please log in with your new password.")
        return redirect("kura:login")

    if request.method == "POST":
        log_invalid_form(request, form)

    context = {"form": form, "needs_code": reset_record.user.mfa_enabled}
    return render(
        request,
        "kura/accounts/password_reset_confirm.html",
        context,
        status=400 if request.method == "POST" else 200,
    )


@login_required
def mfa_setup_view(request):
    """Set up a TOTP authenticator app and generate recovery codes.
    Who can use it: Authenticated users.
    Security:
    - If MFA is already enabled, requires fresh step-up authentication within 300 seconds
      before decrypting or revealing the secret seed or allowing recovery code regeneration.
    - Uses local qrcode library (no external calls) and shows recovery codes once.
    - Only keyed hashes of the recovery codes are saved (hash_recovery_code).
    - The authenticator seed is encrypted by Vault before it is saved (User.mfa_secret);
      TOTPDevice.key is only a random placeholder. If Vault is unavailable, setup stops.
    """
    # Check for recent step-up reauthentication (within 300 seconds) if MFA is already active.
    if not has_fresh_second_factor(request):
        step_up_form = MFAVerifyForm(request.POST or None)
        if request.method == "POST" and step_up_form.is_valid():
            code = step_up_form.cleaned_data["code"].strip()
            method = verify_second_factor(request.user, code)
            if method:
                request.session["mfa_reauth_at"] = timezone.now().timestamp()
                log_security_event(request, "auth.mfa.reauth_ok", {"method": method})
                return redirect("kura:mfa_setup")
            else:
                log_security_event(request, "auth.mfa.reauth_failed", {}, level=logging.WARNING)
                messages.error(request, "Invalid security code. Please try again.")

        return render(
            request,
            "kura/accounts/mfa_setup.html",
            {
                "form": step_up_form,
                "needs_reauth": True,
            },
            status=400 if request.method == "POST" else 200,
        )

    form = MFAVerifyForm(request.POST or None)

    # Fetch or create the TOTP device.
    # It keeps django-otp's confirmed flag, throttling and replay state; its own "key" is a random placeholder.
    device, _ = TOTPDevice.objects.get_or_create(
        user=request.user,
        name="default",
        defaults={"confirmed": False},
    )

    try:
        # First visit: make a new 20-byte seed and save it encrypted by Vault.
        # The database only ever receives the ciphertext ("vault:v1:...").
        if not request.user.mfa_secret:
            request.user.mfa_secret = encrypt_mfa_secret(random_hex(20))
            request.user.save(update_fields=["mfa_secret"])

        # Decrypt the seed in memory only, to draw the QR code.
        seed_hex = decrypt_mfa_secret(request.user.mfa_secret)
    except ValidationError:
        # Vault is down or sealed: show the page with a warning instead of a QR code (the template shows it), and answer 503 "Service Unavailable".
        return render(request, "kura/accounts/mfa_setup.html", {"form": form, "qr_code_url": None}, status=503)

    # Build the standard "otpauth://" link that authenticator apps read from the QR code (Base32 seed, SHA1, 6 digits, 30-second period, issuer "Kura").
    secret_b32 = b32encode(bytes.fromhex(seed_hex)).decode("ascii")
    manual_key = " ".join(secret_b32[i : i + 4] for i in range(0, len(secret_b32), 4))
    otpauth_query = urllib.parse.urlencode(
        {
            "secret": secret_b32,
            "algorithm": "SHA1",
            "digits": device.digits,
            "period": device.step,
            "issuer": "Kura",
        }
    )
    otpauth_url = f"otpauth://totp/{urllib.parse.quote('Kura:' + request.user.email)}?{otpauth_query}"

    qr_img = qrcode.make(otpauth_url, image_factory=qrcode.image.svg.SvgPathImage)
    svg_data = qr_img.to_string().decode("utf-8")
    qr_code_data_uri = f"data:image/svg+xml;utf8,{urllib.parse.quote(svg_data)}"

    if request.method == "POST" and form.is_valid():
        code = form.cleaned_data["code"].strip()

        # Verify the user correctly entered the code from their authenticator app.
        if verify_totp_code(device, request.user, code):
            device.confirmed = True
            device.save()

            request.user.mfa_enabled = True
            request.user.save(update_fields=["mfa_enabled"])
            log_security_event(request, "auth.mfa.setup_completed", {})

            # Create or get static device for 10 single-use recovery codes.
            static_device, _ = StaticDevice.objects.get_or_create(
                user=request.user,
                name="recovery",
                defaults={"confirmed": True},
            )
            StaticToken.objects.filter(device=static_device).delete()

            # Generate 10 new random 8-character recovery codes.
            # The user sees the codes once; the database only gets their keyed hashes.
            recovery_codes = []
            for _ in range(10):
                token_val = secrets.token_hex(4).upper()
                StaticToken.objects.create(device=static_device, token=hash_recovery_code(token_val))
                recovery_codes.append(token_val)

            # Record regeneration without ever recording the recovery codes themselves.
            log_security_event(request, "auth.recovery_codes.regenerated", {})

            # Store recovery codes in session to display once on completion page.
            request.session["recovery_codes"] = recovery_codes
            return redirect("kura:mfa_setup_complete")
        else:
            messages.error(request, "Invalid security code. Please try again.")

    return render(
        request,
        "kura/accounts/mfa_setup.html",
        {
            "form": form,
            "qr_code_url": qr_code_data_uri,
            "manual_key": manual_key,
        },
        status=400 if request.method == "POST" else 200,
    )


@login_required
def mfa_setup_complete_view(request):
    """Show the 10 static recovery codes once after MFA setup.
    Who can use it: Authenticated users who just completed MFA setup.
    Security: Clears codes from session immediately after display.
    """
    recovery_codes = request.session.pop("recovery_codes", None)
    if not recovery_codes:
        return redirect("kura:home")

    return render(
        request,
        "kura/accounts/mfa_setup_complete.html",
        {"recovery_codes": recovery_codes},
    )


@login_required
@never_cache
def mfa_reset_view(request):
    """Let a signed-in user remove their own two-step verification and enrol again.
    Who can use it: Any authenticated user whose MFA is enabled, for their own account only.
    Security: Needs the current password (checked through authenticate, so django-axes
    counts wrong guesses) and a current authenticator or recovery code. On success every
    factor is deleted, the user's other sessions are revoked and a notice is emailed; the
    middleware then forces MFA setup. POST with CSRF, rate-limited by RateLimitMiddleware.
    Users who lost their device must ask an Admin (admin_user_mfa_reset_view).
    """
    if not request.user.mfa_enabled:
        return redirect("kura:mfa_setup")

    form = MFAResetForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = request.user
        password_ok = (
            authenticate(request, username=user.email, password=form.cleaned_data["password"]) is not None
        )
        # Check the code only after the password, so a wrong password never spends a recovery code.
        method = verify_second_factor(user, form.cleaned_data["code"].strip()) if password_ok else None
        if not method:
            log_security_event(request, "auth.mfa.reset_failed", {"mode": "self"}, level=logging.WARNING)
            messages.error(request, "Your password or security code was not correct.")
            return render(request, "kura/accounts/mfa_reset.html", {"form": form}, status=400)

        result = reset_user_mfa(user, keep_session_id=request.session.get("user_session_id"))
        request.session.pop("mfa_reauth_at", None)
        log_security_event(
            request,
            "auth.mfa.reset",
            {"mode": "self", "target_user_id": user.id, "method": method, **result},
            level=logging.WARNING,
        )
        queue_email(
            f"mfa-reset-notice:{user.id}:{secrets.token_hex(8)}",
            user.email,
            "Your Kura two-step verification was reset",
            "Hello,\n\nYou reset two-step verification on your Kura account and must set it up again.\n"
            "If this was not you, contact an administrator now.\n\n"
            "This is an automatic message from Kura. Please do not reply.",
        )
        messages.success(request, "Two-step verification was reset. Set it up again now.")
        return redirect("kura:mfa_setup")

    if request.method == "POST":
        log_invalid_form(request, form)
    return render(
        request,
        "kura/accounts/mfa_reset.html",
        {"form": form},
        status=400 if request.method == "POST" else 200,
    )


@login_required
@never_cache
def admin_user_mfa_reset_view(request, user_id):
    """Let an Admin reset another user's two-step verification after a lost device.
    Who can use it: System administrators, for any account except their own.
    Security: Admin role, the Admin's own current password, a fresh second factor of
    the Admin (step-up) and a written reason are all required. The reset deletes the
    user's factors and recovery codes, revokes their sessions and passkeys, replaces
    their password with a random one and emails them a single-use link to choose a new
    one. The Admin never sees a code, seed or link. An Admin cannot reset themselves, so
    resetting another Admin needs a second Admin. Rate-limited and written to the
    security log with actor, target, reason and IP.
    """
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    target_user = get_object_or_404(User, id=user_id)
    if target_user.id == request.user.id:
        log_security_event(request, "admin.mfa.reset_denied", {"reason": "self"}, level=logging.WARNING)
        messages.error(request, "You cannot reset your own two-step verification here. Ask another administrator.")
        return redirect("kura:admin_users")

    # The Admin's own MFA must be enabled and freshly confirmed before this runs.
    reauth_url = reverse("kura:admin_user_mfa_reset", kwargs={"user_id": target_user.id})
    form = AdminMFAResetForm(request.POST or None)
    if request.method == "POST":
        if not request.user.mfa_enabled or not has_fresh_second_factor(request):
            return redirect_to_reauth(request, reauth_url)
        if form.is_valid():
            password_ok = (
                authenticate(request, username=request.user.email, password=form.cleaned_data["password"])
                is not None
            )
            if not password_ok:
                log_security_event(
                    request,
                    "admin.mfa.reset_failed",
                    {"target_user_id": target_user.id, "reason": "password"},
                    level=logging.WARNING,
                )
                form.add_error("password", "Your password is not correct.")
            else:
                reason = " ".join(form.cleaned_data["reason"].split())[:300]
                with transaction.atomic():
                    result = reset_user_mfa(target_user)
                    # The old password stops working, so only the person who owns the mailbox can sign in again.
                    target_user.set_password(secrets.token_urlsafe(32))  # nosemgrep: python.django.security.audit.unvalidated-password.unvalidated-password
                    target_user.must_change_password = True
                    target_user.save(update_fields=["password", "must_change_password"])
                    PasswordResetToken.objects.filter(user=target_user, used_at__isnull=True).update(
                        used_at=timezone.now()
                    )
                queue_account_activation_email(
                    target_user,
                    "Your Kura two-step verification was reset",
                    "An administrator reset two-step verification on your Kura account. "
                    "Your old password no longer works.",
                )
                log_security_event(
                    request,
                    "admin.mfa.reset",
                    {"target_user_id": target_user.id, "reason": reason, **result},
                    level=logging.WARNING,
                )
                messages.success(
                    request,
                    f"Two-step verification was reset for {target_user.email}. They were emailed a link to choose a new password and set it up again.",
                )
                return redirect("kura:admin_users")
        else:
            log_invalid_form(request, form)

    return render(
        request,
        "kura/accounts/admin_user_mfa_reset.html",
        {"form": form, "target_user": target_user},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def user_sessions_view(request):
    """Show the logged-in user their active sessions so they can review and end them.
    Who can use it: Any authenticated user.
    Security: Queries are strictly scoped to request.user (ACL-02). Never exposes
    session_token_hash; shows only device, IP address, start time and expiry.
    """
    # Only GET is allowed on the list view; revocations use the dedicated POST view.
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])

    # Scope active sessions to the logged-in user only (ACL-02).
    now = timezone.now()
    sessions = UserSession.objects.filter(
        user=request.user,
        revoked_at__isnull=True,
        expires_at__gt=now,
    ).order_by("-created_at")

    return render(
        request,
        "kura/accounts/user_sessions.html",
        {
            "sessions": sessions,
            "current_session_id": request.session.get("user_session_id", ""),
        },
    )


@login_required
def user_session_revoke_view(request, session_id):
    """Revoke one of the logged-in user's own sessions.
    Who can use it: Any authenticated user, for their own sessions only.
    Security: POST only with CSRF protection. Uses get_object_or_404 filtered by
    user=request.user so another user's session ID returns 404 (IDOR guard, ACL-02).
    """
    # Changing session state must use POST with CSRF protection.
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # IDOR guard: only an unrevoked session belonging to request.user can be loaded.
    user_session = get_object_or_404(
        UserSession,
        id=session_id,
        user=request.user,
        revoked_at__isnull=True,
    )

    # Mark the session revoked and record the self-revocation in the security log.
    user_session.revoked_at = timezone.now()
    user_session.save(update_fields=["revoked_at"])
    log_security_event(
        request,
        "auth.session.revoked",
        {"session_id": str(user_session.id), "by": "self"},
    )

    # If the user ended their current browser session, log out immediately.
    if str(user_session.id) == request.session.get("user_session_id", ""):
        logout(request)
        messages.success(request, "Your current session has been ended.")
        return redirect("kura:login")

    messages.success(request, "Session ended.")
    return redirect("kura:user_sessions")


@login_not_required
def privacy_notice_view(request):
    """Show Kura's GDPR / PDPL / FERPA privacy notice and data-subject rights summary.
    Who can use it: Anyone (publicly accessible without signing in).
    Security: Read-only GET page; contains no user-specific or sensitive data.
    """
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])
    return render(request, "kura/accounts/privacy_notice.html")


@login_required
def privacy_dashboard_view(request):
    """Show the signed-in user's personal data summary and GDPR self-service controls.
    Who can use it: Any authenticated user, for their own account only.
    Security: Strictly scoped to request.user; shows no secrets or unreleased grades.
    """
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])
    user = request.user
    erasure_form = PrivacyErasureForm()
    counts = {
        "sessions": UserSession.objects.filter(user=user).count(),
        "enrollments": Enrollment.objects.filter(student=user).count(),
        "released_grades": (
            Grade.objects.filter(student=user, status=GradeStatus.RELEASED).count()
            if can_access_learning_records(user)
            else 0
        ),
        "attempts": (
            AssessmentAttempt.objects.filter(student=user).count() if can_access_learning_records(user) else 0
        ),
        "attendance": AttendanceRecord.objects.filter(student=user).count(),
    }
    return render(
        request,
        "kura/accounts/privacy_dashboard.html",
        {"erasure_form": erasure_form, "counts": counts},
    )


@login_required
def privacy_export_view(request):
    """Export the signed-in user's own personal and released academic data as JSON.
    Who can use it: Any authenticated user (own data only).
    Security: Strictly scoped to request.user; excludes password hashes, MFA secrets,
    session token hashes, and unreleased draft/finalized grades.
    """
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])

    user = request.user
    student_profile = StudentProfile.objects.filter(user=user).select_related("department").first()
    staff_profile = StaffProfile.objects.filter(user=user).select_related("department").first()

    payload = {
        "exported_at": timezone.now().isoformat(),
        "account": {
            "id": str(user.id),
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "mfa_enabled": user.mfa_enabled,
            "is_processing_restricted": user.is_processing_restricted,
            "erasure_requested_at": user.erasure_requested_at.isoformat() if user.erasure_requested_at else None,
            "created_at": user.created_at.isoformat(),
            "roles": list(UserRole.objects.filter(user=user).values_list("role__name", flat=True)),
        },
        "student_profile": (
            {
                "department": student_profile.department.code,
                "current_level": student_profile.current_level,
                "matriculation_year": student_profile.matriculation_year,
            }
            if student_profile
            else None
        ),
        "staff_profile": (
            {
                "department": staff_profile.department.code if staff_profile.department else None,
                "staff_title": staff_profile.staff_title,
                "office_location": staff_profile.office_location,
            }
            if staff_profile
            else None
        ),
        "enrollments": [
            {
                "course_code": enr.course.code,
                "course_title": enr.course.title,
                "status": enr.status,
                "enrolled_at": enr.enrolled_at.isoformat(),
            }
            for enr in Enrollment.objects.filter(student=user).select_related("course")
        ],
        "attendance_records": [
            {
                "course_code": rec.session.course.code,
                "session_title": rec.session.title,
                "status": rec.status,
                "method": rec.method,
                "verified_at": rec.verified_at.isoformat(),
            }
            for rec in AttendanceRecord.objects.filter(student=user).select_related("session__course")
        ],
        "sessions": [
            {
                "id": str(sess.id),
                "ip_address": sess.ip_address,
                "user_agent": sess.user_agent,
                "created_at": sess.created_at.isoformat(),
                "expires_at": sess.expires_at.isoformat(),
                "revoked_at": sess.revoked_at.isoformat() if sess.revoked_at else None,
            }
            for sess in UserSession.objects.filter(user=user).order_by("-created_at")
        ],
    }

    if can_access_learning_records(user):
        payload["released_grades"] = [
            {
                "assessment": g.assessment.title,
                "score": str(g.score),
                "feedback": g.feedback,
                "released_at": g.released_at.isoformat() if g.released_at else None,
            }
            for g in Grade.objects.filter(student=user, status=GradeStatus.RELEASED).select_related("assessment")
        ]
        payload["released_course_results"] = [
            {
                "course_code": r.course.code,
                "final_score": str(r.final_score),
                "released_at": r.released_at.isoformat() if r.released_at else None,
            }
            for r in CourseResult.objects.filter(student=user, status=GradeStatus.RELEASED).select_related("course")
        ]
        payload["assessment_attempts"] = [
            {
                "assessment": att.assessment.title,
                "attempt_no": att.attempt_no,
                "status": att.status,
                "started_at": att.started_at.isoformat(),
                "submitted_at": att.submitted_at.isoformat() if att.submitted_at else None,
                "submission_hash": att.submission_hash,
            }
            for att in AssessmentAttempt.objects.filter(student=user).select_related("assessment")
        ]

    log_security_event(request, "privacy.data_exported", {})
    response = HttpResponse(json.dumps(payload, indent=2), content_type="application/json")
    response["Content-Disposition"] = 'attachment; filename="kura-my-data.json"'
    response["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response["X-Content-Type-Options"] = "nosniff"
    return response


@login_required
def privacy_restrict_view(request):
    """Toggle the GDPR Art. 18 processing restriction flag on the signed-in user.
    Who can use it: Any authenticated user, for their own account only.
    Security: POST only with CSRF protection; logs privacy.restriction_updated.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])
    user = request.user
    user.is_processing_restricted = not user.is_processing_restricted
    user.save(update_fields=["is_processing_restricted"])
    log_security_event(
        request,
        "privacy.restriction_updated",
        {"restricted": user.is_processing_restricted},
    )
    if user.is_processing_restricted:
        messages.success(request, "Optional processing (such as reminder emails) is now restricted for your account.")
    else:
        messages.success(request, "Processing restriction lifted for your account.")
    return redirect("kura:privacy_dashboard")


@login_required
def privacy_erasure_view(request):
    """Process a GDPR Art. 17 erasure request with academic and legal retention exceptions.
    Who can use it: Any authenticated user, for their own account only.
    Security: POST only with CSRF and explicit confirmation; clears non-exempt auxiliary
    session/reset/directory metadata while retaining academic records and audit trails.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    form = PrivacyErasureForm(request.POST)
    if not form.is_valid():
        log_invalid_form(request, form)
        messages.error(request, "Confirm the erasure notice before submitting your request.")
        return redirect("kura:privacy_dashboard")

    user = request.user
    now = timezone.now()
    current_session_id = request.session.get("user_session_id")
    with transaction.atomic():
        # Clear optional non-exempt metadata: other session history, pending reset tokens, optional office room.
        other_sessions = UserSession.objects.filter(user=user)
        if current_session_id:
            other_sessions = other_sessions.exclude(id=current_session_id)
        other_sessions.update(ip_address=None, user_agent="", revoked_at=now)
        PasswordResetToken.objects.filter(user=user, used_at__isnull=True).delete()
        StaffProfile.objects.filter(user=user).update(office_location="")

        user.is_processing_restricted = True
        user.erasure_requested_at = now
        user.save(update_fields=["is_processing_restricted", "erasure_requested_at"])

    has_academic_records = (
        Enrollment.objects.filter(student=user).exists()
        or AttendanceRecord.objects.filter(student=user).exists()
        or (
            can_access_learning_records(user)
            and (
                Grade.objects.filter(student=user).exists()
                or AssessmentAttempt.objects.filter(student=user).exists()
                or CourseResult.objects.filter(student=user).exists()
            )
        )
    )
    log_security_event(
        request,
        "privacy.erasure_requested",
        {"retained_academic_records": has_academic_records},
        logging.WARNING,
    )
    messages.success(
        request,
        "Erasure request recorded: auxiliary session metadata and optional details were cleared, and optional processing is restricted. Academic, grading, and audit records remain retained under institutional and statutory obligations.",
    )
    return redirect("kura:privacy_dashboard")


@login_required
def quarantine_list_view(request):
    """List uploads that ClamAV rejected and quarantined, newest first.
    Who can use it: Admins only.
    Security: checks the Admin role first; shows only details (who, when, file
    name, size, SHA-256, detection), never the file itself. There is no download.
    """
    # Only Admins may see quarantined uploads.
    if not can_manage_quarantine(request.user):
        raise PermissionDenied

    # Load quarantined records newest first without loading infected file bytes.
    quarantined_qs = QuarantinedFile.objects.select_related("uploaded_by").defer("content").order_by("-created_at")
    page_obj, pagination_query = paginate_queryset(request, quarantined_qs, per_page=25)
    return render(
        request,
        "kura/accounts/quarantine_list.html",
        {
            "quarantined_files": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
        },
    )


@login_required
def quarantine_delete_view(request, quarantined_file_id):
    """Permanently deletes one quarantined upload after an Admin has looked at it.
    Who can use it: Admins only.
    Security: POST only with CSRF token, Admin role check, explicit confirmation
    checkbox (DeleteConfirmationForm), and the deletion is written to the security log.
    """
    # Deleting changes data, so only POST is allowed.
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Only Admins may delete quarantined uploads.
    if not can_manage_quarantine(request.user):
        raise PermissionDenied

    # Load the record without its bytes, or show a 404 page.
    quarantined_file = get_object_or_404(QuarantinedFile.objects.defer("content"), id=quarantined_file_id)

    # The Admin must tick the confirmation box.
    form = DeleteConfirmationForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Tick the box to confirm the deletion.")
        return redirect("kura:quarantine_list")

    # Delete it and record who deleted which file (by hash) in the security log.
    sha256_hash = quarantined_file.sha256_hash
    quarantined_file.delete()
    log_security_event(request, "quarantine.deleted", {"sha256": sha256_hash})

    messages.success(request, "Quarantined file deleted.")
    return redirect("kura:quarantine_list")


@login_required
def admin_sessions_view(request):
    """List and filter session records across the university.
    Who can use it: Administrators only.
    Security: Validates filters with a Django form and never displays session tokens.
    """
    # Check the role before loading any other user's session records.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    # Reject invalid filters rather than accidentally showing an unfiltered list.
    form = AdminSessionFilterForm(request.GET or None)
    sessions = UserSession.objects.select_related("user").order_by("-created_at")
    selected_user = None
    if form.is_bound and not form.is_valid():
        sessions = sessions.none()
    else:
        filters = {}
        if form.is_bound:
            filters = form.cleaned_data
        search = filters.get("q", "")
        if search:
            sessions = sessions.annotate(
                full_name=Concat("user__first_name", Value(" "), "user__last_name"),
            ).filter(Q(user__email__icontains=search) | Q(full_name__icontains=search))
            selected_user = User.objects.filter(email__iexact=search).first()
        if filters.get("role"):
            sessions = sessions.filter(user__user_roles__role__name=filters["role"]).distinct()
        if filters.get("ip"):
            sessions = sessions.filter(ip_address__istartswith=filters["ip"])
        state = filters.get("state") or "active"
        if state == "active":
            sessions = sessions.filter(revoked_at__isnull=True, expires_at__gt=timezone.now())
        elif state == "revoked":
            sessions = sessions.filter(revoked_at__isnull=False)
        else:
            sessions = sessions.filter(revoked_at__isnull=True, expires_at__lte=timezone.now())

    # The page marks the current device and offers bulk revoke only for an exact email search.
    page_obj, pagination_query = paginate_queryset(request, sessions, per_page=25)
    return render(
        request,
        "kura/accounts/admin_sessions.html",
        {
            "form": form,
            "sessions": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "selected_user": selected_user,
            "current_session_id": request.session.get("user_session_id"),
        },
    )


@login_required
def admin_sessions_revoke_view(request):
    """Ends one session or all active sessions belonging to a selected user.
    Who can use it: Administrators only.
    Security: Requires POST, CSRF, validated identifiers, and logs every revoked session.
    """
    # Only administrators may end sessions, and only POST can change them.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Require a valid action and the corresponding session or user identifier.
    form = AdminSessionRevokeForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Could not end the selected session.")
        return redirect("kura:admin_sessions")
    action = form.cleaned_data["action"]
    if action == "one" and form.cleaned_data["session_id"]:
        target = get_object_or_404(UserSession, id=form.cleaned_data["session_id"])
        target_user_id = target.user_id
        sessions = UserSession.objects.filter(id=target.id)
    elif action == "all" and form.cleaned_data["user_id"]:
        target_user = get_object_or_404(User, id=form.cleaned_data["user_id"])
        target_user_id = target_user.id
        sessions = UserSession.objects.filter(user=target_user)
    else:
        messages.error(request, "Could not end the selected session.")
        return redirect("kura:admin_sessions")

    # Mark each active session revoked and count the rows changed by this action.
    revoked_count = 0
    for session in sessions.filter(revoked_at__isnull=True, expires_at__gt=timezone.now()):
        changed = UserSession.objects.filter(
            id=session.id,
            revoked_at__isnull=True,
            expires_at__gt=timezone.now(),
        ).update(revoked_at=timezone.now())
        revoked_count += changed
    if revoked_count:
        # One event summarizes the action while keeping the affected user explicit.
        log_security_event(
            request,
            "session.revoked",
            {"target_user_id": target_user_id, "count": revoked_count, "by": "admin"},
        )
    messages.success(request, "Selected sessions ended.")
    return redirect("kura:admin_sessions")


# Admin features (staff & roles)


@login_required
def staff_list_view(request):
    """Show the list of staff accounts for administrative management.
    Who can use it: System administrators.
    Security: Strictly restricted to users holding the Admin role.
    """
    # Verify the current user is an administrator.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    staff_members = StaffProfile.objects.select_related("user", "department").order_by("-created_at")
    # Apply only validated filters to the administrator's staff list.
    filter_form = AdminStaffFilterForm(request.GET or None)
    if filter_form.is_valid():
        search = filter_form.cleaned_data["q"]
        if search:
            staff_members = staff_members.filter(
                Q(user__first_name__icontains=search)
                | Q(user__last_name__icontains=search)
                | Q(user__email__icontains=search)
            )
        if filter_form.cleaned_data["role"]:
            staff_members = staff_members.filter(user__user_roles__role__name=filter_form.cleaned_data["role"])
        if filter_form.cleaned_data["department"]:
            staff_members = staff_members.filter(department=filter_form.cleaned_data["department"])
        status = filter_form.cleaned_data["status"]
        now = timezone.now()
        if status == "deactivated":
            staff_members = staff_members.filter(user__is_active=False)
        elif status == "locked":
            staff_members = staff_members.filter(user__is_active=True, user__locked_until__gt=now)
        elif status == "active":
            staff_members = staff_members.filter(user__is_active=True).filter(
                Q(user__locked_until__isnull=True) | Q(user__locked_until__lte=now)
            )
        staff_members = staff_members.distinct()

    # Build a simple lookup so each staff row can show departments this user heads.
    head_department_names = {}
    for department in Department.objects.filter(head_user__isnull=False).order_by("name"):
        if department.head_user_id not in head_department_names:
            head_department_names[department.head_user_id] = []
        head_department_names[department.head_user_id].append(department.name)

    page_obj, pagination_query = paginate_queryset(request, staff_members, per_page=25)
    page_staff = list(page_obj.object_list)
    # Attach each user's managed department names to their staff profile for display.
    for staff_member in page_staff:
        staff_member.head_department_names = head_department_names.get(staff_member.user_id, [])

    return render(
        request,
        "kura/accounts/staff_list.html",
        {
            "staff_members": page_staff,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "now": timezone.now(),
            "filter_form": filter_form,
        },
    )


@login_required
def admin_users_view(request):
    """Show all user accounts (staff and students) for administrative lock/deactivation/role management.
    Who can use it: System administrators only.
    Security: Restricted to Admin role; exposes account status and roles only, never grades or academic content.
    """
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    users = User.objects.prefetch_related("user_roles__role").order_by("-created_at")
    filter_form = AdminUserFilterForm(request.GET or None)
    now = timezone.now()
    if filter_form.is_valid():
        search = filter_form.cleaned_data["q"]
        if search:
            users = users.filter(
                Q(first_name__icontains=search) | Q(last_name__icontains=search) | Q(email__icontains=search)
            )
        if filter_form.cleaned_data["role"]:
            users = users.filter(user_roles__role__name=filter_form.cleaned_data["role"])
        status = filter_form.cleaned_data["status"]
        if status == "deactivated":
            users = users.filter(is_active=False)
        elif status == "locked":
            users = users.filter(is_active=True, locked_until__gt=now)
        elif status == "active":
            users = users.filter(is_active=True).filter(Q(locked_until__isnull=True) | Q(locked_until__lte=now))
        users = users.distinct()

    page_obj, pagination_query = paginate_queryset(request, users, per_page=25)
    return render(
        request,
        "kura/accounts/admin_users.html",
        {
            "accounts": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "filter_form": filter_form,
            "now": now,
        },
    )


@login_required
def staff_create_view(request):
    """Create a new staff account and profile, then email the user a set-password link.
    Who can use it: System administrators.
    Security: Restricted to Admin role. The Admin never sees a password: the account
    starts with a random one nobody knows, and the user sets their own through a
    single-use emailed link, then enrols their own MFA at first sign-in.
    """
    # Check administrator permission.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    form = StaffCreateForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"].strip().lower()
        first_name = form.cleaned_data["first_name"].strip()
        last_name = form.cleaned_data["last_name"].strip()
        department = form.cleaned_data["department"]
        staff_title = form.cleaned_data["staff_title"].strip()
        room = form.cleaned_data["room"]
        office_location = str(room) if room else ""

        with transaction.atomic():
            # Create user account requiring password rotation on first login.
            new_user = User.objects.create_user(
                email=email,
                # Leave the initial password unusable until the user sets one via the emailed link.
                password=None,
                first_name=first_name,
                last_name=last_name,
                must_change_password=True,
                mfa_enabled=False,
            )

            StaffProfile.objects.create(
                user=new_user,
                department=department,
                staff_title=staff_title,
                office_location=office_location,
            )

            # The title list holds the five staff role names, so the chosen title is also the account's first system role.
            # Without it the new account could not open any staff page until an Admin assigned a role by hand.
            staff_role = Role.objects.get(name=staff_title)
            UserRole.objects.create(user=new_user, role=staff_role, assigned_by=request.user)

        # Record only the new account ID and role names, never its temporary password.
        role_names = list(UserRole.objects.filter(user=new_user).values_list("role__name", flat=True))
        log_security_event(request, "admin.user.created", {"target_user_id": new_user.id, "roles": role_names})

        # The new user gets a single-use set-password link by email, so the Admin never learns a credential.
        queue_account_activation_email(
            new_user,
            "Set up your Kura account",
            "An administrator created a Kura staff account for you.",
        )
        messages.success(request, f"Staff account created for {email}. A set-password link was emailed to them.")
        return redirect("kura:staff_list")

    # Log the rejected fields without the typed email, name or title (LOG-03).
    if request.method == "POST":
        log_invalid_form(request, form)

    rooms = list(Room.objects.order_by("building__name", "name").values("id", "building_id", "name"))
    return render(
        request,
        "kura/accounts/staff_create.html",
        {"form": form, "office_rooms": rooms},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def security_policy_view(request):
    """Let Administrators review and update SecurityPolicy rules.
    Who can use it: Admins only.
    Security: Enforces Admin role, safe bounded form validation, CSRF protection,
    and a fresh second factor (step-up MFA) before saving changes; logs
    admin.security_policy.changed with old and new numeric bounds (no secrets).
    """
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    current = get_security_policy()
    policy_instance = SecurityPolicy.objects.filter(pk=1).first() or SecurityPolicy(id=1, **current)

    if request.method == "POST":
        if not has_fresh_second_factor(request):
            return redirect_to_reauth(request, reverse("kura:security_policy"))

        form = SecurityPolicyForm(request.POST, instance=policy_instance)
        if form.is_valid():
            old_values = dict(current)
            with transaction.atomic():
                saved_policy = form.save(commit=False)
                saved_policy.id = 1
                saved_policy.updated_by = request.user
                saved_policy.save()
            changes = {}
            for field in form.fields:
                new_val = getattr(saved_policy, field)
                if old_values.get(field) != new_val:
                    changes[field] = {"old": old_values.get(field), "new": new_val}
            if changes:
                log_security_event(
                    request,
                    "admin.security_policy.changed",
                    {"changes": changes},
                    logging.WARNING,
                )
            messages.success(request, "Security policy updated.")
            return redirect("kura:security_policy")
        log_invalid_form(request, form)
    else:
        form = SecurityPolicyForm(instance=policy_instance)

    policies = [
        ("Passwords", "Minimum length", f"{current['min_password_length']} characters"),
        ("Passwords", "Checked against known data breaches", "Yes (HaveIBeenPwned)"),
        ("Passwords", "Recent passwords that cannot be reused", current["password_history_count"]),
        ("Passwords", "Hashing algorithm", "Argon2id"),
        ("Sign-in", "Failed attempts before a temporary lockout", current["axes_failure_limit"]),
        ("Sign-in", "Temporary lockout length", f"{current['axes_cooloff_hours']} hour(s)"),
        ("Sign-in", "Second factor", "Required for every account (authenticator app)"),
        ("Sign-in", "Fresh second factor for sensitive actions", f"{FRESH_SECOND_FACTOR_SECONDS // 60} minutes"),
        ("Sessions", "Idle timeout", f"{current['session_idle_minutes']} minutes"),
        ("Sessions", "Absolute limit", f"{current['session_absolute_hours']} hours"),
        ("Sessions", "Ends when the browser closes", "Yes" if settings.SESSION_EXPIRE_AT_BROWSER_CLOSE else "No"),
        ("Uploads", "Maximum file size", f"{MAX_UPLOAD_BYTES // (1024 * 1024)} MiB"),
        ("Uploads", "Allowed file types", f"{len(ALLOWED_UPLOAD_MIME_TYPES)} types, checked by content"),
        ("Uploads", "Virus scan required", "Yes" if settings.CLAMAV_REQUIRED else "No (development only)"),
    ]
    return render(
        request,
        "kura/accounts/security_policy.html",
        {"policies": policies, "form": form},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def staff_settings_view(request):
    """Manage departments (including appointing heads), buildings, and rooms. Admin only (M11)."""
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    # Bind only the submitted form so unrelated forms remain usable.
    kind = request.POST.get("kind") if request.method == "POST" else None
    department_form = DepartmentForm(request.POST if kind == "department" else None)
    department_head_form = DepartmentHeadAssignForm(request.POST if kind == "department_head" else None)
    building_form = BuildingForm(request.POST if kind == "building" else None)
    room_form = RoomForm(request.POST if kind == "room" else None)
    forms = {
        "department": department_form,
        "department_head": department_head_form,
        "building": building_form,
        "room": room_form,
    }
    if request.method == "POST" and kind in forms:
        submitted_form = forms[kind]
        if submitted_form.is_valid():
            if kind == "department_head":
                department = submitted_form.cleaned_data["department"]
                head_user = submitted_form.cleaned_data["head_user"]
                with transaction.atomic():
                    department.head_user = head_user
                    department.save(update_fields=["head_user"])
                log_security_event(
                    request,
                    "admin.department_head.assigned",
                    {
                        "department_id": department.id,
                        "target_user_id": str(head_user.id) if head_user else None,
                    },
                )
            else:
                saved_record = submitted_form.save()
                # kind is one of the fixed keys in the forms dict, never a raw POST value (LOG-02).
                log_security_event(request, f"admin.{kind}.saved", {"id": str(saved_record.pk)})
            messages.success(request, "Saved successfully.")
            return redirect("kura:staff_settings")
        # Log which fields failed, never the submitted names or codes (LOG-03).
        log_invalid_form(request, submitted_form)
    return render(request, "kura/accounts/staff_settings.html", {
        "department_form": department_form,
        "department_head_form": department_head_form,
        "building_form": building_form,
        "room_form": room_form,
        "departments": Department.objects.select_related("head_user").order_by("name"),
        "buildings": Building.objects.order_by("name"),
        "rooms": Room.objects.select_related("building").order_by("building__name", "name"),
    }, status=400 if request.method == "POST" else 200)


def safe_admin_return_url(request):
    """Return a validated in-site redirect target for admin account actions."""
    next_url = request.POST.get("next") or request.GET.get("next") or ""
    if next_url and url_has_allowed_host_and_scheme(
        next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return next_url
    return reverse("kura:staff_list")


@login_required
def user_deactivate_view(request, user_id):
    """Deactivates a user account and immediately revokes all active sessions.
    Who can use it: System administrators.
    Security: Admin only; POST only; fresh second factor (ACL-05); administrators
    cannot deactivate themselves.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Check administrator permission.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    return_url = safe_admin_return_url(request)

    # ACL-05: deactivating an account needs a fresh second factor.
    if not has_fresh_second_factor(request):
        return redirect_to_reauth(request, return_url)

    # Prevent administrators from deactivating their own account.
    if str(request.user.id) == str(user_id):
        messages.error(request, "You cannot deactivate your own account.")
        return redirect(return_url)

    target_user = get_object_or_404(User, id=user_id)

    # Deactivate the account and revoke its sessions together so they cannot get out of sync.
    with transaction.atomic():
        target_user.is_active = False
        target_user.deactivated_at = timezone.now()
        target_user.save(update_fields=["is_active", "deactivated_at"])
        ended_session_count = UserSession.objects.filter(
            user=target_user,
            revoked_at__isnull=True,
        ).update(revoked_at=timezone.now())

    # Record the account change and how many sessions were invalidated.
    log_security_event(
        request,
        "admin.user.deactivated",
        {"target_user_id": target_user.id},
        logging.WARNING,
    )

    # Tell the administrator how many sessions were ended by the deactivation.
    if ended_session_count == 1:
        session_label = "session"
    else:
        session_label = "sessions"
    messages.success(request, f"Account deactivated, {ended_session_count} {session_label} ended.")
    return redirect(return_url)


@login_required
def user_lock_toggle_view(request, user_id):
    """Toggle administrative lockout for a user account.
    Who can use it: System administrators.
    Security: Admin only; POST only; administrators cannot lock themselves.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Check administrator permission.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    return_url = safe_admin_return_url(request)

    # ACL-05: locking or unlocking an account requires a fresh second factor.
    if not has_fresh_second_factor(request):
        return redirect_to_reauth(request, return_url)

    # Prevent administrators from locking their own account.
    if str(request.user.id) == str(user_id):
        messages.error(request, "You cannot lock your own account.")
        return redirect(return_url)

    target_user = get_object_or_404(User, id=user_id)

    # If currently locked, unlock it; otherwise set a 24-hour lockout.
    if target_user.locked_until and target_user.locked_until > timezone.now():
        target_user.locked_until = None
        event_name = "admin.user.unlocked"
        messages.success(request, "Account unlocked.")
    else:
        target_user.locked_until = timezone.now() + timezone.timedelta(days=1)
        event_name = "admin.user.locked"
        lock_time = timezone.localtime(target_user.locked_until).strftime("%d %b, %H:%M")
        messages.success(request, f"Account locked until {lock_time}.")

    target_user.save()
    # Record the account ID but never the lock timestamp or account email.
    log_security_event(request, event_name, {"target_user_id": target_user.id}, logging.WARNING)
    return redirect(return_url)


@login_required
def user_roles_view(request, user_id):
    """Manage assigned system roles for a user.
    Who can use it: System administrators.
    Security: Admin only; fresh second factor before any change (ACL-05); validates
    the action and role through a Django form, and enforces strict separation of
    duty between Admin and grading roles.
    """
    # Check administrator permission.
    if not has_role(request.user, "Admin"):
        raise PermissionDenied

    target_user = get_object_or_404(User, id=user_id)

    if request.method == "POST":
        # ACL-05: changing someone's roles needs a fresh second factor.
        if not has_fresh_second_factor(request):
            return redirect_to_reauth(request, reverse("kura:user_roles", kwargs={"user_id": target_user.id}))

        # Validate the action and role ID before touching any role records.
        form = UserRoleChangeForm(request.POST)
        if not form.is_valid():
            # Log the rejected fields, never the submitted action or role ID (LOG-03).
            log_invalid_form(request, form)
            messages.error(request, "Choose a valid role and action.")
            return redirect("kura:user_roles", user_id=target_user.id)

        action = form.cleaned_data["action"]
        target_role = form.cleaned_data["role_id"]

        existing_roles = list(UserRole.objects.filter(user=target_user).values_list("role__name", flat=True))
        added_roles = []
        removed_roles = []

        if action == "assign":
            # Separation of duty: Admin cannot be combined with academic, grading, student or Registrar roles (W9).
            admin_incompatible_roles = ("Instructor", "Teaching assistant", "Department head", "Student", "Registrar")
            if target_role.name == "Admin" and any(r in admin_incompatible_roles for r in existing_roles):
                messages.error(
                    request,
                    "Separation of duty: Administrators cannot hold academic, grading, student, or registrar roles.",
                )
                return redirect("kura:user_roles", user_id=target_user.id)

            if target_role.name in admin_incompatible_roles and "Admin" in existing_roles:
                messages.error(
                    request,
                    "Separation of duty: Administrators cannot hold academic, grading, student, or registrar roles.",
                )
                return redirect("kura:user_roles", user_id=target_user.id)

            _, created = UserRole.objects.get_or_create(
                user=target_user,
                role=target_role,
                defaults={"assigned_by": request.user},
            )
            if created:
                added_roles.append(target_role.name)
            messages.success(request, f"Assigned role {target_role.name} to {target_user.email}.")

        elif action == "remove":
            if target_user.id == request.user.id and target_role.name == "Admin":
                messages.error(request, "You cannot remove the Admin role from yourself.")
                return redirect("kura:user_roles", user_id=target_user.id)
            deleted_count, _ = UserRole.objects.filter(user=target_user, role=target_role).delete()
            if deleted_count:
                removed_roles.append(target_role.name)
            messages.success(request, f"Removed role {target_role.name} from {target_user.email}.")

        if added_roles or removed_roles:
            # Force re-authentication with a fresh session ID whenever roles change (M6).
            revoked_count = UserSession.objects.filter(user=target_user, revoked_at__isnull=True).update(
                revoked_at=timezone.now()
            )
            if revoked_count:
                log_security_event(
                    request,
                    "session.revoked",
                    {"target_user_id": target_user.id, "count": revoked_count, "by": "role_change"},
                    logging.WARNING,
                )
            log_security_event(
                request,
                "admin.role.changed",
                {"target_user_id": target_user.id, "added": added_roles, "removed": removed_roles},
                logging.WARNING,
            )
        return redirect("kura:user_roles", user_id=target_user.id)

    assigned_roles = UserRole.objects.filter(user=target_user).select_related("role", "assigned_by")
    assigned_ids = [ur.role_id for ur in assigned_roles]
    available_roles = Role.objects.exclude(id__in=assigned_ids)

    return render(
        request,
        "kura/accounts/user_roles.html",
        {
            "target_user": target_user,
            "assigned_roles": assigned_roles,
            "available_roles": available_roles,
        },
    )


# Registrar features (students & enrollment)


@login_required
def student_create_view(request):
    """Create a new student account and profile, then email the student a set-password link.
    Who can use it: Academic registrar.
    Security: Restricted to Registrar role; assigns Student role automatically. The
    Registrar never sees a password, because the student sets one through a single-use link.
    """
    # Check registrar permission.
    if not has_role(request.user, "Registrar"):
        raise PermissionDenied

    form = StudentCreateForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"].strip().lower()
        first_name = form.cleaned_data["first_name"].strip()
        last_name = form.cleaned_data["last_name"].strip()
        department = form.cleaned_data["department"]
        current_level = form.cleaned_data["current_level"]
        matriculation_year = form.cleaned_data["matriculation_year"]

        with transaction.atomic():
            new_user = User.objects.create_user(
                email=email,
                # Leave the initial password unusable until the user sets one via the emailed link.
                password=None,
                first_name=first_name,
                last_name=last_name,
                must_change_password=True,
                mfa_enabled=False,
            )

            StudentProfile.objects.create(
                user=new_user,
                department=department,
                current_level=current_level,
                matriculation_year=matriculation_year,
            )

            student_role, _ = Role.objects.get_or_create(name="Student")
            UserRole.objects.get_or_create(
                user=new_user,
                role=student_role,
                defaults={"assigned_by": request.user},
            )

        # The new student's role and ID are safe audit details; do not record credentials.
        log_security_event(
            request,
            "admin.user.created",
            {"target_user_id": new_user.id, "roles": ["Student"]},
        )

        # The new student gets a single-use set-password link by email, so the Registrar never learns a credential.
        queue_account_activation_email(
            new_user,
            "Set up your Kura account",
            "The registrar created a Kura student account for you.",
        )
        messages.success(request, f"Student account created for {email}. A set-password link was emailed to them.")
        return redirect("kura:enrollment_list")

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/accounts/student_create.html",
        {"form": form},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def student_list_view(request):
    """List student accounts and their status for the registrar.
    Who can use it: Registrars.
    Security: Checks the Registrar role and validates all search filters.
    """
    # Other roles must not browse institutional student records.
    if not has_role(request.user, "Registrar"):
        raise PermissionDenied
    students = StudentProfile.objects.select_related("user", "department").order_by("user__email")
    form = StudentFilterForm(request.GET or None)
    now = timezone.now()
    if form.is_valid():
        search = form.cleaned_data["q"]
        if search:
            matches = (
                Q(user__first_name__icontains=search)
                | Q(user__last_name__icontains=search)
                | Q(user__email__icontains=search)
            )
            try:
                matches |= Q(user_id=uuid.UUID(search))
            except ValueError:
                pass
            students = students.filter(matches)
        if form.cleaned_data["department"]:
            students = students.filter(department=form.cleaned_data["department"])
        if form.cleaned_data["level"]:
            students = students.filter(current_level=form.cleaned_data["level"])
        status = form.cleaned_data["status"]
        if status == "deactivated":
            students = students.filter(user__is_active=False)
        elif status == "locked":
            students = students.filter(user__is_active=True, user__locked_until__gt=now)
        elif status == "active":
            students = students.filter(user__is_active=True).filter(
                Q(user__locked_until__isnull=True) | Q(user__locked_until__lte=now)
            )
    page_obj, pagination_query = paginate_queryset(request, students, per_page=25)
    return render(
        request,
        "kura/accounts/student_list.html",
        {
            "students": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "filter_form": form,
            "now": now,
        },
    )


@login_required
def student_profile_view(request, student_id):
    """Show a student's account details and enrollments without grades.
    Who can use it: Registrars.
    Security: Checks the role before looking up the requested student.
    """
    # A guessed student ID must not expose a profile to other roles.
    if not has_role(request.user, "Registrar"):
        raise PermissionDenied
    student = get_object_or_404(StudentProfile.objects.select_related("user", "department"), user_id=student_id)
    enrollments = Enrollment.objects.filter(student=student.user).select_related("course").order_by("-enrolled_at")
    if student.user_id != request.user.id:
        log_security_event(
            request,
            "record.viewed",
            {"record_type": "student_profile", "record_id": student.user_id},
        )
    return render(
        request,
        "kura/accounts/student_profile.html",
        {"student": student, "enrollments": enrollments, "now": timezone.now()},
    )


@login_required
def enrollment_list_view(request):
    """List course enrollments across the institution.
    Who can use it: Academic registrar.
    Security: Registrar only; no grade content or course material is exposed.
    """
    # Check registrar permission.
    if not has_role(request.user, "Registrar"):
        raise PermissionDenied

    enrollments = Enrollment.objects.select_related(
        "course",
        "student",
        "enrolled_by",
        "dropped_by",
    ).order_by("-enrolled_at")

    # Apply only values accepted by the filter form.
    form = EnrollmentFilterForm(request.GET or None)
    if form.is_valid():
        if form.cleaned_data["course"]:
            enrollments = enrollments.filter(course=form.cleaned_data["course"])
        if form.cleaned_data["student"]:
            enrollments = enrollments.filter(student=form.cleaned_data["student"])
        if form.cleaned_data["status"]:
            enrollments = enrollments.filter(status=form.cleaned_data["status"])
        if form.cleaned_data["semester"]:
            enrollments = enrollments.filter(course__semester=form.cleaned_data["semester"])
        if form.cleaned_data["year"]:
            enrollments = enrollments.filter(course__academic_year=form.cleaned_data["year"])
    page_obj, pagination_query = paginate_queryset(request, enrollments, per_page=25)
    return render(
        request,
        "kura/accounts/enrollment_list.html",
        {
            "enrollments": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "filter_form": form,
        },
    )


@login_required
def enrollment_create_view(request):
    """Enrolls an active student into a published course.
    Who can use it: Academic registrar.
    Security: Registrar only; sets enrolled_by to preserve registration audit trail.
    """
    # Check registrar permission.
    if not has_role(request.user, "Registrar"):
        raise PermissionDenied

    form = EnrollmentForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        course = form.cleaned_data["course"]
        student = form.cleaned_data["student"]

        # Create or reactivate inside a transaction, catching concurrent duplicate inserts cleanly (P8).
        try:
            with transaction.atomic():
                existing = Enrollment.objects.select_for_update().filter(course=course, student=student).first()
                if existing and existing.status == EnrollmentStatus.ACTIVE:
                    form.add_error(None, "This student is already actively enrolled in this course.")
                    return render(request, "kura/accounts/enrollment_create.html", {"form": form}, status=400)

                if existing:
                    existing.status = EnrollmentStatus.ACTIVE
                    existing.enrolled_by = request.user
                    existing.dropped_by = None
                    existing.dropped_at = None
                    existing.save()
                    log_security_event(
                        request,
                        "enrollment.created",
                        {"course_id": course.id, "student_id": student.id},
                    )
                    messages.success(request, f"Re-enrolled {student.email} in {course.code}.")
                    return redirect("kura:enrollment_list")

                Enrollment.objects.create(
                    course=course,
                    student=student,
                    status=EnrollmentStatus.ACTIVE,
                    enrolled_by=request.user,
                )
        except IntegrityError:
            form.add_error(None, "This student is already actively enrolled in this course.")
            return render(request, "kura/accounts/enrollment_create.html", {"form": form}, status=400)

        log_security_event(request, "enrollment.created", {"course_id": course.id, "student_id": student.id})
        messages.success(request, f"Enrolled {student.email} in {course.code}.")
        return redirect("kura:enrollment_list")

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/accounts/enrollment_create.html",
        {"form": form},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def enrollment_drop_view(request, enrollment_id):
    """Drop a student from a course, recording who dropped them and preserving history.
    Who can use it: Academic registrar.
    Security: Registrar only; POST only; records dropped_by and dropped_at.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Check registrar permission.
    if not has_role(request.user, "Registrar"):
        raise PermissionDenied

    enrollment = get_object_or_404(Enrollment, id=enrollment_id)

    enrollment.status = EnrollmentStatus.DROPPED
    enrollment.dropped_by = request.user
    enrollment.dropped_at = timezone.now()
    enrollment.save()
    log_security_event(
        request,
        "enrollment.dropped",
        {"course_id": enrollment.course_id, "student_id": enrollment.student_id},
    )

    messages.success(request, f"Dropped {enrollment.student.email} from {enrollment.course.code}.")
    return redirect("kura:enrollment_list")


# Courses & content management


@login_required
def course_list_view(request):
    """Show the course catalog according to the user's role.
    Who can use it: Students (enrolled published), Staff (assigned), Department heads (departmental).
    Security: Filtered by user permissions; students only see published courses they are enrolled in.
    """
    # Administrators manage course metadata across all departments, including drafts.
    is_admin = is_admin_course_manager(request.user)
    if is_admin:
        courses = Course.objects.select_related("department")

    # Department heads see all courses in their headed departments.
    elif has_role(request.user, "Department head"):
        headed_dept_ids = Department.objects.filter(head_user=request.user).values_list("id", flat=True)
        courses = Course.objects.filter(department_id__in=headed_dept_ids).select_related("department")

    # Instructors and TAs see courses where they are assigned staff.
    elif has_role(request.user, "Instructor") or has_role(request.user, "Teaching assistant"):
        # A retained assignment counts only while its corresponding role is active.
        staff_roles = []
        if has_role(request.user, "Instructor"):
            staff_roles.extend(["lead_instructor", "co_instructor"])
        if has_role(request.user, "Teaching assistant"):
            staff_roles.append("teaching_assistant")
        assigned_course_ids = CourseStaff.objects.filter(user=request.user, staff_role__in=staff_roles).values_list(
            "course_id", flat=True
        )
        courses = Course.objects.filter(id__in=assigned_course_ids).select_related("department")

    # Students see only published courses in which they are actively enrolled.
    elif has_role(request.user, "Student"):
        enrolled_ids = Enrollment.objects.filter(
            student=request.user,
            status=EnrollmentStatus.ACTIVE,
        ).values_list("course_id", flat=True)
        courses = Course.objects.filter(id__in=enrolled_ids, is_published=True).select_related("department")

    # Registrars have no instructional course catalog access.
    elif has_role(request.user, "Registrar"):
        raise PermissionDenied

    else:
        courses = Course.objects.none()

    # Admin filters narrow the already authorized catalog; invalid values are not used.
    filter_form = AdminCourseFilterForm(request.GET or None)
    if is_admin and filter_form.is_valid():
        if filter_form.cleaned_data["department"]:
            courses = courses.filter(department=filter_form.cleaned_data["department"])
        if filter_form.cleaned_data["semester"]:
            courses = courses.filter(semester=filter_form.cleaned_data["semester"])
        if filter_form.cleaned_data["year"]:
            courses = courses.filter(academic_year=filter_form.cleaned_data["year"])
        if filter_form.cleaned_data["published"]:
            courses = courses.filter(is_published=filter_form.cleaned_data["published"] == "yes")

    # Check if the user is a department head to display the "Create Course" action button.
    is_head = has_role(request.user, "Department head") and Department.objects.filter(head_user=request.user).exists()

    courses = courses.order_by("code")
    page_obj, pagination_query = paginate_queryset(request, courses, per_page=24)

    return render(
        request,
        "kura/courses/course_list.html",
        {
            "courses": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "is_head": is_head,
            "is_admin": is_admin,
            "filter_form": filter_form,
        },
    )


@login_required
def admin_course_create_view(request):
    """Create a draft course in any department.
    Who can use it: Administrators.
    Security: Checks the Admin role and validates all fields with a Django form.
    """
    # Do not let other roles use this institution-wide course form.
    if not is_admin_course_manager(request.user):
        raise PermissionDenied

    # A validated POST creates a draft, never a published course.
    form = AdminCourseForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        course = form.save(commit=False)
        course.created_by = request.user
        course.is_published = False
        course.save()
        log_security_event(request, "admin.course.created", {"course_id": course.id})
        messages.success(request, "Course draft created.")
        return redirect("kura:course_detail", course_id=course.id)
    return render(
        request,
        "kura/courses/admin_course_form.html",
        {"form": form, "editing": False},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def admin_course_edit_view(request, course_id):
    """Edits course details in any department.
    Who can use it: Administrators.
    Security: Checks the Admin role and limits changes to the form's allowed fields.
    """
    # The Admin role is required before looking up the course.
    if not is_admin_course_manager(request.user):
        raise PermissionDenied

    # Load the requested course and validate only its editable metadata.
    course = get_object_or_404(Course, id=course_id)
    form = AdminCourseForm(request.POST or None, instance=course)
    if request.method == "POST" and form.is_valid():
        form.save()
        log_security_event(request, "admin.course.edited", {"course_id": course.id})
        messages.success(request, "Course updated.")
        return redirect("kura:course_detail", course_id=course.id)
    return render(
        request,
        "kura/courses/admin_course_form.html",
        {"form": form, "editing": True, "course": course},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def course_create_view(request):
    """Allow a Department Head to draft a new course in one of their departments (P13).
    Who can use it: Department Heads.
    Security: Checks Department Head role and restricts course department choices to
    departments headed by request.user.
    """
    if not has_role(request.user, "Department head"):
        raise PermissionDenied

    head_departments = Department.objects.filter(head_user=request.user).order_by("name")
    if not head_departments.exists():
        messages.error(request, "You are not assigned as head of any department.")
        return redirect("kura:course_list")

    form = CourseCreateForm(request.POST or None, head_departments=head_departments)

    if request.method == "POST" and form.is_valid():
        department = form.cleaned_data["department"]
        course = Course.objects.create(
            department=department,
            code=form.cleaned_data["code"],
            title=form.cleaned_data["title"],
            description=form.cleaned_data["description"],
            semester=form.cleaned_data["semester"],
            academic_year=form.cleaned_data["academic_year"],
            created_by=request.user,
            is_published=False,
        )
        log_security_event(request, "course.created", {"course_id": course.id})
        messages.success(request, f"Course {form.cleaned_data['code']} created as draft.")
        return redirect("kura:course_list")

    return render(
        request,
        "kura/courses/course_create.html",
        {"form": form, "department": head_departments.first(), "head_departments": head_departments},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def course_detail_view(request, course_id):
    """Show a course's materials, assessments, schedule, people and grade summary.
    Who can use it: Enrolled students (published courses only), assigned staff, department heads.
    Security: checks course access; students see only visible materials.
    """
    # Registrars cannot open instructional content, even with another role.
    if has_role(request.user, "Registrar"):
        raise PermissionDenied

    course = get_object_or_404(Course.objects.select_related("department"), id=course_id)

    # Administrators see course metadata, schedules, and staff, never course content or grades.
    if is_admin_course_manager(request.user):
        active_tab = request.GET.get("tab", "people")
        if active_tab in ("content", "grades"):
            raise PermissionDenied
        if active_tab not in ("people", "schedule"):
            active_tab = "people"
        staff_assignments = CourseStaff.objects.filter(course=course).select_related("user")
        course_schedules = Schedule.objects.filter(course=course).select_related("instructor").order_by("day", "start_time")
        enrolled_count = Enrollment.objects.filter(course=course, status=EnrollmentStatus.ACTIVE).count()
        return render(
            request,
            "kura/courses/course_detail.html",
            {
                "course": course,
                "staff_assignments": staff_assignments,
                "course_schedules": course_schedules,
                "enrolled_count": enrolled_count,
                "active_tab": active_tab,
                "is_admin": True,
            },
        )

    # Permission check: verify user is allowed to access this course.
    is_head = is_department_head(request.user, course.department)
    is_staff = is_course_staff(request.user, course)
    enrolled = is_enrolled(request.user, course)

    if not (is_head or is_staff or (enrolled and course.is_published)):
        raise PermissionDenied

    active_tab = request.GET.get("tab", "content")
    if active_tab in ("people", "grades") and not (is_head or is_staff):
        raise PermissionDenied
    if active_tab not in ("content", "schedule", "people", "grades"):
        active_tab = "content"

    # Staff see every material file and assessment so they can manage them; students see only visible files.
    course_files = CourseFile.objects.filter(course=course).select_related("file").order_by("title")
    if not (is_head or is_staff):
        course_files = course_files.filter(is_visible=True)
    assessments = Assessment.objects.filter(course=course).order_by("due_date")

    staff_assignments = CourseStaff.objects.filter(course=course).select_related("user")

    # Check instructor authority to assign TAs (lead and co-instructors) and manage schedules/assessments.
    is_lead = is_lead_instructor(request.user, course)
    is_instructor = is_course_instructor(request.user, course)
    can_assign_ta = is_instructor
    can_manage_schedules = is_instructor or is_head
    can_author_assessments = is_instructor or is_head
    course_schedules = Schedule.objects.filter(course=course).select_related("instructor").order_by("day", "start_time")
    enrolled_count = Enrollment.objects.filter(course=course, status=EnrollmentStatus.ACTIVE).count()
    grade_summary = None
    attendance_sessions = []
    open_attendance_sessions = []
    now = timezone.now()
    if is_head or is_staff:
        course_grades_qs = Grade.objects.filter(assessment__course=course).exclude(student=request.user)
        grade_summary = {
            "drafts": course_grades_qs.filter(status=GradeStatus.DRAFT).count(),
            "finalized": course_grades_qs.filter(status=GradeStatus.FINALIZED).count(),
            "released": course_grades_qs.filter(status=GradeStatus.RELEASED).count(),
            "needs_marking": AssessmentAttempt.objects.filter(
                assessment__course=course,
                status=AttemptStatus.REQUIRES_MANUAL_GRADING,
            )
            .exclude(student=request.user)
            .count(),
        }
        attendance_sessions = list(ModuleAttendanceSession.objects.filter(course=course).order_by("-created_at")[:10])
    elif enrolled:
        open_attendance_sessions = list(
            ModuleAttendanceSession.objects.filter(course=course, is_active=True, expires_at__gt=now)
            .exclude(records__student=request.user)
            .order_by("expires_at")
        )

    context = {
        "course": course,
        "course_files": course_files,
        "file_form": CourseFileForm(),
        "assessments": assessments,
        "staff_assignments": staff_assignments,
        "course_schedules": course_schedules,
        "enrolled_count": enrolled_count,
        "grade_summary": grade_summary,
        "attendance_sessions": attendance_sessions,
        "open_attendance_sessions": open_attendance_sessions,
        "now": now,
        "active_tab": active_tab,
        "is_head": is_head,
        "is_staff": is_staff,
        "is_lead": is_lead,
        "can_assign_ta": can_assign_ta,
        "can_manage_schedules": can_manage_schedules,
        "can_author_assessments": can_author_assessments,
    }
    return render(request, "kura/courses/course_detail.html", context)


@login_required
def course_publish_toggle_view(request, course_id):
    """Publish or unpublish a course in the department catalog.
    Who can use it: Department Heads.
    Security: Restricts action to Department Head of the course's department; POST only.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    course = get_object_or_404(Course, id=course_id)

    # Verify user is head of this course's department.
    if not (is_admin_course_manager(request.user) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    if not course.is_published:
        course.is_published = True
        course.published_by = request.user
        course.published_at = timezone.now()
        messages.success(request, f"Course {course.code} is now published.")
    else:
        course.is_published = False
        course.published_by = None
        course.published_at = None
        messages.success(request, f"Course {course.code} is now unpublished (draft).")

    course.save()
    if course.is_published:
        event_name = "admin.course.published"
    else:
        event_name = "admin.course.unpublished"
    log_security_event(request, event_name, {"course_id": course.id, "is_published": course.is_published})
    return redirect("kura:course_detail", course_id=course.id)


@login_required
def course_staff_assign_view(request, course_id):
    """Assigns a lead instructor or co-instructor to a departmental course.
    Who can use it: Department Heads.
    Security: Department Head of the course's department only; auto-grants grade release for lead.
    """
    course = get_object_or_404(Course, id=course_id)

    if not is_department_head(request.user, course.department):
        raise PermissionDenied

    form = CourseStaffAssignForm(request.POST or None, department=course.department)

    if request.method == "POST" and form.is_valid():
        user = form.cleaned_data["user"]
        staff_role = form.cleaned_data["staff_role"]
        can_release = form.cleaned_data["can_release_grades"]

        # Lead instructors automatically hold grade release authority.
        if staff_role == "lead_instructor":
            can_release = True

        CourseStaff.objects.update_or_create(
            course=course,
            user=user,
            defaults={
                "staff_role": staff_role,
                "can_release_grades": can_release,
                "assigned_by": request.user,
            },
        )
        # Record the course assignment without recording the staff member's email.
        log_security_event(
            request,
            "admin.staff.assigned",
            {
                "course_id": course.id,
                "target_user_id": user.id,
                "staff_role": staff_role,
                "can_release_grades": can_release,
            },
        )
        messages.success(request, f"Assigned {user.email} as {staff_role} in {course.code}.")
        return redirect("kura:course_detail", course_id=course.id)

    return render(
        request,
        "kura/courses/staff_assign.html",
        {"form": form, "course": course},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def course_ta_assign_view(request, course_id):
    """Assigns a teaching assistant to an instructor's course.
    Who can use it: Instructors assigned to the course and Department Heads.
    Security: TAs never receive can_release_grades authority.
    """
    course = get_object_or_404(Course, id=course_id)

    # Only an assigned instructor or the department head may assign teaching assistants.
    instructor = has_role(request.user, "Instructor") and is_course_staff(request.user, course)
    if is_admin_course_manager(request.user) or not (instructor or is_department_head(request.user, course.department)):
        raise PermissionDenied

    form = TAAssignForm(request.POST or None, department=course.department)

    if request.method == "POST" and form.is_valid():
        user = form.cleaned_data["user"]

        # Teaching assistants strictly receive can_release_grades=False.
        CourseStaff.objects.update_or_create(
            course=course,
            user=user,
            defaults={
                "staff_role": "teaching_assistant",
                "can_release_grades": False,
                "assigned_by": request.user,
            },
        )
        log_security_event(
            request,
            "admin.ta.assigned",
            {"course_id": course.id, "target_user_id": user.id},
        )
        messages.success(request, f"Assigned {user.email} as Teaching Assistant.")
        return redirect("kura:course_detail", course_id=course.id)

    return render(
        request,
        "kura/courses/ta_assign.html",
        {"form": form, "course": course},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def file_download_view(request, course_id, file_id):
    """Permission-checked view for downloading course material files.
    Who can use it: Enrolled students (published course, visible file), assigned staff, department heads.
    Security: checks course access and file visibility, prevents IDOR, and uses safe download headers.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Admins cannot download course materials through another course relationship.
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    course = get_object_or_404(Course, id=course_id)
    stored_file = get_object_or_404(StoredFile, id=file_id)

    # Verify this file is a material of this course (blocks IDOR across courses).
    course_file = get_object_or_404(CourseFile, file=stored_file, course=course)

    is_head = is_department_head(request.user, course.department)
    is_staff = is_course_staff(request.user, course)
    enrolled = is_enrolled(request.user, course)

    # Access check: staff/head, or an actively enrolled student of a published course.
    if not (is_head or is_staff or (enrolled and student_can_see_course(request.user, course))):
        raise PermissionDenied

    # Students can download a file only after staff made it visible.
    if not (is_head or is_staff) and not course_file.is_visible:
        raise PermissionDenied

    # Record the permitted course-file download without logging its filename or contents.
    log_security_event(
        request,
        "file.downloaded",
        {"file_id": stored_file.id, "sha256": stored_file.sha256_hash, "context": "course"},
    )
    return create_download_response(stored_file)


@login_required
def course_file_upload_view(request, course_id):
    """Upload a material file (slides, notes) to a course.
    Who can use it: Course staff and the course's Department Head, except Admins.
    Security: POST only; validates magic bytes, allowlist, size, malware scan and SHA-256.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    course = get_object_or_404(Course.objects.select_related("department"), id=course_id)
    if not (is_course_staff(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    form = CourseFileForm(request.POST, request.FILES)
    if form.is_valid():
        try:
            # Same upload checks as every other file in Kura.
            stored_file = validate_and_save_upload(
                form.cleaned_data["file"],
                request.user,
                request=request,
                log_context={"context": "course", "course_id": course.id},
            )
            CourseFile.objects.create(
                course=course,
                file=stored_file,
                title=form.cleaned_data["title"],
                is_visible=form.cleaned_data["is_visible"],
            )
            messages.success(request, f"Added {stored_file.original_filename} to the course.")
        except ValidationError as error:
            messages.error(request, str(getattr(error, "message", error)))
    else:
        messages.error(request, "Enter a title and choose a file.")
    return redirect("kura:course_detail", course_id=course.id)


@login_required
def course_file_visibility_toggle_view(request, course_file_id):
    """Hide a course material file or release it for students.
    Who can use it: Course staff and the course's Department Head, except Admins.
    Security: POST only; checks staff assignment or department ownership for this exact file.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Load the file's course so access is checked against the resource being changed.
    course_file = get_object_or_404(CourseFile.objects.select_related("course__department"), id=course_file_id)
    course = course_file.course
    if not (is_course_staff(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    course_file.is_visible = not course_file.is_visible
    course_file.save(update_fields=["is_visible"])
    log_security_event(
        request,
        "course.file.visibility_changed",
        {"course_file_id": course_file.id, "is_visible": course_file.is_visible},
    )
    messages.success(request, f"'{course_file.title}' is now {'released' if course_file.is_visible else 'hidden'}.")
    return redirect("kura:course_detail", course_id=course.id)


@login_required
def course_file_delete_view(request, course_file_id):
    """Delete a course material file after confirmation.
    Who can use it: Course staff and the course's Department Head, except Admins.
    Security: POST only, checks course permission and confirmation, and logs the deletion.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    course_file = get_object_or_404(CourseFile.objects.select_related("course__department", "file"), id=course_file_id)
    course = course_file.course
    if not (is_course_staff(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied
    if not DeleteConfirmationForm(request.POST).is_valid():
        messages.error(request, "Confirm file deletion first.")
        return redirect("kura:course_detail", course_id=course.id)

    # Deleting the stored file also removes the course file row and the encrypted content.
    stored_file_id = course_file.file_id
    course_file.file.delete()
    log_security_event(request, "course.file.deleted", {"file_id": stored_file_id, "course_id": course.id})
    messages.success(request, "File deleted.")
    return redirect("kura:course_detail", course_id=course.id)


# Schedules & attendance


@login_required
def schedule_list_view(request):
    """Show the academic meeting schedule and timetable.
    Who can use it: Students (enrolled courses), Staff (assigned courses), Department Heads.
    Security: Only shows meeting slots for courses the user is permitted to see.
    """
    if has_role(request.user, "Department head"):
        dept_ids = Department.objects.filter(head_user=request.user).values_list("id", flat=True)
        schedules = Schedule.objects.filter(course__department_id__in=dept_ids)
        allowed_courses = Course.objects.filter(department_id__in=dept_ids).order_by("code")
    elif has_role(request.user, "Instructor") or has_role(request.user, "Teaching assistant"):
        # Only assignments matching the user's current roles grant schedule access.
        staff_roles = []
        if has_role(request.user, "Instructor"):
            staff_roles.extend(["lead_instructor", "co_instructor"])
        if has_role(request.user, "Teaching assistant"):
            staff_roles.append("teaching_assistant")
        staff_courses = CourseStaff.objects.filter(user=request.user, staff_role__in=staff_roles).values_list(
            "course_id", flat=True
        )
        schedules = Schedule.objects.filter(course_id__in=staff_courses)
        allowed_courses = Course.objects.filter(id__in=staff_courses).order_by("code")
    elif has_role(request.user, "Student"):
        enrolled_courses = Enrollment.objects.filter(student=request.user, status=EnrollmentStatus.ACTIVE).values_list(
            "course_id", flat=True
        )
        schedules = Schedule.objects.filter(course_id__in=enrolled_courses, course__is_published=True)
        allowed_courses = Course.objects.filter(id__in=enrolled_courses, is_published=True).order_by("code")
    elif has_role(request.user, "Admin") or has_role(request.user, "Registrar"):
        raise PermissionDenied
    else:
        schedules = Schedule.objects.none()
        allowed_courses = Course.objects.none()

    filter_form = ScheduleFilterForm(request.GET or None, courses=allowed_courses)
    if filter_form.is_valid():
        if filter_form.cleaned_data["course"]:
            schedules = schedules.filter(course=filter_form.cleaned_data["course"])
        if filter_form.cleaned_data["day"]:
            schedules = schedules.filter(day=filter_form.cleaned_data["day"])
        if filter_form.cleaned_data["session_type"]:
            schedules = schedules.filter(session_type=filter_form.cleaned_data["session_type"])

    schedules = schedules.select_related("course", "instructor").order_by("day", "start_time")
    # Show edit controls only for courses this non-admin user is assigned to or heads.
    # Recheck each schedule's exact course before displaying management controls.
    headed_department_ids = set(Department.objects.filter(head_user=request.user).values_list("id", flat=True))
    is_admin = is_admin_course_manager(request.user)
    is_head = has_role(request.user, "Department head")
    day_groups = {key: [] for key, _ in DayOfWeek.choices}
    schedule_list = list(schedules)
    for schedule in schedule_list:
        schedule.can_manage = not is_admin and (
            is_course_instructor(request.user, schedule.course)
            or (is_head and schedule.course.department_id in headed_department_ids)
        )
        if schedule.day in day_groups:
            day_groups[schedule.day].append(schedule)

    # Show Monday through Friday columns always; include weekend days only when scheduled.
    week_days = []
    for day_key, day_label in DayOfWeek.choices:
        if day_key in ("saturday", "sunday") and not day_groups[day_key]:
            continue
        week_days.append({"key": day_key, "label": day_label, "items": day_groups[day_key]})

    return render(
        request,
        "kura/attendance/schedule_list.html",
        {
            "schedules": schedule_list,
            "week_days": week_days,
            "filter_form": filter_form,
            "is_student_view": has_role(request.user, "Student") and not is_head,
        },
    )


@login_required
def schedule_create_view(request, course_id):
    """Create a recurring meeting schedule for a course.
    Who can use it: Course instructors and Department Heads.
    Security: Enforces instructor or department head authority; validates end_time > start_time.
    """
    course = get_object_or_404(Course, id=course_id)

    if not (is_course_instructor(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    form = ScheduleForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        schedule = Schedule.objects.create(
            course=course,
            instructor=form.cleaned_data["instructor"],
            session_type=form.cleaned_data["session_type"],
            day=form.cleaned_data["day"],
            start_time=form.cleaned_data["start_time"],
            end_time=form.cleaned_data["end_time"],
            location=form.cleaned_data["location"],
            recurrence_start=form.cleaned_data["recurrence_start"],
            recurrence_end=form.cleaned_data["recurrence_end"],
            created_by=request.user,
        )
        log_security_event(
            request,
            "course.schedule.created",
            {"schedule_id": schedule.id, "course_id": course.id},
        )
        messages.success(request, f"Class schedule created for {course.code}.")
        return redirect("kura:course_detail", course_id=course.id)

    return render(
        request,
        "kura/attendance/schedule_create.html",
        {"form": form, "course": course},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def schedule_edit_view(request, schedule_id):
    """Edits a recurring course schedule.
    Who can use it: Course instructors and the department head, except Admins.
    Security: Checks instructor/head authority on the exact course and validates every field before saving.
    """
    # Only course instructors or the department head may edit this course's schedule.
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    schedule = get_object_or_404(Schedule.objects.select_related("course__department"), id=schedule_id)
    course = schedule.course
    if not (is_course_instructor(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied
    initial = {
        "instructor": schedule.instructor_id,
        "session_type": schedule.session_type,
        "day": schedule.day,
        "start_time": schedule.start_time,
        "end_time": schedule.end_time,
        "location": schedule.location,
        "recurrence_start": schedule.recurrence_start,
        "recurrence_end": schedule.recurrence_end,
    }
    form = ScheduleForm(request.POST or None, initial=initial)
    if request.method == "POST" and form.is_valid():
        # Copy only validated, explicitly allowed fields into the existing schedule.
        schedule.instructor = form.cleaned_data["instructor"]
        schedule.session_type = form.cleaned_data["session_type"]
        schedule.day = form.cleaned_data["day"]
        schedule.start_time = form.cleaned_data["start_time"]
        schedule.end_time = form.cleaned_data["end_time"]
        schedule.location = form.cleaned_data["location"]
        schedule.recurrence_start = form.cleaned_data["recurrence_start"]
        schedule.recurrence_end = form.cleaned_data["recurrence_end"]
        schedule.save()
        log_security_event(
            request,
            "course.schedule.edited",
            {"schedule_id": schedule.id, "course_id": course.id},
        )
        messages.success(request, "Schedule updated.")
        return redirect("kura:schedule_list")
    return render(
        request,
        "kura/attendance/schedule_create.html",
        {"form": form, "course": course, "editing": True},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def schedule_delete_view(request, schedule_id):
    """Delete a schedule without deleting attendance sessions.
    Who can use it: Course instructors and the department head, except Admins.
    Security: Requires POST, confirmation, instructor/head permission, and deletion logging.
    """
    # Verify permission and require confirmation before changing the schedule.
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])
    schedule = get_object_or_404(Schedule.objects.select_related("course__department"), id=schedule_id)
    course = schedule.course
    if not (is_course_instructor(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied
    if not DeleteConfirmationForm(request.POST).is_valid():
        messages.error(request, "Confirm schedule deletion first.")
        return redirect("kura:schedule_list")
    # Attendance sessions remain recorded; Django clears their optional schedule link.
    schedule.delete()
    log_security_event(request, "course.schedule.deleted", {"schedule_id": schedule_id})
    messages.success(request, "Schedule deleted.")
    return redirect("kura:schedule_list")


@login_required
def attendance_session_start_view(request, course_id):
    """Start a live attendance check-in session with a rotating passcode and QR code.
    Who can use it: Course instructors and Teaching Assistants (not Department Heads).
    Security: Server generates random 6-character passcode and stores only its keyed HMAC-SHA256 digest.
    """
    course = get_object_or_404(Course, id=course_id)

    # Only assigned course instructors or teaching assistants may launch attendance (O1).
    if not is_course_staff(request.user, course):
        raise PermissionDenied

    form = AttendanceSessionStartForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        title = form.cleaned_data["title"]
        duration = form.cleaned_data["duration_minutes"]

        # Generate a random 8-character passcode and store only its keyed HMAC-SHA256 digest.
        raw_passcode = secrets.token_hex(4).upper()
        passcode_hash = hash_attendance_passcode(raw_passcode)
        expires_at = timezone.now() + timezone.timedelta(minutes=duration)

        session = ModuleAttendanceSession.objects.create(
            course=course,
            created_by=request.user,
            title=title,
            passcode_hash=passcode_hash,
            expires_at=expires_at,
            is_active=True,
        )

        # Store raw passcode in request session temporarily to display on projector screen.
        request.session[f"session_passcode_{session.id}"] = raw_passcode

        log_security_event(
            request,
            "attendance.session_started",
            {"session_id": session.id, "course_id": course.id},
        )
        messages.success(request, f"Attendance roll started for {title}.")
        return redirect("kura:attendance_session_detail", session_id=session.id)

    return render(
        request,
        "kura/attendance/session_start.html",
        {"form": form, "course": course},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def attendance_session_detail_view(request, session_id):
    """Show live attendance roll for staff, including active passcode and QR code.
    Who can use it: Course staff and Department Heads.
    Security: Live roll monitor displaying real-time check-in records.
    """
    session = get_object_or_404(
        ModuleAttendanceSession.objects.select_related("course__department"),
        id=session_id,
    )
    course = session.course

    if not (is_course_staff(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    # Check if session is still unexpired and active.
    is_live = session.is_active and session.expires_at > timezone.now()

    passcode = None
    if is_live:
        passcode = request.session.get(f"session_passcode_{session.id}")

    # Generate QR code URL if session is live and passcode is known.
    qr_code_data_uri = None
    if is_live and passcode:
        checkin_url = request.build_absolute_uri(
            reverse("kura:student_checkin", kwargs={"session_id": session.id}) + f"?code={passcode}"
        )
        qr_img = qrcode.make(checkin_url, image_factory=qrcode.image.svg.SvgPathImage)
        svg_data = qr_img.to_string().decode("utf-8")
        qr_code_data_uri = f"data:image/svg+xml;utf8,{urllib.parse.quote(svg_data)}"

    records = (
        AttendanceRecord.objects.filter(session=session)
        .select_related("student", "recorded_by")
        .order_by("-verified_at")
    )
    manual_form = ManualAttendanceForm()
    manual_form.fields["student"].queryset = (
        User.objects.filter(
            student_profile__isnull=False,
            is_active=True,
            enrollments__course=course,
            enrollments__status=EnrollmentStatus.ACTIVE,
        )
        .distinct()
        .order_by("email")
    )

    can_manage_attendance = is_course_staff(request.user, course)
    context = {
        "session": session,
        "is_live": is_live,
        "passcode": passcode,
        "qr_code_url": qr_code_data_uri,
        "records": records,
        "manual_form": manual_form,
        "can_manage_attendance": can_manage_attendance,
    }
    return render(request, "kura/attendance/session_detail.html", context)


@login_required
def attendance_session_close_view(request, session_id):
    """Close an active attendance check-in session immediately.
    Who can use it: Course instructors and Teaching Assistants (not Department Heads).
    Security: POST only; marks is_active=False.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    session = get_object_or_404(ModuleAttendanceSession.objects.select_related("course"), id=session_id)
    course = session.course

    if not is_course_staff(request.user, course):
        raise PermissionDenied

    session.is_active = False
    session.save(update_fields=["is_active"])

    log_security_event(
        request,
        "attendance.session_closed",
        {"session_id": session.id, "course_id": session.course_id},
    )
    messages.success(request, f"Attendance roll closed for {session.title}.")
    return redirect("kura:attendance_session_detail", session_id=session.id)


@login_required
def student_checkin_view(request, session_id):
    """Student attendance check-in using a dynamic passcode or QR scan.
    Who can use it: Enrolled students.
    Security: Validates passcode hash, expiry, enrollment, single check-in, and sets method on server.
    """
    session = get_object_or_404(
        ModuleAttendanceSession.objects.select_related("course"),
        id=session_id,
    )
    course = session.course

    # Verify student is actively enrolled and permitted to see this course.
    if not is_enrolled(request.user, course):
        raise PermissionDenied
    if not student_can_see_course(request.user, course):
        raise PermissionDenied

    qr_code_param = request.GET.get("code")
    checkin_method = AttendanceMethod.QR_CODE if qr_code_param else AttendanceMethod.PASSCODE

    # Verify session is currently active and unexpired.
    if not session.is_active or session.expires_at <= timezone.now():
        log_security_event(
            request,
            "attendance.checkin_failed",
            {"session_id": session.id, "method": checkin_method, "reason": "expired"},
            logging.WARNING,
        )
        messages.error(request, "This attendance session is closed or has expired.")
        return redirect("kura:attendance_history")

    # Check if student already checked in (enforce one record per student per session).
    if AttendanceRecord.objects.filter(session=session, student=request.user).exists():
        log_security_event(
            request,
            "attendance.checkin_failed",
            {"session_id": session.id, "method": checkin_method, "reason": "duplicate"},
            logging.WARNING,
        )
        messages.warning(request, "You have already checked in for this attendance session.")
        return redirect("kura:attendance_history")

    initial_code = ""
    if qr_code_param:
        initial_code = qr_code_param.strip().upper()

    # Scanning a QR code pre-fills the form, but does not record attendance on GET.
    form = StudentCheckinForm(request.POST or None, initial={"passcode": initial_code})

    if request.method == "POST":
        from django.core.cache import caches

        ratelimit_cache = caches["ratelimit"]
        fail_key = f"attendance_checkin_fail:{session.id}:{request.user.id}"
        if int(ratelimit_cache.get(fail_key, 0)) >= 5:
            log_security_event(
                request,
                "attendance.checkin.locked",
                {"session_id": session.id},
                logging.WARNING,
            )
            messages.error(request, "Too many incorrect passcodes. Check-in is temporarily locked for this session.")
            return render(request, "kura/attendance/checkin.html", {"form": form, "session": session}, status=429)

        if form.is_valid():
            submitted_code = form.cleaned_data["passcode"].strip().upper()
            submitted_hash = hash_attendance_passcode(submitted_code)

            # Verify passcode matches using constant-time comparison.
            if not hmac.compare_digest(submitted_hash, session.passcode_hash):
                attempts = int(ratelimit_cache.get(fail_key, 0)) + 1
                ratelimit_cache.set(fail_key, attempts, timeout=600)
                log_security_event(
                    request,
                    "attendance.checkin_failed",
                    {"session_id": session.id, "method": checkin_method, "reason": "bad_passcode"},
                    logging.WARNING,
                )
                if attempts >= 5:
                    log_security_event(
                        request,
                        "attendance.checkin.locked",
                        {"session_id": session.id},
                        logging.WARNING,
                    )
                    messages.error(request, "Too many incorrect passcodes. Check-in is temporarily locked for this session.")
                    return render(request, "kura/attendance/checkin.html", {"form": form, "session": session}, status=429)
                messages.error(request, "Invalid attendance passcode.")
                return render(request, "kura/attendance/checkin.html", {"form": form, "session": session}, status=400)

            ratelimit_cache.delete(fail_key)

            # Server sets check-in method: QR_CODE if scanned via query param, otherwise PASSCODE.
            method = checkin_method
            client_ip = get_client_ip(request)

            # Create attendance record; handle concurrent duplicate check-in without 500 (P8).
            try:
                with transaction.atomic():
                    AttendanceRecord.objects.create(
                        session=session,
                        student=request.user,
                        status=AttendanceStatus.PRESENT,
                        method=method,
                        ip_address=client_ip,
                    )
            except IntegrityError:
                log_security_event(
                    request,
                    "attendance.checkin_failed",
                    {"session_id": session.id, "method": method, "reason": "duplicate"},
                    logging.WARNING,
                )
                messages.warning(request, "You have already checked in for this attendance session.")
                return redirect("kura:attendance_history")

            log_security_event(
                request,
                "attendance.checked_in",
                {"session_id": session.id, "method": method},
            )
            messages.success(request, f"Attendance verified for {session.title}!")
            return redirect("kura:attendance_history")

    return render(
        request,
        "kura/attendance/checkin.html",
        {"form": form, "session": session},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def attendance_manual_record_view(request, session_id):
    """Record or adjust attendance manually with a required written reason.
    Who can use it: Course instructors and Teaching Assistants (not Department Heads).
    Security: Server sets method=manual, records staff ID, and enforces non-empty override_reason.
    """
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    session = get_object_or_404(ModuleAttendanceSession.objects.select_related("course"), id=session_id)
    course = session.course

    if not is_course_staff(request.user, course):
        raise PermissionDenied

    form = ManualAttendanceForm(request.POST)

    if form.is_valid():
        student = form.cleaned_data["student"]
        status = form.cleaned_data["status"]
        override_reason = form.cleaned_data["override_reason"]

        # A course attendance roll cannot contain an unrelated student.
        if not is_enrolled(student, course):
            messages.error(request, "Unable to record attendance for this student.")
            return redirect("kura:attendance_session_detail", session_id=session.id)

        try:
            with transaction.atomic():
                AttendanceRecord.objects.update_or_create(
                    session=session,
                    student=student,
                    defaults={
                        "status": status,
                        "method": AttendanceMethod.MANUAL,
                        "recorded_by": request.user,
                        "override_reason": override_reason,
                    },
                )
        except IntegrityError:
            AttendanceRecord.objects.filter(session=session, student=student).update(
                status=status,
                method=AttendanceMethod.MANUAL,
                recorded_by=request.user,
                override_reason=override_reason,
            )
        # Never log free-text justification; record only whether one was provided.
        log_security_event(
            request,
            "attendance.manual_recorded",
            {
                "session_id": session.id,
                "student_id": student.id,
                "status": status,
                "has_justification": bool(override_reason.strip()),
            },
        )
        messages.success(request, f"Manual attendance recorded for {student.email}.")
    else:
        log_invalid_form(request, form)
        messages.error(request, "A written justification reason is required for manual roll entries.")

    return redirect("kura:attendance_session_detail", session_id=session.id)


@login_required
def attendance_history_view(request):
    """Show attendance records.
    Who can use it: Students (own records only), Staff (assigned courses).
    Security: IDOR protection; students are strictly restricted to their own attendance entries.
    """
    attendance_stats = None
    filter_form = None
    open_sessions = []
    course_attendance_sessions = []
    now = timezone.now()
    if has_role(request.user, "Student"):
        # Students strictly see only their own attendance records.
        records = (
            AttendanceRecord.objects.filter(
                student=request.user,
            )
            .select_related("session__course")
            .order_by("-verified_at")
        )
        enrolled_course_ids = Enrollment.objects.filter(
            student=request.user, status=EnrollmentStatus.ACTIVE
        ).values_list("course_id", flat=True)
        candidate_sessions = (
            ModuleAttendanceSession.objects.filter(
                course_id__in=enrolled_course_ids,
                course__is_published=True,
                is_active=True,
                expires_at__gt=now,
            )
            .exclude(records__student=request.user)
            .select_related("course")
            .order_by("expires_at")
        )
        open_sessions.extend(candidate_sessions)
        total_count = records.count()
        present_count = records.filter(status=AttendanceStatus.PRESENT).count()
        late_count = records.filter(status=AttendanceStatus.LATE).count()
        absent_count = records.filter(status=AttendanceStatus.ABSENT).count()
        excused_count = records.filter(status=AttendanceStatus.EXCUSED).count()
        present_pct = round(((present_count + late_count) / total_count) * 100) if total_count else 0
        attendance_stats = {
            "total": total_count,
            "present": present_count,
            "late": late_count,
            "absent": absent_count,
            "excused": excused_count,
            "present_pct": present_pct,
        }
        is_staff_view = False
    else:
        # Staff see records for their taught courses.
        # Stale staff assignments must not reveal student attendance.
        staff_roles = []
        if has_role(request.user, "Instructor"):
            staff_roles.extend(["lead_instructor", "co_instructor"])
        if has_role(request.user, "Teaching assistant"):
            staff_roles.append("teaching_assistant")
        staff_courses = CourseStaff.objects.filter(user=request.user, staff_role__in=staff_roles).values_list(
            "course_id", flat=True
        )
        records = (
            AttendanceRecord.objects.filter(
                session__course_id__in=staff_courses,
            )
            .select_related("student", "session__course", "recorded_by")
            .order_by("-verified_at")
        )
        filter_form = AttendanceHistoryFilterForm(
            request.GET or None,
            courses=Course.objects.filter(id__in=staff_courses).order_by("code"),
        )
        if filter_form.is_valid():
            search = filter_form.cleaned_data["q"]
            if search:
                records = records.filter(
                    Q(student__first_name__icontains=search)
                    | Q(student__last_name__icontains=search)
                    | Q(student__email__icontains=search)
                )
            if filter_form.cleaned_data["course"]:
                records = records.filter(session__course=filter_form.cleaned_data["course"])
            if filter_form.cleaned_data["status"]:
                records = records.filter(status=filter_form.cleaned_data["status"])
            if filter_form.cleaned_data["date_from"]:
                records = records.filter(verified_at__date__gte=filter_form.cleaned_data["date_from"])
            if filter_form.cleaned_data["date_to"]:
                records = records.filter(verified_at__date__lte=filter_form.cleaned_data["date_to"])
        course_attendance_sessions = list(
            ModuleAttendanceSession.objects.filter(course_id__in=staff_courses)
            .select_related("course")
            .order_by("-created_at")[:15]
        )
        is_staff_view = True

    page_obj, pagination_query = paginate_queryset(request, records, per_page=25)
    return render(
        request,
        "kura/attendance/history.html",
        {
            "records": page_obj.object_list,
            "page_obj": page_obj,
            "pagination_query": pagination_query,
            "attendance_stats": attendance_stats,
            "filter_form": filter_form,
            "is_staff_view": is_staff_view,
            "open_sessions": open_sessions,
            "course_attendance_sessions": course_attendance_sessions,
            "now": now,
        },
    )


# Assessments, attempts & grading


def compute_submission_hash(attempt):
    """Compute the SHA-256 integrity digest for a submitted attempt, including
    the submission timestamp and the sorted hashes of the attached files.
    """
    file_hashes = list(
        AttemptFile.objects.filter(attempt=attempt).order_by("file_id").values_list("file__sha256_hash", flat=True)
    )
    payload = f"{attempt.id}:{attempt.submitted_at.isoformat()}:{json.dumps(file_hashes)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@login_required
def assessment_create_view(request, course_id=None, assessment_id=None):
    """Create or edit a coursework assessment that students answer by uploading files.
    Who can use it: Assigned course instructors and the department head, but not Admins.
    Security: Checks the course; edits are blocked from changing the category once students have submitted.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot access assessments, even if assigned to the course.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    # An edit belongs to its existing course; a new assessment uses the requested course.
    assessment = None
    if assessment_id:
        assessment = get_object_or_404(Assessment.objects.select_related("course__department"), id=assessment_id)
        course = assessment.course
    else:
        course = get_object_or_404(Course.objects.select_related("department"), id=course_id)

    if not (is_course_instructor(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    initial = {}
    if assessment:
        initial = {
            "title": assessment.title,
            "description": assessment.description,
            "component_type": assessment.component_type,
            "max_score": assessment.max_score,
            "max_attempts": assessment.max_attempts,
            "opens_at": assessment.opens_at,
            "due_date": assessment.due_date,
        }
    form = AssessmentCreateForm(request.POST or None, initial=initial)

    # Once a student has submitted, score and attempt limits are locked so marks stay comparable.
    scoring_locked = bool(assessment) and AssessmentAttempt.objects.filter(assessment=assessment).exists()
    if scoring_locked:
        for name in ("component_type", "max_score", "max_attempts"):
            form.fields[name].disabled = True

    if request.method == "POST" and form.is_valid():
        # Remember whether this is new, and the old dates, for the notifications below.
        is_new_assessment = assessment is None
        old_dates = None
        if assessment:
            old_dates = (assessment.opens_at, assessment.due_date)

        with transaction.atomic():
            if assessment:
                # A student start takes this same lock, so an attempt cannot slip past this check.
                assessment = Assessment.objects.select_for_update().get(id=assessment.id)
            else:
                assessment = Assessment(course=course, created_by=request.user)
            assessment.title = form.cleaned_data["title"]
            assessment.description = form.cleaned_data["description"]
            assessment.opens_at = form.cleaned_data["opens_at"]
            assessment.due_date = form.cleaned_data["due_date"]
            if not scoring_locked:
                assessment.component_type = form.cleaned_data["component_type"]
                assessment.max_score = form.cleaned_data["max_score"]
                assessment.max_attempts = form.cleaned_data["max_attempts"]
            assessment.save()

        # Email the enrolled students: a new assessment, or its dates moved.
        # The dates are part of the event name, so each change is emailed once.
        new_dates = (assessment.opens_at, assessment.due_date)
        event_name = "assessment.created" if is_new_assessment else "assessment.edited"
        log_security_event(
            request,
            event_name,
            {
                "assessment_id": assessment.id,
                "component_type": assessment.component_type,
                "dates_changed": old_dates != new_dates if old_dates else False,
            },
        )
        if is_new_assessment:
            queue_assessment_notification(
                assessment,
                "assessment-new",
                f"New {assessment.get_component_type_display()}: {assessment.title}",
                "A new assessment has been published in one of your courses.",
            )
        elif old_dates != new_dates:
            queue_assessment_notification(
                assessment,
                f"assessment-dates-{int(new_dates[0].timestamp())}-{int(new_dates[1].timestamp())}",
                f"Dates changed: {assessment.title}",
                "The opening or due date of an assessment has changed. The new dates are below.",
            )
        messages.success(request, "Assessment saved.")
        return redirect("kura:assessment_detail", assessment_id=assessment.id)

    return render(
        request,
        "kura/assessments/assessment_create.html",
        {"form": form, "course": course, "assessment": assessment, "scoring_locked": scoring_locked},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def assessment_delete_view(request, assessment_id):
    """Delete an assessment only if no student has started it.
    Who can use it: Assigned course staff and the department head, except Admins.
    Security: Requires POST, confirmation, course permission, and a lock against new attempts.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Check the role, method, and exact course before handling the confirmation.
    if is_admin_course_manager(request.user):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])
    assessment = get_object_or_404(
        Assessment.objects.select_related("course__department"), id=assessment_id
    )
    course = assessment.course
    if not (is_course_instructor(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied
    if not DeleteConfirmationForm(request.POST).is_valid():
        messages.error(request, "Confirm assessment deletion first.")
        return redirect("kura:assessment_detail", assessment_id=assessment.id)
    # Share the start-attempt lock so a delete cannot race a new attempt.
    with transaction.atomic():
        assessment = Assessment.objects.select_for_update().get(id=assessment.id)
        if AssessmentAttempt.objects.filter(assessment=assessment).exists():
            messages.error(request, "This assessment has attempts and cannot be deleted.")
            return redirect("kura:assessment_detail", assessment_id=assessment.id)
        assessment_id = assessment.id
        assessment.delete()
        log_security_event(
            request,
            "assessment.deleted",
            {"assessment_id": assessment_id, "component_type": assessment.component_type, "dates_changed": False},
        )
    messages.success(request, "Assessment deleted.")
    return redirect("kura:course_detail", course_id=course.id)


@login_required
def assessment_detail_view(request, assessment_id):
    """Show assessment overview, materials, and student attempt status.
    Who can use it: Enrolled students, Course staff, Department Heads.
    Security: Restricts view to authorized course members; shows student only their own attempts.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot access assessments, even if assigned to the course.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    assessment = get_object_or_404(
        Assessment.objects.select_related("course__department"),
        id=assessment_id,
    )
    course = assessment.course

    is_head = is_department_head(request.user, course.department)
    is_staff = is_course_staff(request.user, course)
    enrolled = is_enrolled(request.user, course)

    if not (is_head or is_staff or enrolled):
        raise PermissionDenied
    if not (is_head or is_staff):
        # Students see only published courses.
        if not student_can_see_course(request.user, course):
            raise PermissionDenied

    now = timezone.now()
    is_open = assessment.opens_at <= now <= assessment.due_date

    # Load attempts: staff sees all, students see strictly their own attempts.
    if is_head or is_staff:
        attempts = (
            AssessmentAttempt.objects.filter(assessment=assessment).select_related("student").order_by("-started_at")
        )
        user_attempts_count = 0
        can_start_attempt = False
    else:
        attempts = AssessmentAttempt.objects.filter(assessment=assessment, student=request.user).order_by("-started_at")
        user_attempts_count = attempts.count()
        can_start_attempt = is_open and (user_attempts_count < assessment.max_attempts)

    attached_files = AssessmentFile.objects.filter(assessment=assessment).select_related("file")
    file_upload_form = AssessmentFileUploadForm()

    context = {
        "assessment": assessment,
        "is_staff": is_head or is_staff,
        "can_author_assessments": is_head or is_course_instructor(request.user, course),
        "is_open": is_open,
        "attempts": attempts,
        "attached_files": attached_files,
        "can_start_attempt": can_start_attempt,
        "file_upload_form": file_upload_form,
    }
    return render(request, "kura/assessments/assessment_detail.html", context)


@login_required
def attempt_file_download_view(request, attempt_id, file_id):
    """Downloads a file attached to an assessment attempt.
    Who can use it: The student who submitted it, assigned staff, and the department head.
    Security: Denies Admins and checks the file belongs to this exact authorized attempt.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot access submissions.
    if has_role(request.user, "Admin"):
        raise PermissionDenied
    attempt = get_object_or_404(
        AssessmentAttempt.objects.select_related("assessment__course__department"),
        id=attempt_id,
    )
    course = attempt.assessment.course
    if not (
        attempt.student_id == request.user.id
        or is_course_staff(request.user, course)
        or is_department_head(request.user, course.department)
    ):
        raise PermissionDenied

    # Bind the file to this attempt before sending the protected download response.
    attachment = get_object_or_404(AttemptFile.objects.select_related("file"), attempt=attempt, file_id=file_id)
    # Record the authorized attempt-file download without logging the file contents.
    log_security_event(
        request,
        "file.downloaded",
        {"file_id": attachment.file_id, "sha256": attachment.file.sha256_hash, "context": "attempt"},
    )
    return create_download_response(attachment.file)


@login_required
def assessment_file_upload_view(request, assessment_id):
    """Upload course material files attached to an assessment.
    Who can use it: Course staff and Department Heads.
    Security: POST only; validates file magic bytes, MIME type, size cap, and hashes.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot access assessment materials.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    assessment = get_object_or_404(
        Assessment.objects.select_related("course__department"),
        id=assessment_id,
    )
    course = assessment.course

    if not (is_course_instructor(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    form = AssessmentFileUploadForm(request.POST, request.FILES)
    if form.is_valid():
        uploaded_file = form.cleaned_data["file"]
        try:
            stored_file = validate_and_save_upload(
                uploaded_file,
                request.user,
                request=request,
                log_context={"context": "assessment", "assessment_id": assessment.id},
            )
            AssessmentFile.objects.create(assessment=assessment, file=stored_file)
            messages.success(request, f"Attached {stored_file.original_filename} to assessment.")
        except ValidationError as e:
            if hasattr(e, "message"):
                error_message = str(e.message)
            else:
                error_message = str(e)
            messages.error(request, error_message)

    return redirect("kura:assessment_detail", assessment_id=assessment.id)


@login_required
def assessment_file_download_view(request, assessment_id, file_id):
    """Downloads files attached to an assessment.
    Who can use it: Course staff and enrolled students.
    Security: Students need an active enrollment in a published course and can download only after it opens.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot download assessment materials.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    assessment = get_object_or_404(
        Assessment.objects.select_related("course__department"),
        id=assessment_id,
    )
    course = assessment.course
    stored_file = get_object_or_404(StoredFile, id=file_id)

    # Verify file is attached to this assessment.
    get_object_or_404(AssessmentFile, assessment=assessment, file=stored_file)

    is_head = is_department_head(request.user, course.department)
    is_staff = is_course_staff(request.user, course)

    if not (is_head or is_staff):
        if not is_enrolled(request.user, course):
            raise PermissionDenied
        # Students see only published courses.
        if not student_can_see_course(request.user, course):
            raise PermissionDenied
        # Students cannot download before the assessment opens.
        if timezone.now() < assessment.opens_at:
            raise PermissionDenied

    # Record the authorized assessment-file download without logging its contents.
    log_security_event(
        request,
        "file.downloaded",
        {"file_id": stored_file.id, "sha256": stored_file.sha256_hash, "context": "assessment"},
    )
    return create_download_response(stored_file)


@login_required
def assessment_attempt_start_view(request, assessment_id):
    """Start a submission for an enrolled student.
    Who can use it: Enrolled students with remaining attempt allowances.
    Security: Validates enrollment, published course, opening window and max attempts under a row lock.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot start assessment attempts.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Lock the assessment before counting attempts, so two quick clicks cannot exceed the limit.
    with transaction.atomic():
        assessment = get_object_or_404(Assessment.objects.select_for_update(), id=assessment_id)
        course = assessment.course
        if not is_enrolled(request.user, course):
            raise PermissionDenied
        # Students see only published courses.
        if not student_can_see_course(request.user, course):
            raise PermissionDenied

        now = timezone.now()
        if now < assessment.opens_at or now > assessment.due_date:
            log_security_event(
                request,
                "attempt.start_blocked",
                {"assessment_id": assessment.id, "reason": "closed_window"},
                logging.WARNING,
            )
            messages.error(request, "This assessment is currently closed.")
            return redirect("kura:assessment_detail", assessment_id=assessment.id)
        existing_count = AssessmentAttempt.objects.filter(assessment=assessment, student=request.user).count()
        if existing_count >= assessment.max_attempts:
            log_security_event(
                request,
                "attempt.start_blocked",
                {"assessment_id": assessment.id, "reason": "max_attempts"},
                logging.WARNING,
            )
            messages.error(request, "You have reached the maximum allowed attempts for this assessment.")
            return redirect("kura:assessment_detail", assessment_id=assessment.id)

        # Create the attempt before releasing the row lock.
        attempt = AssessmentAttempt.objects.create(
            assessment=assessment,
            student=request.user,
            attempt_no=existing_count + 1,
            status=AttemptStatus.IN_PROGRESS,
            ip_address=get_client_ip(request),
            user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
        )
        # Record the new attempt only after it is safely stored.
        log_security_event(request, "attempt.started", {"assessment_id": assessment.id, "attempt_id": attempt.id})
    return redirect("kura:assessment_take", attempt_id=attempt.id)


@login_required
def assessment_take_view(request, attempt_id):
    """Show the submission page where a student uploads and removes files before submitting.
    Who can use it: The student who started the attempt.
    Security: Verifies attempt ownership and never changes an attempt on GET.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot submit work, even if enrolled in the course.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    attempt = get_object_or_404(
        AssessmentAttempt.objects.select_related("assessment__course"),
        id=attempt_id,
        student=request.user,
    )

    # GET must never submit an attempt; a submitted or late attempt shows its detail page instead.
    if attempt.status != AttemptStatus.IN_PROGRESS or timezone.now() >= attempt.assessment.due_date:
        return redirect("kura:attempt_detail", attempt_id=attempt.id)

    context = {
        "attempt": attempt,
        "assessment": attempt.assessment,
        "attempt_files": AttemptFile.objects.filter(attempt=attempt).select_related("file"),
        "file_form": AssessmentFileUploadForm(),
    }
    return render(request, "kura/assessments/assessment_take.html", context)


@login_required
def assessment_attempt_file_upload_view(request, attempt_id):
    """Upload a student submission file for an in-progress attempt.
    Who can use it: The student who started the attempt.
    Security: Validates the attempt is open and before the deadline; a database trigger also locks files on submit.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot upload assessment attempt files.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    attempt = get_object_or_404(AssessmentAttempt, id=attempt_id, student=request.user)

    form = AssessmentFileUploadForm(request.POST, request.FILES)
    if form.is_valid():
        try:
            # Lock the attempt so submission cannot seal it while this file is being added.
            with transaction.atomic():
                attempt = AssessmentAttempt.objects.select_for_update().select_related("assessment").get(
                    id=attempt.id, student=request.user
                )
                if attempt.status != AttemptStatus.IN_PROGRESS or timezone.now() >= attempt.assessment.due_date:
                    raise ValidationError("Files cannot be uploaded: attempt is closed or deadline has passed.")
                stored_file = validate_and_save_upload(
                    form.cleaned_data["file"],
                    request.user,
                    request=request,
                    log_context={"context": "attempt", "attempt_id": attempt.id},
                )
                AttemptFile.objects.create(attempt=attempt, file=stored_file)
            messages.success(request, f"Uploaded {stored_file.original_filename}.")
        except ValidationError as error:
            messages.error(request, str(getattr(error, "message", error)))

    return redirect("kura:assessment_take", attempt_id=attempt.id)


@login_required
def assessment_attempt_file_delete_view(request, attempt_id, file_id):
    """Remove a student submission file from an in-progress attempt.
    Who can use it: The student who started the attempt.
    Security: POST only; locks the attempt and permits deletion only while In_Progress and before the deadline.
    """
    if not can_access_learning_records(request.user):
        raise PermissionDenied
    if has_role(request.user, "Admin"):
        raise PermissionDenied
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    with transaction.atomic():
        attempt = get_object_or_404(
            AssessmentAttempt.objects.select_for_update().select_related("assessment"),
            id=attempt_id,
            student=request.user,
        )
        if attempt.status != AttemptStatus.IN_PROGRESS or timezone.now() >= attempt.assessment.due_date:
            messages.error(request, "Files cannot be removed: attempt is closed or deadline has passed.")
            return redirect("kura:attempt_detail", attempt_id=attempt.id)
        attachment = get_object_or_404(AttemptFile.objects.select_related("file"), attempt=attempt, file_id=file_id)
        stored_file = attachment.file
        file_sha = stored_file.sha256_hash
        attachment.delete()
        stored_file.delete()
        log_security_event(
            request,
            "file.deleted",
            {"file_id": file_id, "sha256": file_sha, "attempt_id": attempt.id},
        )
    messages.success(request, "Attached file removed.")
    return redirect("kura:assessment_take", attempt_id=attempt.id)


@login_required
def assessment_submit_view(request, attempt_id):
    """Submit an attempt, compute its submission hash and send it for marking.
    Who can use it: The student who started the attempt.
    Security: POST only; needs at least one file; computes the SHA-256 submission hash; locks further changes.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot submit assessment attempts.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    # Serialize submission with file uploads.
    with transaction.atomic():
        attempt = get_object_or_404(
            AssessmentAttempt.objects.select_for_update().select_related("assessment"),
            id=attempt_id,
            student=request.user,
        )
        if attempt.status != AttemptStatus.IN_PROGRESS:
            messages.warning(request, "This attempt has already been submitted.")
            return redirect("kura:attempt_detail", attempt_id=attempt.id)

        # A submission needs at least one file.
        if not AttemptFile.objects.filter(attempt=attempt).exists():
            messages.error(request, "Upload at least one file before submitting.")
            return redirect("kura:assessment_take", attempt_id=attempt.id)

        # Seal the attempt, its SHA-256 hash, and its asymmetric signature together inside atomic().
        attempt.submitted_at = timezone.now()
        attempt.late_by_seconds = max(0, int((attempt.submitted_at - attempt.assessment.due_date).total_seconds()))
        attempt.status = AttemptStatus.REQUIRES_MANUAL_GRADING
        attempt.submission_hash = compute_submission_hash(attempt)
        attempt.submission_signature = sign_payload(build_submission_payload(attempt))
        attempt.save()

        # Email a receipt: timestamp, integrity hash, asymmetric signature, verification key URL, and file SHA-256s.
        # The student or an external examiner can verify it independently.
        receipt_verify_url = f"{settings.SITE_URL.rstrip('/')}{reverse('kura:receipts_public_key')}"
        receipt_lines = [
            "Hello,",
            "",
            f"Kura received your submission for: {attempt.assessment.title}",
            f"Submitted at: {timezone.localtime(attempt.submitted_at).strftime('%d %b %Y, %H:%M:%S')}",
        ]
        if attempt.late_by_seconds > 0:
            receipt_lines.append(f"Late by: {attempt.late_by_display}")
        receipt_lines += [
            f"Submission integrity hash (SHA-256): {attempt.submission_hash}",
            f"Submission signature: {attempt.submission_signature}",
            f"Verify public key: {receipt_verify_url}",
        ]
        for attempt_file in AttemptFile.objects.filter(attempt=attempt).select_related("file"):
            receipt_lines.append(f"File: {attempt_file.file.original_filename}  SHA-256: {attempt_file.file.sha256_hash}")
        receipt_lines += ["", "Keep this email as your receipt. This is an automatic message from Kura."]
        queue_email(
            f"submission-receipt:{attempt.id}",
            request.user.email,
            f"Submission received: {attempt.assessment.title}",
            "\n".join(receipt_lines),
        )

    messages.success(request, f"Assessment submitted! Integrity Hash: {attempt.submission_hash[:16]}...")
    # Record the submission integrity hash without logging file names or scores.
    log_security_event(
        request,
        "attempt.submitted",
        {"attempt_id": attempt.id, "submission_hash": attempt.submission_hash},
    )
    return redirect("kura:attempt_detail", attempt_id=attempt.id)


@login_required
def attempt_detail_view(request, attempt_id):
    """Show a submission with its files, integrity hash and (once released) grade.
    Who can use it: The attempting student, Course staff, Department Heads.
    Security: IDOR guard, so students cannot inspect other students' attempts.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot view attempts or their marks.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    attempt = get_object_or_404(
        AssessmentAttempt.objects.select_related("assessment__course__department", "student"),
        id=attempt_id,
    )
    course = attempt.assessment.course

    is_head = is_department_head(request.user, course.department)
    is_staff = is_course_staff(request.user, course)

    # Only course staff/head or the attempting student can view this attempt.
    if not (is_head or is_staff or attempt.student_id == request.user.id):
        raise PermissionDenied

    # Students see only their released grade; staff see it in the gradebook.
    released_grade = None
    if not ((is_head or is_staff) and attempt.student_id != request.user.id):
        released_grade = Grade.objects.filter(
            attempt=attempt,
            student=request.user,
            status=GradeStatus.RELEASED,
        ).first()

    if attempt.student_id != request.user.id:
        log_security_event(
            request,
            "record.viewed",
            {"record_type": "assessment_attempt", "record_id": attempt.id},
        )

    attempt_files = AttemptFile.objects.filter(attempt=attempt).select_related("file")

    signature_valid = None
    signature_key_version = None
    submission_hash = getattr(attempt, "submission_hash", None)
    submission_signature = getattr(attempt, "submission_signature", "")
    if submission_hash and submission_signature:
        expected_hash = compute_submission_hash(attempt)
        signature_key_version = parse_signature_version(submission_signature)
        signature_valid = expected_hash == submission_hash and verify_payload(
            build_submission_payload(attempt),
            submission_signature,
        )

    context = {
        "attempt": attempt,
        "assessment": attempt.assessment,
        "is_staff": is_head or is_staff,
        "attempt_files": attempt_files,
        "released_grade": released_grade,
        "signature_valid": signature_valid,
        "signature_key_version": signature_key_version,
    }
    return render(request, "kura/assessments/attempt_detail.html", context)


# Grades & transcripts


@login_required
def course_grades_view(request, course_id):
    """Show grade rosters and status for course staff and instructors.
    Who can use it: Course staff and Department Heads (Admins are strictly denied).
    Security: Admins forbidden; restricts access to assigned course staff.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    course = get_object_or_404(Course.objects.select_related("department"), id=course_id)

    # Admins are strictly barred from viewing grade records.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    if not (is_course_staff(request.user, course) or is_department_head(request.user, course.department)):
        raise PermissionDenied

    grades = (
        Grade.objects.filter(assessment__course=course)
        .select_related("assessment", "student", "attempt")
        .order_by("-graded_at")
    )
    can_release = can_release_grades(request.user, course)
    course_results = CourseResult.objects.filter(course=course).select_related("student")

    # A staff member who is also a student must not see their own draft marks here.
    grades = grades.exclude(student=request.user)
    course_results = course_results.exclude(student=request.user)

    # Compute course gradebook summary counts before applying row filters.
    grade_stats = {
        "drafts": grades.filter(status=GradeStatus.DRAFT).count(),
        "finalized": grades.filter(status=GradeStatus.FINALIZED).count(),
        "released": grades.filter(status=GradeStatus.RELEASED).count(),
        "needs_marking": AssessmentAttempt.objects.filter(
            assessment__course=course,
            status=AttemptStatus.REQUIRES_MANUAL_GRADING,
        )
        .exclude(student=request.user)
        .count(),
    }

    filter_form = CourseGradesFilterForm(
        request.GET or None,
        assessments=Assessment.objects.filter(course=course).order_by("title"),
    )
    if filter_form.is_valid():
        search = filter_form.cleaned_data["q"]
        if search:
            grades = grades.filter(
                Q(student__first_name__icontains=search)
                | Q(student__last_name__icontains=search)
                | Q(student__email__icontains=search)
            )
        if filter_form.cleaned_data["assessment"]:
            grades = grades.filter(assessment=filter_form.cleaned_data["assessment"])
        if filter_form.cleaned_data["status"]:
            grades = grades.filter(status=filter_form.cleaned_data["status"])

    # Post-release change requests are decided only by this department's head, and never by the person who raised them (specification: no self-approval).
    pending_change_requests = GradeChangeRequest.objects.none()
    if is_department_head(request.user, course.department):
        pending_change_requests = (
            GradeChangeRequest.objects.filter(
                grade__assessment__course=course,
                status=ChangeRequestStatus.PENDING,
            )
            .exclude(requested_by=request.user)
            .exclude(grade__student=request.user)
            .select_related("grade__assessment", "grade__student", "requested_by")
            .order_by("created_at")
        )

    context = {
        "course": course,
        "grades": grades,
        "grade_stats": grade_stats,
        "filter_form": filter_form,
        "can_release": can_release,
        "can_enter_grade": is_course_staff(request.user, course)
        and (has_role(request.user, "Instructor") or has_role(request.user, "Teaching assistant")),
        # Finalizing needs a lead or co-instructor assignment; a TA assignment is not enough.
        "can_finalize_grade": is_course_instructor(request.user, course),
        "can_request_grade_change": is_course_instructor(request.user, course),
        "course_results": course_results,
        "pending_change_requests": pending_change_requests,
        "can_calculate_results": is_course_instructor(request.user, course),
    }
    return render(request, "kura/grades/course_grades.html", context)


@login_required
def grade_entry_view(request, attempt_id):
    """Enter or edit draft scores and feedback for an assessment attempt.
    Who can use it: Teaching Assistants and Course Instructors.
    Security: Creates draft grade and logs modification in GradeHistory audit ledger.
    Attempts still in progress cannot be graded.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    attempt = get_object_or_404(
        AssessmentAttempt.objects.select_related("assessment__course__department", "student"),
        id=attempt_id,
    )
    course = attempt.assessment.course

    if has_role(request.user, "Admin"):
        raise PermissionDenied

    # Only assigned instructors and teaching assistants may enter initial grades.
    if not is_course_staff(request.user, course) or not (
        has_role(request.user, "Instructor") or has_role(request.user, "Teaching assistant")
    ):
        raise PermissionDenied

    # A student cannot use a staff assignment to mark their own attempt.
    if attempt.student_id == request.user.id:
        raise PermissionDenied

    # Staff can only mark a submitted attempt; marking one still in progress would be overwritten when it is submitted.
    if attempt.status == AttemptStatus.IN_PROGRESS:
        raise PermissionDenied

    existing_grade = Grade.objects.filter(attempt=attempt).first()
    initial_score = None
    initial_feedback = ""
    if existing_grade:
        initial_score = existing_grade.score
        initial_feedback = existing_grade.feedback

    form = GradeEntryForm(request.POST or None, initial={"score": initial_score, "feedback": initial_feedback})

    # A manual score must fit within the assessment's configured maximum.
    if request.method == "POST" and form.is_valid() and form.cleaned_data["score"] > attempt.assessment.max_score:
        form.add_error("score", "Score cannot exceed the assessment maximum.")

    if request.method == "POST" and form.is_valid():
        new_score = form.cleaned_data["score"]
        # Lock the attempt and existing grade so finalization cannot race this update.
        with transaction.atomic():
            AssessmentAttempt.objects.select_for_update().get(id=attempt.id)
            existing_grade = Grade.objects.select_for_update().filter(attempt=attempt).first()
            if existing_grade and existing_grade.status != GradeStatus.DRAFT:
                messages.error(request, "Only draft grades can be edited here.")
                return redirect("kura:course_grades", course_id=course.id)
            old_score = None
            old_status = None
            if existing_grade:
                old_score = existing_grade.score
                old_status = existing_grade.status
            grade, _ = Grade.objects.update_or_create(
                attempt=attempt,
                defaults={
                    "assessment": attempt.assessment,
                    "student": attempt.student,
                    "grader": request.user,
                    "score": new_score,
                    # The feedback text is stored with the draft but never logged.
                    "feedback": form.cleaned_data["feedback"].strip(),
                    "status": GradeStatus.DRAFT,
                },
            )

            GradeHistory.objects.create(
                grade=grade,
                old_score=old_score,
                new_score=new_score,
                old_status=old_status,
                new_status=GradeStatus.DRAFT,
                changed_by=request.user,
                reason="Manual grade entry / review update.",
            )

        messages.success(request, f"Draft grade saved for {attempt.student.email}.")
        # Record the grade entry without including the numeric score.
        log_security_event(
            request,
            "grade.entered",
            {
                "grade_id": grade.id,
                "assessment_id": attempt.assessment_id,
                "student_id": attempt.student_id,
            },
        )
        return redirect("kura:course_grades", course_id=course.id)

    if request.method == "POST":
        log_invalid_form(request, form)

    attempt_files = AttemptFile.objects.filter(attempt=attempt).select_related("file")
    return render(
        request,
        "kura/grades/grade_entry.html",
        {
            "form": form,
            "attempt": attempt,
            "existing_grade": existing_grade,
            "attempt_files": attempt_files,
        },
        status=400 if request.method == "POST" else 200,
    )


@login_required
def grade_finalize_view(request, grade_id):
    """Finalize a draft grade in preparation for student release.
    Who can use it: Instructors assigned to the course.
    Security: Checks the instructor role and course, locks the draft, and logs the change.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot access or change grade records.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    # Only instructors may finalize grades, even when the grade is hidden by database row security.
    if not has_role(request.user, "Instructor"):
        raise PermissionDenied

    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    grade = get_object_or_404(
        Grade.objects.select_related("assessment__course__department"),
        id=grade_id,
    )
    course = grade.assessment.course

    # A student cannot finalize their own grade through a staff assignment.
    if grade.student_id == request.user.id:
        raise PermissionDenied

    # Only a lead or co-instructor assigned to this course may finalize a grade.
    # The spec bars teaching assistants from finalizing, even if they also hold the Instructor role.
    if not is_course_instructor(request.user, course):
        raise PermissionDenied

    # Lock the row and check its current status before changing it and its history.
    with transaction.atomic():
        grade = Grade.objects.select_for_update().get(id=grade_id)
        if grade.status != GradeStatus.DRAFT:
            messages.error(request, "Only draft grades can be finalized.")
            return redirect("kura:course_grades", course_id=course.id)
        old_status = grade.status
        old_score = grade.score
        grade.status = GradeStatus.FINALIZED
        grade.finalized_by = request.user
        grade.finalized_at = timezone.now()
        grade.finalization_signature = sign_payload(
            build_grade_payload(
                grade,
                status=GradeStatus.FINALIZED,
                actor_id=request.user.id,
                at=grade.finalized_at,
            )
        )
        grade.save(update_fields=["status", "finalized_by", "finalized_at", "finalization_signature"])

        GradeHistory.objects.create(
            grade=grade,
            old_score=old_score,
            new_score=grade.score,
            old_status=old_status,
            new_status=GradeStatus.FINALIZED,
            changed_by=request.user,
            reason="Grade finalized by instructor.",
        )

    messages.success(request, f"Grade for {grade.student.email} finalized.")
    log_security_event(
        request,
        "grade.finalized",
        {
            "grade_id": grade.id,
            "assessment_id": grade.assessment_id,
            "student_id": grade.student_id,
        },
    )
    return redirect("kura:course_grades", course_id=course.id)


@login_required
def grade_release_view(request, grade_id):
    """Release a finalized grade to the student with step-up MFA verification.
    Who can use it: Instructors assigned to the course with can_release_grades=True.
    Security: Checks permission; enforces step-up OTP token (or a recovery code, compared
    by keyed hash and used once); grade must be finalized.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    grade = get_object_or_404(
        Grade.objects.select_related("assessment__course__department"),
        id=grade_id,
    )
    course = grade.assessment.course

    if grade.student_id == request.user.id or not can_release_grades(request.user, course):
        raise PermissionDenied

    if grade.status != GradeStatus.FINALIZED:
        messages.error(request, "Only finalized grades can be released.")
        return redirect("kura:course_grades", course_id=course.id)

    form = GradeReleaseForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        token = form.cleaned_data["otp_token"].strip()

        # Step-up authentication: verify OTP or recovery code across all confirmed devices (P14).
        is_verified = verify_second_factor(request.user, token) is not None

        if not is_verified:
            log_security_event(
                request,
                "grade.release_mfa_failed",
                {"grade_id": grade.id},
                logging.WARNING,
            )
            messages.error(request, "Invalid MFA security token for grade release authorization.")
            return render(request, "kura/grades/grade_release.html", {"form": form, "grade": grade}, status=400)

        # Lock the grade row inside atomic() and re-verify FINALIZED before releasing (P2).
        with transaction.atomic():
            grade = Grade.objects.select_for_update().select_related(
                "assessment__course__department", "student"
            ).get(id=grade.id)
            if grade.status != GradeStatus.FINALIZED:
                messages.error(request, "Only finalized grades can be released.")
                return redirect("kura:course_grades", course_id=course.id)

            old_status = grade.status
            grade.status = GradeStatus.RELEASED
            grade.released_by = request.user
            grade.released_at = timezone.now()
            grade.release_signature = sign_payload(
                build_grade_payload(
                    grade,
                    status=GradeStatus.RELEASED,
                    actor_id=request.user.id,
                    at=grade.released_at,
                )
            )
            grade.save(update_fields=["status", "released_by", "released_at", "release_signature"])

            GradeHistory.objects.create(
                grade=grade,
                old_score=grade.score,
                new_score=grade.score,
                old_status=old_status,
                new_status=GradeStatus.RELEASED,
                changed_by=request.user,
                reason="Grade released to student with MFA verification.",
            )

            # Tell the student a grade is ready.
            # No score in the email: they log in to see it.
            grades_link = settings.SITE_URL + reverse("kura:student_grades")
            queue_email(
                f"grade-released:{grade.id}",
                grade.student.email,
                f"Grade released: {grade.assessment.title}",
                f"Hello,\n\nA grade has been released for: {grade.assessment.title}\n\n"
                f"Log in to Kura to see it:\n{grades_link}\n\n"
                "This is an automatic message from Kura. Please do not reply.",
            )

        messages.success(request, f"Grade for {grade.student.email} released successfully.")
        log_security_event(
            request,
            "grade.released",
            {
                "grade_id": grade.id,
                "assessment_id": grade.assessment_id,
                "student_id": grade.student_id,
            },
        )
        return redirect("kura:course_grades", course_id=course.id)

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/grades/grade_release.html",
        {"form": form, "grade": grade},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def student_grades_view(request):
    """Show released assessment grades for the logged-in student.
    Who can use it: Students.
    Security: Strictly filters by status=RELEASED and student=request.user (IDOR defense).
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # An Admin role must not grant access to marks, even alongside a Student role.
    if has_role(request.user, "Admin") or not has_role(request.user, "Student"):
        raise PermissionDenied

    # Students strictly see only their own released grades.
    released_grades = (
        Grade.objects.filter(
            student=request.user,
            status=GradeStatus.RELEASED,
        )
        .select_related("assessment__course")
        .order_by("-released_at")
    )

    return render(request, "kura/grades/student_grades.html", {"grades": released_grades})


@login_required
def grade_change_request_create_view(request, grade_id):
    """Submit a formal request to alter an already released grade.
    Who can use it: Course instructors.
    Security: Restricted to released grades; enforces one pending request per grade.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot access grades through change requests.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    grade = get_object_or_404(
        Grade.objects.select_related("assessment__course__department", "student"),
        id=grade_id,
    )
    course = grade.assessment.course

    # A student cannot manage their own grade through a staff assignment.
    if grade.student_id == request.user.id:
        raise PermissionDenied

    if not is_course_instructor(request.user, course):
        raise PermissionDenied

    if grade.status != GradeStatus.RELEASED:
        messages.error(request, "Grade change requests only apply to already released grades.")
        return redirect("kura:course_grades", course_id=course.id)

    if GradeChangeRequest.objects.filter(grade=grade, status=ChangeRequestStatus.PENDING).exists():
        messages.warning(request, "A pending change request already exists for this grade.")
        return redirect("kura:course_grades", course_id=course.id)

    form = GradeChangeRequestForm(
        request.POST or None,
        max_score=getattr(grade.assessment, "max_score", None),
        initial={"proposed_score": grade.score},
    )

    if request.method == "POST" and form.is_valid():
        proposed = form.cleaned_data["proposed_score"]
        reason = form.cleaned_data["reason"].strip()

        change_request = GradeChangeRequest.objects.create(
            grade=grade,
            requested_by=request.user,
            current_score=grade.score,
            proposed_score=proposed,
            assessment_max_score=grade.assessment.max_score,
            reason=reason,
            status=ChangeRequestStatus.PENDING,
        )
        # Record the request ID and decision state, never the proposed score or reason.
        log_security_event(
            request,
            "grade.change_requested",
            {"request_id_obj": change_request.id, "decision": change_request.status},
        )
        messages.success(request, "Grade change request submitted for Department Head approval.")
        return redirect("kura:course_grades", course_id=course.id)

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/grades/change_request_create.html",
        {"form": form, "grade": grade},
        status=400 if request.method == "POST" else 200,
    )


@login_required
def grade_change_request_review_view(request, request_id):
    """Department Head decision on a post-release grade change request.
    Who can use it: Department Head of the course's department.
    Security: Enforces no self-approval; a decision needs a fresh second factor
    (ACL-05); on approval, updates grade and logs GradeHistory.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot review requests containing grades.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    change_request = get_object_or_404(
        GradeChangeRequest.objects.select_related(
            "grade__assessment__course__department", "requested_by"
        ),
        id=request_id,
    )
    course = change_request.grade.assessment.course
    dept = course.department

    # A student cannot review a change to their own grade.
    if change_request.grade.student_id == request.user.id:
        raise PermissionDenied

    if not is_department_head(request.user, dept):
        raise PermissionDenied

    # Security rule from spec: no self-approval.
    if change_request.requested_by_id == request.user.id:
        raise PermissionDenied

    # Only pending change requests can be reviewed or decided (M1).
    if change_request.status != ChangeRequestStatus.PENDING:
        raise Http404

    # ACL-05: changing a released grade needs a fresh second factor, the same as releasing it, so a stolen session cookie alone cannot change it.
    if request.method == "POST" and not has_fresh_second_factor(request):
        return redirect_to_reauth(
            request, reverse("kura:grade_change_request_review", kwargs={"request_id": change_request.id})
        )

    form = GradeChangeRequestReviewForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        decision = form.cleaned_data["decision"]
        review_note = form.cleaned_data["review_note"].strip()

        with transaction.atomic():
            # Lock and require status=PENDING inside atomic() so a decided request cannot be re-decided (M1).
            change_request = get_object_or_404(
                GradeChangeRequest.objects.select_for_update().select_related("grade__assessment", "requested_by"),
                id=request_id,
                status=ChangeRequestStatus.PENDING,
            )
            if decision == ChangeRequestStatus.APPROVED:
                try:
                    change_request.clean()
                except ValidationError:
                    messages.error(
                        request,
                        f"Proposed score exceeds the assessment maximum ({change_request.grade.assessment.max_score}).",
                    )
                    return render(
                        request,
                        "kura/grades/change_request_review.html",
                        {"form": form, "change_request": change_request},
                        status=400,
                    )
            change_request.status = decision
            change_request.reviewed_by = request.user
            change_request.review_note = review_note
            change_request.reviewed_at = timezone.now()
            change_request.save()

            # Record the decision without logging review notes or score values.
            log_security_event(
                request,
                "grade.change_decided",
                {"request_id_obj": change_request.id, "decision": decision},
            )

            if decision == ChangeRequestStatus.APPROVED:
                grade = Grade.objects.select_for_update().get(id=change_request.grade_id)
                old_score = grade.score
                grade.score = change_request.proposed_score
                # Re-sign the released grade decision by the approving head so grade integrity stays verifiable.
                grade.released_by = request.user
                grade.released_at = change_request.reviewed_at
                grade.release_signature = sign_payload(
                    build_grade_payload(
                        grade,
                        status=GradeStatus.RELEASED,
                        actor_id=request.user.id,
                        at=grade.released_at,
                        score=grade.score,
                    )
                )
                grade.save(update_fields=["score", "released_by", "released_at", "release_signature"])

                GradeHistory.objects.create(
                    grade=grade,
                    old_score=old_score,
                    new_score=grade.score,
                    old_status=GradeStatus.RELEASED,
                    new_status=GradeStatus.RELEASED,
                    changed_by=change_request.requested_by,
                    approved_by=request.user,
                    reason=change_request.reason,
                    change_request=change_request,
                )

                # Keep any existing CourseResult (including RELEASED) in sync with the approved grade change (M2).
                course_result = CourseResult.objects.select_for_update().filter(
                    course=course, student_id=grade.student_id
                ).first()
                if course_result is not None:
                    new_final_score = calculate_student_course_score(course, grade.student)
                    if new_final_score != course_result.final_score:
                        course_result.final_score = new_final_score
                        course_result.save(update_fields=["final_score"])
                        log_security_event(
                            request,
                            "course.result.recalculated",
                            {
                                "course_id": course.id,
                                "result_id": course_result.id,
                                "change_request_id": change_request.id,
                            },
                        )

        messages.success(request, f"Grade change request {decision.lower()} successfully.")
        return redirect("kura:course_grades", course_id=course.id)

    if request.method == "POST":
        log_invalid_form(request, form)

    return render(
        request,
        "kura/grades/change_request_review.html",
        {"form": form, "change_request": change_request},
        status=400 if request.method == "POST" else 200,
    )


def calculate_student_course_score(course, student):
    """Compute a student's average percentage score over their released grades in a course."""
    released_grades = list(
        Grade.objects.filter(
            assessment__course=course,
            student=student,
            status=GradeStatus.RELEASED,
        ).select_related("assessment")
    )
    if not released_grades:
        return None

    # Clamp each grade percentage to 100 before averaging so one inflated score cannot mask others.
    total_pct = sum(
        min(Decimal("100"), (g.score / g.assessment.max_score) * Decimal("100"))
        for g in released_grades
    )
    average = total_pct / len(released_grades)
    return min(Decimal("100.00"), max(Decimal("0.00"), average.quantize(Decimal("0.01"))))


@login_required
def course_result_calculate_view(request, course_id):
    """Calculate course results (average of released grades) for every enrolled student.
    Who can use it: Course instructors and Department Heads.
    Security: Only aggregates released grades; enforces final_score 0 to 100 constraint.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Administrators cannot calculate results from grades.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    # Calculating results changes records and therefore requires a POST.
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    course = get_object_or_404(Course.objects.select_related("department"), id=course_id)

    if not is_course_instructor(request.user, course):
        raise PermissionDenied

    enrollments = Enrollment.objects.filter(course=course, status=EnrollmentStatus.ACTIVE).select_related("student")

    calculated_count = 0
    with transaction.atomic():
        # Serialize result calculation and release for this course.
        Course.objects.select_for_update().get(id=course.id)
        for enr in enrollments:
            student = enr.student
            # Released results are already on transcripts and must never be overwritten.
            if CourseResult.objects.filter(course=course, student=student, status=GradeStatus.RELEASED).exists():
                continue
            final_val = calculate_student_course_score(course, student)
            if final_val is None:
                continue

            CourseResult.objects.update_or_create(
                course=course,
                student=student,
                defaults={
                    "final_score": final_val,
                    "status": GradeStatus.DRAFT,
                },
            )
            calculated_count += 1

    log_security_event(
        request,
        "course.result.calculated",
        {"course_id": course.id, "count": calculated_count},
    )
    messages.success(request, "Course results calculated from released grades.")
    return redirect("kura:course_grades", course_id=course.id)


@login_required
def course_result_release_view(request, course_id):
    """Release cumulative course results to students.
    Who can use it: Instructors with can_release_grades=True.
    Security: Requires grade release authorization and a fresh second factor
    (ACL-05); recalculates unreleased results from released grades, then marks them released.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    if request.method not in ("GET", "POST"):
        return HttpResponseNotAllowed(["GET", "POST"])

    course = get_object_or_404(Course, id=course_id)

    if not can_release_grades(request.user, course):
        raise PermissionDenied

    if request.method == "GET":
        enrollments = Enrollment.objects.filter(course=course, status=EnrollmentStatus.ACTIVE).select_related("student")
        pending_releases = []
        for enr in enrollments:
            if CourseResult.objects.filter(course=course, student=enr.student, status=GradeStatus.RELEASED).exists():
                continue
            score = calculate_student_course_score(course, enr.student)
            if score is None:
                continue
            pending_releases.append({"student": enr.student, "final_score": score})
        return render(
            request,
            "kura/grades/course_result_release_confirm.html",
            {"course": course, "pending_releases": pending_releases},
        )

    # ACL-05: releasing a whole course's results needs a fresh second factor, the same as releasing a single grade.
    if not has_fresh_second_factor(request):
        return redirect_to_reauth(request, reverse("kura:course_grades", kwargs={"course_id": course.id}))

    # Use the same course lock as calculation so the two actions cannot race.
    with transaction.atomic():
        Course.objects.select_for_update().get(id=course.id)
        # Recalculate drafts so grades released since the last calculation are included.
        enrollments = Enrollment.objects.filter(course=course, status=EnrollmentStatus.ACTIVE).select_related("student")
        eligible_student_ids = []
        for enr in enrollments:
            # Released results are already on transcripts and must never be overwritten.
            if CourseResult.objects.filter(course=course, student=enr.student, status=GradeStatus.RELEASED).exists():
                continue
            score = calculate_student_course_score(course, enr.student)
            if score is None:
                continue
            eligible_student_ids.append(enr.student_id)
            CourseResult.objects.update_or_create(
                course=course,
                student=enr.student,
                defaults={
                    "final_score": score,
                    "status": GradeStatus.DRAFT,
                },
            )
        now = timezone.now()
        released_count = (
            CourseResult.objects.filter(
                course=course,
                student_id__in=eligible_student_ids,
                student__enrollments__course=course,
                student__enrollments__status=EnrollmentStatus.ACTIVE,
            )
            .exclude(status=GradeStatus.RELEASED)
            .update(
                status=GradeStatus.RELEASED,
                finalized_by=request.user,
                finalized_at=now,
                released_at=now,
            )
        )
    log_security_event(
        request,
        "course.result.released",
        {"course_id": course.id, "count": released_count},
    )
    messages.success(request, "Course results released to transcripts.")
    return redirect("kura:course_grades", course_id=course.id)


@login_required
def student_transcript_view(request):
    """Show the official academic transcript for the student.
    Who can use it: Students.
    Security: Strictly filters CourseResult by student=request.user and status=RELEASED.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # An Admin role must not grant access to results through a Student role.
    if has_role(request.user, "Admin") or not has_role(request.user, "Student"):
        raise PermissionDenied

    results = (
        CourseResult.objects.filter(
            student=request.user,
            status=GradeStatus.RELEASED,
        )
        .select_related("course__department")
        .order_by("-course__academic_year", "course__semester")
    )

    student_profile = StudentProfile.objects.filter(user=request.user).first()

    return render(
        request,
        "kura/grades/transcript.html",
        {
            "results": results,
            "student_profile": student_profile,
        },
    )


def safe_csv_cell(value):
    """Neutralizes spreadsheet formula prefixes before writing a CSV cell."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@login_required
def department_reports_view(request, department_id):
    """Institutional reporting dashboard for Department Heads, with CSV export.
    Who can use it: Department Heads for their own department.
    Security: Cross-department access strictly forbidden; CSV cells neutralize formula prefixes.
    """
    # Admins and Registrars cannot access instructional content or grades.
    if not can_access_learning_records(request.user):
        raise PermissionDenied

    # Department reports include marks, so administrators cannot view them.
    if has_role(request.user, "Admin"):
        raise PermissionDenied

    department = get_object_or_404(Department, id=department_id)

    if not is_department_head(request.user, department):
        raise PermissionDenied

    courses = list(Course.objects.filter(department=department).order_by("code"))
    enrollment_counts = dict(
        Enrollment.objects.filter(course__department=department, status=EnrollmentStatus.ACTIVE)
        .values_list("course_id")
        .annotate(total=Count("id"))
    )
    released_avgs = dict(
        CourseResult.objects.filter(course__department=department, status=GradeStatus.RELEASED)
        .values_list("course_id")
        .annotate(avg=Avg("final_score"))
    )
    course_rows = []
    for c in courses:
        c_avg = released_avgs.get(c.id)
        course_rows.append(
            {
                "course": c,
                "active_enrollments": enrollment_counts.get(c.id, 0),
                "avg_score": round(c_avg, 2) if c_avg is not None else None,
            }
        )

    enrollment_count = sum(row["active_enrollments"] for row in course_rows)
    results = CourseResult.objects.filter(course__department=department, status=GradeStatus.RELEASED)
    avg_score = None
    if results.exists():
        avg_score = sum(r.final_score for r in results) / results.count()

    rounded_average = round(avg_score, 2) if avg_score is not None else None

    if request.GET.get("format") == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "Course Code",
                "Course Title",
                "Semester",
                "Academic Year",
                "Published",
                "Active Enrollments",
                "Average Released Result (%)",
            ]
        )
        for row in course_rows:
            c = row["course"]
            writer.writerow(
                [
                    safe_csv_cell(c.code),
                    safe_csv_cell(c.title),
                    safe_csv_cell(c.semester),
                    c.academic_year,
                    "Published" if c.is_published else "Draft",
                    row["active_enrollments"],
                    row["avg_score"] if row["avg_score"] is not None else "",
                ]
            )
        log_security_event(
            request,
            "report.exported",
            {"department_id": department.id, "row_count": len(course_rows)},
        )
        response = HttpResponse(buffer.getvalue(), content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="{department.code.lower()}_report.csv"'
        response["X-Content-Type-Options"] = "nosniff"
        response["Cache-Control"] = "no-store"
        return response

    context = {
        "department": department,
        "courses": courses,
        "course_rows": course_rows,
        "enrollment_count": enrollment_count,
        "avg_score": rounded_average,
    }
    return render(request, "kura/grades/department_report.html", context)
