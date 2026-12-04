"""Shared security logging and tamper-evident HMAC log-chain helpers.

Writes structured logfmt records to the kura.security logger and provides
secret-redaction filtering for django.request logs. Shared by views,
middleware, management commands, and the Vault database backend without
creating circular imports.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
from datetime import datetime, timezone

from django.conf import settings
from django.utils.crypto import salted_hmac


class RedactSecretsFilter(logging.Filter):
    """Redact bearer tokens and query secrets from django.request log records.

    Attached to the django.request logger in config/settings.py so password
    reset paths and sensitive query parameters are scrubbed before reaching
    Docker stdout and Loki.

    Security:
        Prevents credential and token leakage in HTTP request logs.
    """

    # Compiled patterns matching password-reset path tokens and sensitive query parameters.
    _PATTERNS = [
        re.compile(r"(/password/reset/)([^/]+)(/)"),
        re.compile(r"(token=)([^&\s]+)"),
        re.compile(r"(uid=)([^&\s]+)"),
        re.compile(r"(code=)([^&\s]+)"),
    ]

    def filter(self, record):
        """Scrub matching secret patterns from record.msg in place.

        Args:
            record: logging.LogRecord emitted by django.request.

        Returns:
            Always True so the sanitized log record continues to the handler.
        """
        msg = record.getMessage()
        for pat in self._PATTERNS:
            msg = pat.sub(r"\1<redacted>\3" if pat.groups == 3 else r"\1<redacted>", msg)
        record.msg = msg
        record.args = ()
        return True

# Logger configured in config/settings.py to emit structured security events to stdout.
security_logger = logging.getLogger("kura.security")

# Detail keys redacted to "<redacted>" before any security log line is written.
REDACTED_LOG_KEYS = frozenset(
    {
        "password",
        "new_password",
        "old_password",
        "token",
        "otp_token",
        "otp_code",
        "recovery_code",
        "secret",
        "mfa_secret",
        "session_key",
        "sessionid",
        "csrftoken",
        "__Host-kura_session",
        "__host-kura_session",
        "__Host-kura_csrftoken",
        "__host-kura_csrftoken",
        "encryption_key",
        "data_key",
        "wrapped_key",
        "nonce",
        "score",
        "proposed_score",
        "justification",
        "email",
        "filename",
    }
)


def hash_login_identifier(email):
    """Return a 16-hex keyed hash of a normalized email for login correlation.

    Uses Django's salted_hmac with SHA-256 so CrowdSec and analysts can
    correlate repeated login failures without writing plaintext email addresses
    into security logs.

    Who can use it:
        Authentication views in kura.views when logging login failures.
    Security:
        Pseudonymizes login identifiers in audit logs to avoid PII disclosure.

    Args:
        email: Submitted email string or None.

    Returns:
        A 16-character lowercase hexadecimal digest string.
    """
    normalized = (email or "").strip().lower()
    return salted_hmac("kura.login_identifier", normalized, algorithm="sha256").hexdigest()[:16]


def get_client_ip(request):
    """Return the validated IP address of the HTTP client.

    Reads REMOTE_ADDR from request.META and, only when
    settings.TRUST_PROXY_IP_HEADER is True, parses HTTP_X_REAL_IP set by the
    Coraza WAF proxy. Used by session tracking, rate-limit middleware,
    attendance, assessment lab checks, and django-axes.

    Who can use it:
        Views, middleware, and django-axes (AXES_CLIENT_IP_CALLABLE).
    Security:
        Ignores X-Real-IP unless TRUST_PROXY_IP_HEADER is enabled, and validates
        the header with ipaddress.ip_address so forged or malformed headers
        fall back to REMOTE_ADDR.

    Args:
        request: Current Django HttpRequest.

    Returns:
        Canonical IPv4 or IPv6 address string.
    """
    # Read the direct peer address (the Coraza WAF container in production).
    remote_addr = request.META.get("REMOTE_ADDR") or "127.0.0.1"

    # Ignore proxy headers when Gunicorn is not behind the mTLS-authenticated WAF.
    if not settings.TRUST_PROXY_IP_HEADER:
        return remote_addr

    # Parse X-Real-IP from the WAF and fall back to REMOTE_ADDR if it is not a valid IP.
    header_value = request.META.get("HTTP_X_REAL_IP", "").strip()
    try:
        return str(ipaddress.ip_address(header_value))
    except ValueError:
        return remote_addr


def log_security_event(request, event, details, level=logging.INFO, include_actor=True):
    """Write a redacted, HMAC-chained logfmt security event to kura.security.

    Formats request metadata (client IP, actor_user_id, request_id, redacted
    path, HTTP method) plus sorted detail fields, appends the per-worker
    sequence number and chained HMAC tag, and emits the line to stdout for
    Alloy, Loki, and CrowdSec.

    Who can use it:
        Views, middleware, management commands, and the database backend.
    Security:
        Audit logging with secret-key redaction, password-reset URL scrubbing,
        and per-worker HMAC-SHA256 tamper-evident chaining.

    Args:
        request: Current Django HttpRequest, or None for background commands.
        event: Dot-delimited security event name (for example "auth.login.failed").
        details: Dictionary of event-specific key-value fields.
        level: Python logging level integer. Defaults to logging.INFO.
        include_actor: When False, skips reading request.user so outage
            handlers do not touch PostgreSQL.
    """
    # Reuse the proxy's 32-hex X-Request-Id when valid; otherwise generate and cache one on request.
    request_id = "-"
    if request is not None:
        received_request_id = request.META.get("HTTP_X_REQUEST_ID", "")
        if re.fullmatch(r"[0-9a-f]{32}", received_request_id):
            request_id = received_request_id
        else:
            cached_request_id = getattr(request, "_kura_request_id", None)
            if not cached_request_id:
                cached_request_id = secrets.token_hex(16)
                request._kura_request_id = cached_request_id
            request_id = cached_request_id

    # Scrub password-reset bearer tokens from the logged request path.
    path = "-"
    if request is not None:
        path = re.sub(r"^/password/reset/[^/]+/", "/password/reset/<redacted>/", request.path)

    # Assemble the logfmt prefix fields with JSON-escaped values for safe parsing in Loki and CrowdSec.
    parts = ["event=" + json.dumps(str(event))]
    if request is not None:
        actor_user_id = "-"
        if include_actor:
            actor_user_id = "anonymous"
            if hasattr(request, "user") and request.user.is_authenticated:
                actor_user_id = str(request.user.id)
        parts.extend(
            [
                "ip=" + json.dumps(get_client_ip(request)),
                "actor_user_id=" + json.dumps(actor_user_id),
                "request_id=" + json.dumps(request_id),
                "path=" + json.dumps(path),
                "method=" + json.dumps(request.method),
            ]
        )

    # Sort detail keys, replace sensitive keys with "<redacted>", and truncate long values to 500 chars.
    for key in sorted(details):
        key_name = str(key)
        raw_value = "<redacted>" if key_name in REDACTED_LOG_KEYS else str(details[key])[:500]
        value = json.dumps(raw_value)
        parts.append(key_name + "=" + value)

    # Append worker PID, sequence number, and chained HMAC-SHA256 tag after event/ip/details.
    chained_line = _chain_security_line(" ".join(parts))
    security_logger.log(level, chained_line)


# Thread lock and per-process state for the HMAC-SHA256 log chain.
_CHAIN_LOCK = threading.Lock()
_CHAIN_STATE = {"pid": None, "seq": 0, "prev_mac": ""}


def _get_log_hmac_key_bytes():
    """Return UTF-8 key bytes for HMAC-SHA256 log chaining.

    Reads settings.LOG_HMAC_KEY and falls back to a domain-separated HMAC
    derived from settings.SECRET_KEY when LOG_HMAC_KEY is empty.

    Returns:
        Key material encoded as UTF-8 bytes.
    """
    raw_key = getattr(settings, "LOG_HMAC_KEY", "") or ""
    if not raw_key:
        raw_key = hmac.new(settings.SECRET_KEY.encode("utf-8"), b"kura-log-hmac-v1", hashlib.sha256).hexdigest()
    return raw_key.encode("utf-8")


def reset_log_chain_for_tests():
    """Reset the in-memory per-process log chain state for unit tests.

    Clears pid, seq, and prev_mac under _CHAIN_LOCK so tests can verify
    chain initialization and tamper detection deterministically.
    """
    with _CHAIN_LOCK:
        _CHAIN_STATE["pid"] = None
        _CHAIN_STATE["seq"] = 0
        _CHAIN_STATE["prev_mac"] = ""


def _init_chain_for_pid_locked(pid, key_bytes):
    """Initialize log chain state for pid and emit the seq=0 anchor record.

    Must be called while holding _CHAIN_LOCK. Emits a log.chain.start event to
    kura.security so verify_log_chain can validate subsequent lines from this
    worker process.

    Args:
        pid: Operating system process ID of the current worker.
        key_bytes: HMAC-SHA256 key bytes from _get_log_hmac_key_bytes().
    """
    boot_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    seed_mac = hmac.new(key_bytes, f"start:{pid}:{boot_iso}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    start_without_mac = f'event="log.chain.start" boot={json.dumps(boot_iso)} worker={pid} seq=0'
    start_mac = hmac.new(key_bytes, f"{seed_mac}|{start_without_mac}".encode("utf-8"), hashlib.sha256).hexdigest()[
        :32
    ]
    security_logger.log(logging.INFO, f'{start_without_mac} mac="{start_mac}"')
    _CHAIN_STATE["pid"] = pid
    _CHAIN_STATE["seq"] = 1
    _CHAIN_STATE["prev_mac"] = start_mac


def ensure_log_chain_started():
    """Emit the seq=0 log.chain.start record once per worker process.

    Called from KuraConfig.ready() during Django startup so each Gunicorn
    worker starts a fresh HMAC chain anchored to its PID.
    """
    key_bytes = _get_log_hmac_key_bytes()
    pid = os.getpid()
    with _CHAIN_LOCK:
        if _CHAIN_STATE["pid"] != pid:
            _init_chain_for_pid_locked(pid, key_bytes)


def _chain_security_line(base_line):
    """Append worker PID, monotonic sequence number, and chained HMAC to a log line.

    Computes a 32-hex HMAC-SHA256 over the previous MAC and the new logfmt
    line under _CHAIN_LOCK, updating _CHAIN_STATE for the next event.

    Args:
        base_line: Formatted logfmt string without worker, seq, or mac fields.

    Returns:
        Complete logfmt string ending with worker, seq, and mac fields.
    """
    key_bytes = _get_log_hmac_key_bytes()
    pid = os.getpid()
    with _CHAIN_LOCK:
        if _CHAIN_STATE["pid"] != pid:
            _init_chain_for_pid_locked(pid, key_bytes)

        seq = _CHAIN_STATE["seq"]
        line_without_mac = f"{base_line} worker={pid} seq={seq}"
        mac = hmac.new(
            key_bytes, f"{_CHAIN_STATE['prev_mac']}|{line_without_mac}".encode("utf-8"), hashlib.sha256
        ).hexdigest()[:32]
        _CHAIN_STATE["seq"] = seq + 1
        _CHAIN_STATE["prev_mac"] = mac
        return f'{line_without_mac} mac="{mac}"'


def log_invalid_form(request, form):
    """Log a form validation failure with only the form class and invalid field names.

    Emits an input.invalid WARNING event to kura.security without recording
    any user-submitted field values.

    Who can use it:
        Views in kura.views that validate authentication, privacy, or admin forms.
    Security:
        Audit logging without leaking typed passwords, emails, or free text.

    Args:
        request: Current Django HttpRequest.
        form: Bound Django Form instance with populated errors.
    """
    log_security_event(
        request,
        "input.invalid",
        {"form": form.__class__.__name__, "fields": sorted(form.errors.keys())},
        logging.WARNING,
    )
