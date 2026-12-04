"""Cryptographic signing and verification for submission receipts and grade decisions.

Talks to HashiCorp Vault Transit (ECDSA P-256 key configured in
VAULT_RECEIPTS_KEY) when VAULT_ENABLED is True so private signing keys remain
inside Vault. Uses an in-process Ed25519 key prefixed with "dev:" only when
VAULT_ENABLED is False for local development and tests.
"""

import base64
import datetime
import json
import logging
import re
import threading
import time
from decimal import Decimal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.core.exceptions import ValidationError

from kura.base import get_vault_client
from kura.logging_utils import log_security_event

# Thread lock and process-local Ed25519 private key used only when VAULT_ENABLED is False.
_DEV_KEY_LOCK = threading.Lock()
_DEV_PRIVATE_KEY = None

# Thread lock and 1-hour cache for the PEM-encoded public verification key served at /.well-known/kura-receipts.pem.
_PUBLIC_KEY_CACHE_LOCK = threading.Lock()
_PUBLIC_KEY_CACHE = {"key": None, "pem": "", "expires_at": 0.0}
_PUBLIC_KEY_TTL_SECONDS = 3600

# Pattern extracting the integer key version N from "vault:vN:..." or "dev:vN:..." signatures.
_VERSION_RE = re.compile(r"^(?:vault|dev):v(\d+):")


def _get_dev_private_key():
    """Return the process-wide Ed25519 development keypair when Vault is disabled.

    Generates the key lazily under _DEV_KEY_LOCK for local development and test
    runs.

    Who can use it:
        Internal helpers in kura.signing when VAULT_ENABLED is False.
    Security:
        Never used when VAULT_ENABLED is True; dev signatures carry a "dev:"
        prefix that verify_payload rejects in production.

    Returns:
        An Ed25519PrivateKey instance.
    """
    global _DEV_PRIVATE_KEY
    with _DEV_KEY_LOCK:
        if _DEV_PRIVATE_KEY is None:
            _DEV_PRIVATE_KEY = Ed25519PrivateKey.generate()
        return _DEV_PRIVATE_KEY


def _normalize_timestamp(value):
    """Format a datetime or string as a UTC ISO-8601 string for deterministic signing.

    Args:
        value: datetime instance, ISO string, or None.

    Returns:
        Normalized UTC ISO-8601 string, or "" when value is None.
    """
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if value.tzinfo is not None:
        value = value.astimezone(datetime.timezone.utc)
    return value.isoformat()


def _normalize_score(value):
    """Format a numeric score to two decimal places for deterministic signing.

    Args:
        value: Decimal, int, float, numeric string, or None.

    Returns:
        Fixed two-decimal string, or "" when value is None.
    """
    if value is None:
        return ""
    return f"{Decimal(str(value)):.2f}"


def canonical_payload(kind, fields):
    """Serialize a signed record into deterministic canonical UTF-8 JSON bytes.

    Wraps fields with schema version 1 and record kind, using sorted keys and
    compact separators so identical inputs always produce identical bytes.

    Who can use it:
        build_submission_payload, build_grade_payload, and verification tools.
    Security:
        Canonical serialization prevents signature ambiguity across database
        reloads and offline verification.

    Args:
        kind: Payload type label ("submission" or "grade").
        fields: Dictionary of canonicalized record fields.

    Returns:
        UTF-8 encoded canonical JSON bytes.
    """
    document = {"v": 1, "kind": kind, **fields}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_submission_payload(attempt):
    """Build the canonical payload bytes signed when an assessment attempt is sealed.

    Reads id, student_id, assessment_id, submitted_at, and submission_hash from
    the AssessmentAttempt model.

    Who can use it:
        assessment_submit_view, finalize_attempts, attempt_detail_view, and
        verify_signatures.
    Security:
        Cryptographic non-repudiation binding attempt identity, student,
        assessment, UTC timestamp, and SHA-256 submission hash.

    Args:
        attempt: kura.AssessmentAttempt instance.

    Returns:
        Canonical UTF-8 JSON bytes for signing or verification.
    """
    return canonical_payload(
        "submission",
        {
            "attempt_id": str(attempt.id),
            "student_id": str(attempt.student_id),
            "assessment_id": str(attempt.assessment_id),
            "submitted_at": _normalize_timestamp(attempt.submitted_at),
            "submission_hash": attempt.submission_hash or "",
        },
    )


def build_grade_payload(grade, *, status, actor_id, at, score=None):
    """Build the canonical payload bytes signed for a grade finalization or release.

    Reads id, attempt_id, and score from the Grade model and combines them with
    the lifecycle status, authorizing actor UUID, and UTC timestamp.

    Who can use it:
        grade_finalize_view, grade_release_view,
        grade_change_request_review_view, and verify_signatures.
    Security:
        Cryptographic non-repudiation binding grade decisions to the
        authorizing actor, score, status, and timestamp.

    Args:
        grade: kura.Grade instance.
        status: Grade lifecycle status string (for example "finalized" or "released").
        actor_id: UUID of the instructor or department head authorizing the change.
        at: Timestamp of the grade decision.
        score: Optional override score; defaults to grade.score.

    Returns:
        Canonical UTF-8 JSON bytes for signing or verification.
    """
    effective_score = grade.score if score is None else score
    return canonical_payload(
        "grade",
        {
            "grade_id": str(grade.id),
            "attempt_id": str(grade.attempt_id),
            "score": _normalize_score(effective_score),
            "status": str(status),
            "actor_id": str(actor_id) if actor_id else "",
            "at": _normalize_timestamp(at),
        },
    )


def sign_payload(payload):
    """Sign canonical payload bytes with Vault Transit ECDSA or the dev Ed25519 key.

    Calls Vault Transit sign_data at settings.VAULT_TRANSIT_MOUNT using
    settings.VAULT_RECEIPTS_KEY when VAULT_ENABLED is True. Logs vault.error
    and raises ValidationError on any Vault failure.

    Who can use it:
        Submission and grade transition workflows inside transaction.atomic().
    Security:
        Signature generation with fail-closed behavior in production so no
        unsigned receipt or grade decision can be committed during an outage.

    Args:
        payload: Canonical bytes produced by canonical_payload().

    Returns:
        Signature string prefixed with "vault:vN:" or "dev:v1:".

    Raises:
        ValidationError: If Vault Transit signing fails or returns an invalid
            signature format.
    """
    payload_bytes = bytes(payload)
    # Use the process-local Ed25519 key only when VAULT_ENABLED is False.
    if not getattr(settings, "VAULT_ENABLED", False):
        sig_bytes = _get_dev_private_key().sign(payload_bytes)
        return "dev:v1:" + base64.b64encode(sig_bytes).decode("ascii")

    # Request a Vault Transit SHA-256 ECDSA signature so private key material never leaves Vault.
    try:
        client = get_vault_client()
        response = client.secrets.transit.sign_data(
            name=settings.VAULT_RECEIPTS_KEY,
            hash_input=base64.b64encode(payload_bytes).decode("ascii"),
            hash_algorithm="sha2-256",
            mount_point=settings.VAULT_TRANSIT_MOUNT,
        )
        signature = response["data"]["signature"]
        # Reject any response that does not match the expected Vault Transit signature prefix.
        if not isinstance(signature, str) or not signature.startswith("vault:v"):
            raise ValueError("Unexpected signature format returned by Vault Transit.")
        return signature
    except Exception as error:
        log_security_event(
            None,
            "vault.error",
            {"operation": "sign_payload", "error_type": type(error).__name__},
            level=logging.ERROR,
        )
        raise ValidationError("Digital receipt signing failed because Vault is unavailable.") from error


def verify_payload(payload, signature):
    """Verify a receipt or grade signature against canonical payload bytes.

    Calls Vault Transit verify_signed_data when VAULT_ENABLED is True, or
    verifies against the process-local Ed25519 public key in dev mode.

    Who can use it:
        attempt_detail_view, verify_signatures management command, and tests.
    Security:
        Signature verification that unconditionally rejects "dev:" signatures
        when VAULT_ENABLED is True and fails closed (returns False) on errors.

    Args:
        payload: Canonical UTF-8 JSON bytes.
        signature: Stored signature string ("vault:vN:..." or "dev:v1:...").

    Returns:
        True if the signature is valid for payload, else False.
    """
    if not signature or not isinstance(signature, str):
        return False

    payload_bytes = bytes(payload)
    vault_enabled = bool(getattr(settings, "VAULT_ENABLED", False))

    # Reject development signatures whenever Vault is enabled in production.
    if signature.startswith("dev:"):
        if vault_enabled:
            return False
        match = re.match(r"^dev:v\d+:(.+)$", signature)
        if not match:
            return False
        try:
            sig_bytes = base64.b64decode(match.group(1).encode("ascii"), validate=True)
            _get_dev_private_key().public_key().verify(sig_bytes, payload_bytes)
            return True
        except (ValueError, InvalidSignature):
            return False

    # Fail closed for unknown signature prefixes or Vault signatures when Vault is disabled.
    if not signature.startswith("vault:v") or not vault_enabled:
        return False

    # Verify the signature through Vault Transit.
    try:
        client = get_vault_client()
        response = client.secrets.transit.verify_signed_data(
            name=settings.VAULT_RECEIPTS_KEY,
            hash_input=base64.b64encode(payload_bytes).decode("ascii"),
            signature=signature,
            hash_algorithm="sha2-256",
            mount_point=settings.VAULT_TRANSIT_MOUNT,
        )
        return bool(response.get("data", {}).get("valid"))
    except Exception as error:
        log_security_event(
            None,
            "vault.error",
            {"operation": "verify_payload", "error_type": type(error).__name__},
            level=logging.ERROR,
        )
        return False


def parse_signature_version(signature):
    """Extract the integer key version N from a vault or dev signature prefix.

    Matches _VERSION_RE against the start of signature without decoding the
    signature payload.

    Who can use it:
        attempt_detail_view and verify_signatures reporting helpers.
    Security:
        Bounded regex parsing of untrusted signature strings.

    Args:
        signature: Signature string or None.

    Returns:
        Integer key version N, or None if the prefix does not match.
    """
    if not signature or not isinstance(signature, str):
        return None
    match = _VERSION_RE.match(signature)
    if not match:
        return None
    return int(match.group(1))


def public_key_pem():
    """Return the PEM-encoded receipt verification public key, cached for 1 hour.

    Reads the latest key version from Vault Transit when VAULT_ENABLED is True,
    or exports the dev Ed25519 public key when Vault is disabled.

    Who can use it:
        Public /.well-known/kura-receipts.pem endpoint in kura.views.
    Security:
        Publishes only public verification key material and logs vault.error
        while raising ValidationError if Vault is unreachable.

    Returns:
        PEM-encoded public key string.

    Raises:
        ValidationError: If Vault Transit cannot return the public key.
    """
    vault_enabled = bool(getattr(settings, "VAULT_ENABLED", False))
    cache_key = (vault_enabled, getattr(settings, "VAULT_RECEIPTS_KEY", "kura-receipts"))
    now = time.monotonic()

    # Return the cached PEM while within the 1-hour TTL to avoid hitting Vault on every request.
    with _PUBLIC_KEY_CACHE_LOCK:
        if _PUBLIC_KEY_CACHE["key"] == cache_key and _PUBLIC_KEY_CACHE["expires_at"] > now and _PUBLIC_KEY_CACHE["pem"]:
            return _PUBLIC_KEY_CACHE["pem"]

    if not vault_enabled:
        pem = (
            _get_dev_private_key()
            .public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii")
        )
    else:
        try:
            client = get_vault_client()
            response = client.secrets.transit.read_key(
                name=settings.VAULT_RECEIPTS_KEY,
                mount_point=settings.VAULT_TRANSIT_MOUNT,
            )
            data = response.get("data", {})
            # Select the latest rotated key version from the Vault Transit key metadata.
            latest_version = str(data.get("latest_version", "1"))
            keys = data.get("keys", {})
            key_info = keys.get(latest_version) or {}
            pem = key_info.get("public_key", "")
            if not pem:
                raise ValueError("Public key material missing from Vault Transit response.")
        except Exception as error:
            log_security_event(
                None,
                "vault.error",
                {"operation": "public_key_pem", "error_type": type(error).__name__},
                level=logging.ERROR,
            )
            raise ValidationError("Receipt verification public key is unavailable.") from error

    with _PUBLIC_KEY_CACHE_LOCK:
        _PUBLIC_KEY_CACHE["key"] = cache_key
        _PUBLIC_KEY_CACHE["pem"] = pem
        _PUBLIC_KEY_CACHE["expires_at"] = now + _PUBLIC_KEY_TTL_SECONDS
    return pem
