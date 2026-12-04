"""Unicode normalization, control-character rejection, and mixed-script detection.

Used by form mixins in kura.forms and UserManager in kura.models to reject
bidirectional override characters, invisible formatting characters, and
non-ASCII homoglyph emails before data reaches PostgreSQL.
"""

import re
import unicodedata

from django.core.exceptions import ValidationError

# Code points for bidirectional overrides/isolates, zero-width joiners, BOM, and soft hyphen.
BIDI_AND_INVISIBLE = frozenset(
    {
        "\u00ad",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)

# Delimiter pattern splitting free text into tokens for mixed-script inspection.
_TOKEN_SPLIT_RE = re.compile(r"[\s\-_.,;:/@]+")


def normalize_text(value, *, multiline=False):
    """Apply NFKC normalization and reject invisible bidi or control characters.

    Validates text fields for SafeTextMixin in kura.forms before saving to
    PostgreSQL. Raises ValidationError instead of silently stripping disallowed
    code points.

    Who can use it:
        SafeTextMixin and form cleaning helpers in kura.forms.
    Security:
        Input validation blocking U+202E right-to-left overrides, zero-width
        characters, and Unicode Cc/Cf control characters.

    Args:
        value: Input string or None.
        multiline: When True, allows newline, carriage return, and tab.

    Returns:
        NFKC-normalized string.

    Raises:
        ValidationError: If any disallowed control or invisible character is present.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    normalized = unicodedata.normalize("NFKC", value)
    for ch in normalized:
        if multiline and ch in ("\n", "\r", "\t"):
            continue
        if ch in BIDI_AND_INVISIBLE or unicodedata.category(ch) in ("Cc", "Cf"):
            raise ValidationError("This field contains characters that are not allowed.", code="unsafe_unicode")
    return normalized


def normalize_email(value):
    """Normalize an email address with NFKC and require ASCII characters only.

    Collapses compatibility forms, strips surrounding whitespace, lowercases
    the address, and rejects control characters or non-ASCII homoglyphs.

    Who can use it:
        Authentication, password-reset, and account creation forms in
        kura.forms, plus UserManager in kura.models.
    Security:
        Input validation preventing homoglyph and bidi spoofing on email
        identifiers before database lookup or account creation.

    Args:
        value: Raw email string or None.

    Returns:
        Normalized lowercase ASCII email string, or "" if blank.

    Raises:
        ValidationError: If disallowed Unicode controls or non-ASCII characters appear.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    cleaned = unicodedata.normalize("NFKC", value.strip()).strip().lower()
    if not cleaned:
        return ""
    for ch in cleaned:
        if ch in BIDI_AND_INVISIBLE or unicodedata.category(ch) in ("Cc", "Cf"):
            raise ValidationError("This field contains characters that are not allowed.", code="unsafe_unicode")
    if not cleaned.isascii():
        raise ValidationError("Enter a valid institutional ASCII email address.", code="non_ascii_email")
    return cleaned


def has_mixed_scripts(value):
    """Return True when any word token mixes Latin with Cyrillic or Greek letters.

    Inspects letter tokens split by _TOKEN_SPLIT_RE using Unicode character
    names so callers can log potential confusable spoofing attempts.

    Who can use it:
        SafeTextMixin telemetry in kura.forms.
    Security:
        Audit telemetry flagging mixed-script confusable tokens without
        blocking legitimate multilingual input.

    Args:
        value: Text string to inspect.

    Returns:
        True if any token combines Latin with Cyrillic or Greek letters, else False.
    """
    if not value or not isinstance(value, str):
        return False
    for token in _TOKEN_SPLIT_RE.split(value):
        scripts = set()
        for ch in token:
            if not unicodedata.category(ch).startswith("L"):
                continue
            name = unicodedata.name(ch, "")
            family = name.split()[0] if name else ""
            if family in ("LATIN", "CYRILLIC", "GREEK"):
                scripts.add(family)
        if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
            return True
    return False
