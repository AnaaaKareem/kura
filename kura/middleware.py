"""Security middleware pipeline for Kura HTTP requests.

Wraps every Django request with outage handling, PostgreSQL Row-Level Security
context binding, session revocation and expiry checks, mandatory onboarding
redirects (password rotation and MFA enrollment), no-store cache headers, and
database-backed rate limiting.
"""
import hmac
import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, logout
from django.db import DatabaseError, InterfaceError, OperationalError
from django.http import HttpResponse
from django.shortcuts import redirect
from django.template import loader
from django.urls import Resolver404, resolve, reverse
from django.utils.crypto import constant_time_compare
from django.utils import timezone
from .models import UserSession, get_security_policy
from .views import HONEYPOT_PATHS, get_client_ip, hash_session_token, log_security_event

# Leading-slash honeypot paths exempt from onboarding redirects so SecurityEnforcementMiddleware lets honeypot_view run.
_HONEYPOT_URL_PATHS = frozenset("/" + p.lstrip("/") for p in HONEYPOT_PATHS)

# Resolve the configured AUTH_USER_MODEL (kura.User).
User = get_user_model()


class DependencyOutageMiddleware:
    """Return HTTP 503 when PostgreSQL or Vault cannot serve a request.

    Intercepts OperationalError and InterfaceError raised during request
    processing or view execution, logs server.dependency_unavailable to
    kura.security, and renders templates/503.html with a Retry-After header.

    Who can use it:
        Django middleware stack for all incoming HTTP requests.
    Security:
        Prevents database or Vault outages from surfacing as unhandled HTTP 500
        responses or leaking stack details.
    """

    def __init__(self, get_response):
        """Store the next middleware or view callable in the Django chain.

        Args:
            get_response: Next request handler callable.
        """
        self.get_response = get_response

    def _unavailable_response(self, request, error):
        """Log the dependency outage and render the static 503.html page.

        Args:
            request: Current Django HttpRequest.
            error: OperationalError or InterfaceError instance.

        Returns:
            HttpResponse with status 503 and Retry-After set to 30 seconds.
        """
        log_security_event(
            request,
            "server.dependency_unavailable",
            {"error_type": type(error).__name__},
            level=logging.ERROR,
            include_actor=False,
        )
        html_body = loader.get_template("503.html").render({})
        # Render 503.html with an empty context so outage responses never run DB-backed context processors.
        response = HttpResponse(html_body, status=503)  # nosemgrep: python.django.security.audit.xss.direct-use-of-httpresponse.direct-use-of-httpresponse
        response["Retry-After"] = "30"
        return response

    def __call__(self, request):
        """Invoke downstream middleware and convert connection errors into HTTP 503.

        Args:
            request: Current Django HttpRequest.

        Returns:
            Downstream HttpResponse, or HTTP 503 on database/Vault outage.
        """
        try:
            return self.get_response(request)
        except (OperationalError, InterfaceError) as error:
            return self._unavailable_response(request, error)

    def process_exception(self, request, exception):
        """Convert view-level OperationalError or InterfaceError into HTTP 503.

        Args:
            request: Current Django HttpRequest.
            exception: Exception raised inside a view.

        Returns:
            HTTP 503 response for outage errors, or None to let Django handle other exceptions.
        """
        # Intercept outage exceptions raised in views before Django invokes handler500.
        if isinstance(exception, (OperationalError, InterfaceError)):
            return self._unavailable_response(request, exception)
        return None


class SessionValidationMiddleware:
    """Validate active sessions against kura.User and kura.UserSession on every request.

    Logs out and redirects to kura:login whenever the account is deactivated,
    administratively locked, missing a tracked UserSession row, revoked,
    expired, or mismatched on session_token_hash. Refreshes the sliding idle
    timeout from SecurityPolicy and attaches a Permissions-Policy header.

    Who can use it:
        Django middleware stack after AuthenticationMiddleware and
        RowLevelSecurityMiddleware.
    Security:
        Session revocation, absolute and sliding session expiry, constant-time
        session token comparison, and browser Permissions-Policy hardening.
    """

    def __init__(self, get_response):
        """Store the next middleware or view callable in the Django chain.

        Args:
            get_response: Next request handler callable.
        """
        self.get_response = get_response

    def __call__(self, request):
        """Check account and UserSession validity before invoking the next handler.

        Args:
            request: Current Django HttpRequest.

        Returns:
            Redirect to kura:login when the session is invalid, otherwise the
            downstream HttpResponse with Permissions-Policy set.
        """
        # Recover the user record even when Django treated a deactivated session as anonymous.
        account_user = None
        if request.user.is_authenticated:
            account_user = request.user
        else:
            session_user_id = request.session.get("_auth_user_id")
            session_auth_hash = request.session.get("_auth_user_hash")
            if session_user_id and session_auth_hash:
                possible_user = User.objects.filter(pk=session_user_id).first()
                if possible_user and constant_time_compare(
                    possible_user.get_session_auth_hash(),
                    session_auth_hash,
                ):
                    account_user = possible_user

        # Terminate sessions for deactivated accounts and redirect to kura:login.
        if account_user and not account_user.is_active:
            if not request.user.is_authenticated:
                request.user = account_user
            log_security_event(request, "session.invalid", {"reason": "deactivated"}, level=logging.WARNING)
            logout(request)
            messages.error(request, "This account has been deactivated. Contact the administrator.")
            return redirect("kura:login")

        # Terminate sessions for administratively locked accounts and redirect to kura:login.
        if account_user and account_user.locked_until and account_user.locked_until > timezone.now():
            lock_time = timezone.localtime(account_user.locked_until).strftime("%d %b, %H:%M")
            if not request.user.is_authenticated:
                request.user = account_user
            log_security_event(request, "session.invalid", {"reason": "locked"}, level=logging.WARNING)
            logout(request)
            messages.error(request, f"This account is currently locked until {lock_time}.")
            return redirect("kura:login")

        # Verify that authenticated requests have an active, unrevoked, unexpired UserSession row.
        if request.user.is_authenticated:
            session_id = request.session.get("user_session_id")
            if not session_id:
                log_security_event(request, "session.invalid", {"reason": "untracked"}, level=logging.WARNING)
                logout(request)
                messages.error(request, "Your session was ended. Please sign in again.")
                return redirect("kura:login")
            try:
                user_session = UserSession.objects.filter(
                    id=session_id,
                    user=request.user,
                ).first()

                session_key = request.session.session_key
                if not user_session or user_session.revoked_at is not None:
                    reason = "revoked"
                elif user_session.expires_at <= timezone.now():
                    reason = "expired"
                elif not session_key or not hmac.compare_digest(
                    user_session.session_token_hash,
                    hash_session_token(session_key),
                ):
                    reason = "token_mismatch"
                else:
                    reason = None

                # End revoked, expired, or token-mismatched sessions and redirect to kura:login.
                if reason:
                    log_security_event(request, "session.invalid", {"reason": reason}, level=logging.WARNING)
                    logout(request)
                    messages.error(request, "Your session was ended. Please sign in again.")
                    return redirect("kura:login")

                # Refresh the Django session sliding idle expiry from the live SecurityPolicy row.
                idle_seconds = get_security_policy()["session_idle_minutes"] * 60
                request.session.set_expiry(idle_seconds)
            except (ValueError, TypeError):
                log_security_event(request, "session.invalid", {"reason": "revoked"}, level=logging.WARNING)
                logout(request)
                messages.error(request, "Your session was ended. Please sign in again.")
                return redirect("kura:login")

        response = self.get_response(request)
        # Disable unneeded browser hardware APIs on every response.
        response.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
        return response


def add_no_store_headers(response):
    """Set Cache-Control and Pragma no-store headers on an authenticated response.

    Prevents browsers and shared proxies from caching authenticated pages or
    onboarding redirects.

    Who can use it:
        Called by SecurityEnforcementMiddleware on every authenticated response.
    Security:
        Prevents sensitive authenticated HTML from persisting in browser caches.

    Args:
        response: Django HttpResponse to modify in place.

    Returns:
        The modified HttpResponse.
    """
    response["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response["Pragma"] = "no-cache"
    return response


class SecurityEnforcementMiddleware:
    """Enforce mandatory first-login password rotation and MFA enrollment.

    Redirects authenticated users to kura:password_change when
    must_change_password is True, or to kura:mfa_setup when mfa_enabled is
    False, and applies no-store cache headers to all authenticated responses.

    Who can use it:
        Django middleware stack after SessionValidationMiddleware.
    Security:
        Mandatory password change, mandatory MFA enrollment, and no-store
        cache headers on authenticated responses.
    """

    def __init__(self, get_response):
        """Store the next middleware or view callable in the Django chain.

        Args:
            get_response: Next request handler callable.
        """
        self.get_response = get_response

    def __call__(self, request):
        """Enforce onboarding redirects and no-store headers for authenticated users.

        Args:
            request: Current Django HttpRequest.

        Returns:
            Redirect to kura:password_change or kura:mfa_setup when required,
            otherwise the downstream HttpResponse with no-store headers.
        """
        # Skip onboarding checks for anonymous visitors.
        if not request.user.is_authenticated:
            return self.get_response(request)

        path = request.path_info

        # Allow static assets, media paths, the public receipt key, honeypots, and logout through without onboarding redirects.
        if settings.STATIC_URL and path.startswith(settings.STATIC_URL):
            return add_no_store_headers(self.get_response(request))
        if settings.MEDIA_URL and settings.MEDIA_URL != "/" and path.startswith(settings.MEDIA_URL):
            return add_no_store_headers(self.get_response(request))
        if path == reverse("kura:receipts_public_key"):
            return self.get_response(request)
        if path in _HONEYPOT_URL_PATHS:
            return add_no_store_headers(self.get_response(request))
        if path == reverse("kura:logout"):
            return add_no_store_headers(self.get_response(request))

        # Redirect users with must_change_password set to kura:password_change.
        password_change_url = reverse("kura:password_change")
        if request.user.must_change_password:
            if path != password_change_url:
                return add_no_store_headers(redirect("kura:password_change"))
            return add_no_store_headers(self.get_response(request))

        # Redirect users without MFA enrolled to kura:mfa_setup.
        mfa_setup_url = reverse("kura:mfa_setup")
        mfa_complete_url = reverse("kura:mfa_setup_complete")
        if not request.user.mfa_enabled:
            if path not in (mfa_setup_url, mfa_complete_url, password_change_url):
                return add_no_store_headers(redirect("kura:mfa_setup"))

        response = self.get_response(request)

        # Mark all authenticated responses non-cacheable.
        return add_no_store_headers(response)


class RateLimitMiddleware:
    """Enforce PostgreSQL-backed burst rate limits on uploads, searches, and MFA resets.

    Resolves the incoming URL name and checks per-user and per-IP counters in
    the shared ratelimit DatabaseCache (kura_ratelimit_cache). Returns HTTP 429
    with Retry-After when a limit is exceeded, or HTTP 503 if the cache store
    is unreachable.

    Who can use it:
        Django middleware stack after SecurityEnforcementMiddleware.
    Security:
        Shared per-user and per-IP rate limiting (20/min uploads, 60/min
        searches, 5/hour MFA resets) with fail-closed HTTP 503 on store outage.
    """

    # POST upload URL names capped at 20 requests per 60 seconds.
    UPLOAD_URL_NAMES = {
        "assessment_attempt_file_upload",
        "assessment_file_upload",
        "course_file_upload",
    }
    # POST MFA-reset URL names capped at 5 requests per 3600 seconds.
    MFA_RESET_URL_NAMES = {"mfa_reset", "admin_user_mfa_reset"}
    # GET list views with a free-text q query parameter capped at 60 requests per 60 seconds.
    SEARCH_URL_NAMES = {
        "admin_sessions",
        "admin_users",
        "staff_list",
        "student_list",
        "attendance_history",
        "course_grades",
    }

    def __init__(self, get_response):
        """Store the next middleware or view callable in the Django chain.

        Args:
            get_response: Next request handler callable.
        """
        self.get_response = get_response

    def __call__(self, request):
        """Check and increment shared rate-limit counters for matched endpoints.

        Args:
            request: Current Django HttpRequest.

        Returns:
            HTTP 429 when over budget, HTTP 503 if the cache database fails,
            or the downstream HttpResponse.
        """
        # Resolve the Django URL name so path substrings cannot bypass or misclassify buckets.
        limit = None
        bucket = None
        window = 60
        # Count GET search requests only when a non-empty q query parameter is supplied.
        has_search_term = request.method == "GET" and request.GET.get("q", "").strip() != ""
        if request.method == "POST" or has_search_term:
            try:
                match = resolve(request.path_info)
            except Resolver404:
                match = None
            if match is not None and request.method == "POST":
                if match.url_name in self.UPLOAD_URL_NAMES:
                    limit = 20
                    bucket = "upload"
                elif match.url_name in self.MFA_RESET_URL_NAMES:
                    limit = 5
                    bucket = "mfa_reset"
                    window = 3600
            elif match is not None and match.url_name in self.SEARCH_URL_NAMES:
                limit = 60
                bucket = "search"

        if limit and bucket:
            from django.core.cache import caches
            from django.http import HttpResponse

            client_ip = get_client_ip(request)
            cache_keys = [f"rate_limit_{bucket}_ip_{client_ip}"]
            if request.user.is_authenticated:
                cache_keys.insert(0, f"rate_limit_{bucket}_{request.user.id}")

            # Check and increment both per-user and per-IP counters in PostgreSQL kura_ratelimit_cache.
            ratelimit_cache = caches["ratelimit"]
            try:
                if any(ratelimit_cache.get(key, 0) >= limit for key in cache_keys):
                    log_security_event(request, "ratelimit.hit", {"bucket": bucket}, logging.WARNING)
                    response = HttpResponse("Rate limit exceeded. Please wait before retrying.", status=429)
                    response["Retry-After"] = str(window)
                    return response
                for key in cache_keys:
                    ratelimit_cache.set(key, ratelimit_cache.get(key, 0) + 1, timeout=window)
            except DatabaseError as error:
                # Fail closed with HTTP 503 if the PostgreSQL rate-limit cache is unreachable.
                log_security_event(
                    request,
                    "server.dependency_unavailable",
                    {"error_type": type(error).__name__},
                    level=logging.ERROR,
                    include_actor=False,
                )
                return HttpResponse("Service unavailable.", status=503)

        return self.get_response(request)


class RowLevelSecurityMiddleware:
    """Bind and reset kura.current_user_id on the PostgreSQL connection per request.

    Sets the PostgreSQL session variable kura.current_user_id before views run
    so database Row-Level Security policies scope queries to the authenticated
    user, and resets the variable after the response is built.

    Who can use it:
        Django middleware stack immediately after LoginRequiredMiddleware.
    Security:
        Database Row-Level Security context binding; fails closed with HTTP 503
        if setting the context fails, and closes the connection if resetting
        fails to prevent cross-request leakage.
    """

    def __init__(self, get_response):
        """Store the next middleware or view callable in the Django chain.

        Args:
            get_response: Next request handler callable.
        """
        self.get_response = get_response

    def __call__(self, request):
        """Set kura.current_user_id before the view and reset it after.

        Args:
            request: Current Django HttpRequest.

        Returns:
            HTTP 503 if PostgreSQL RLS context setup fails, otherwise the
            downstream HttpResponse.
        """
        # Bind kura.current_user_id on the active PostgreSQL connection for authenticated users.
        if request.user.is_authenticated:
            from django.db import connection

            try:
                with connection.cursor() as cursor:
                    # Use set_config with a bound parameter to set the session-wide RLS variable safely.
                    cursor.execute("SELECT set_config('kura.current_user_id', %s, false);", [str(request.user.id)])
            except Exception as error:
                # Fail closed so no view executes without an active PostgreSQL RLS user context.
                log_security_event(
                    request,
                    "rls.context_failed",
                    {"error_type": error.__class__.__name__},
                    level=logging.ERROR,
                )
                return HttpResponse("Service unavailable.", status=503)

        response = self.get_response(request)

        # Clear kura.current_user_id after the view finishes so pooled connections never leak user identity.
        if request.user.is_authenticated:
            from django.db import connection

            try:
                with connection.cursor() as cursor:
                    cursor.execute("RESET kura.current_user_id;")
            except Exception as error:
                # Close the database connection if RESET fails so stale RLS state is discarded.
                log_security_event(
                    request,
                    "rls.reset_failed",
                    {"error_type": error.__class__.__name__},
                    level=logging.WARNING,
                )
                connection.close()

        return response
