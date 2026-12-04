"""Root URL routing table for Kura.

Connects incoming HTTP requests from Django to the FIDO2 passkey views in
django-mfa2, Kura's passkey wrapper views in kura.views, and the main route
table in kura.urls. Also registers custom error handlers for HTTP 403, 404,
and 500 responses.
"""
from django.contrib.auth.decorators import login_not_required, login_required
from django.urls import include, path
from mfa import FIDO2
from mfa import views as mfa_views

from kura import views as kura_views

# Publish only the FIDO2 passkey routes from django-mfa2 and omit its TOTP,
# email, recovery code, U2F, and trusted-device routes to keep the attack surface small.
passkey_urlpatterns = [
    # Require a full authenticated session before django-mfa2 renders the passkey registration start page.
    path("fido2/", login_required(FIDO2.start), name="start_fido2"),
    # Require a full authenticated session before django-mfa2 issues a WebAuthn registration challenge.
    path("fido2/begin_reg", login_required(FIDO2.begin_registeration), name="fido2_begin_reg"),
    # Route registration completion through kura.views.passkey_register_complete_view so Kura logs auth.passkey.added.
    path("fido2/complete_reg", kura_views.passkey_register_complete_view, name="fido2_complete_reg"),
    # Allow unauthenticated pre-MFA sessions to reach the django-mfa2 passkey sign-in page after password login.
    path("fido2/auth", login_not_required(FIDO2.auth), name="fido2_auth"),
    # Allow unauthenticated pre-MFA sessions to request a WebAuthn authentication challenge from django-mfa2.
    path("fido2/begin_auth", login_not_required(FIDO2.authenticate_begin), name="fido2_begin_auth"),
    # Route passkey verification through kura.views.passkey_auth_complete_view to finalize MFA login and audit logging.
    path("fido2/complete_auth", kura_views.passkey_auth_complete_view, name="fido2_complete_auth"),
    # Clear the remembered MFA username cookie via django-mfa2 and return the visitor to the login page.
    path("reset", login_not_required(mfa_views.reset_cookie), name="mfa_reset_cookie"),
]

# Mount passkey routes under /mfa/ and delegate all other paths to kura.urls.
urlpatterns = [
    # Prefix all django-mfa2 FIDO2 routes with /mfa/ to match MFA_SERVER_PATH in config.settings.
    path("mfa/", include(passkey_urlpatterns)),
    # Delegate the rest of the application routes to kura/urls.py.
    path("", include("kura.urls")),
]

# Send HTTP 403 responses to kura.views.permission_denied_view for security logging and a generic error page.
handler403 = "kura.views.permission_denied_view"
# Send HTTP 404 responses to kura.views.not_found_view for a generic not-found page.
handler404 = "kura.views.not_found_view"
# Send HTTP 500 responses to kura.views.server_error_view to avoid leaking tracebacks to clients.
handler500 = "kura.views.server_error_view"
