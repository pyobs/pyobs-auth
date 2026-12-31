"""Browser-facing login flow: authorization-code + PKCE redirect to Keycloak and back.

Not a django.contrib.auth AUTHENTICATION_BACKENDS class - that shape fits a synchronous
credential check (username+password in, User out), not a redirect-based OIDC flow. These are
plain Django views instead; wire them in via pyobs_auth.urls.
"""

from __future__ import annotations

import logging

from django.conf import settings as django_settings
from django.contrib.auth import login, logout
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.urls import NoReverseMatch, get_script_prefix, reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme, urlencode
from django.views import View

from .authorization import AuthorizationError, authorize
from .client import KeycloakClient, TokenExchangeError
from .emergency import SESSION_LIFETIME, consume_token
from .settings import get_settings, password_login_enabled
from .validation import TokenValidationError, TokenValidator

_logger = logging.getLogger(__name__)

SESSION_STATE_KEY = "pyobs_auth_state"
SESSION_CODE_VERIFIER_KEY = "pyobs_auth_code_verifier"
SESSION_NEXT_KEY = "pyobs_auth_next"
# Presence of this key is also how LogoutView tells "this session came from Keycloak" apart from
# a plain local-password session, so it knows whether to also end the Keycloak SSO session.
SESSION_ID_TOKEN_KEY = "pyobs_auth_id_token"
# Both read by KeycloakSessionRefreshMiddleware - absence of either means this session predates
# the middleware or wasn't established via Keycloak, so it leaves the session alone.
SESSION_REFRESH_TOKEN_KEY = "pyobs_auth_refresh_token"
SESSION_ACCESS_EXPIRES_KEY = "pyobs_auth_access_expires"


def _login_backend() -> str:
    return getattr(django_settings, "PYOBS_AUTH_LOGIN_BACKEND", "django.contrib.auth.backends.ModelBackend")


def _error_response(request: HttpRequest, message: str, status: int = 400) -> HttpResponse:
    """A styled error page rather than a bare 400 - pyobs_auth doesn't know the host app's own
    login URL name (each service names it differently), so this always links back to "/", which
    every consuming service already bounces an unauthenticated visitor to its own login page
    from."""
    return render(request, "pyobs_auth/error.html", {"message": message, "back_url": "/"}, status=status)


class LoginView(View):
    def get(self, request: HttpRequest) -> HttpResponse:
        settings = get_settings()
        client = KeycloakClient(settings)
        # ?idp_hint= handling: absent -> the configured default hint (fast path); present but
        # empty -> no hint (local Keycloak account); any value -> that specific hint.
        idp_hint = request.GET.get("idp_hint")
        if idp_hint is None:
            idp_hint = settings.idp_hint
        authorization = client.start_authorization(idp_hint=idp_hint or None)

        request.session[SESSION_STATE_KEY] = authorization.state
        request.session[SESSION_CODE_VERIFIER_KEY] = authorization.code_verifier
        # `or "/"` (not just a dict default) because `?next=` with an empty value is a present-but-
        # falsy key - `.get("next", "/")` alone would return "" instead of falling back to "/".
        request.session[SESSION_NEXT_KEY] = request.GET.get("next") or "/"

        return HttpResponseRedirect(authorization.url)


class CallbackView(View):
    def get(self, request: HttpRequest) -> HttpResponse:
        error = request.GET.get("error")
        if error:
            return _error_response(request, f"Keycloak login failed: {error}")

        code = request.GET.get("code")
        state = request.GET.get("state")
        expected_state = request.session.pop(SESSION_STATE_KEY, None)
        code_verifier = request.session.pop(SESSION_CODE_VERIFIER_KEY, None)
        next_url = request.session.pop(SESSION_NEXT_KEY, "/") or "/"

        if not code or not state or not code_verifier or state != expected_state:
            return _error_response(request, "Invalid or expired login state")

        settings = get_settings()
        client = KeycloakClient(settings)

        try:
            tokens = client.exchange_code(code=code, code_verifier=code_verifier)
        except TokenExchangeError as exc:
            return _error_response(request, f"Token exchange failed: {exc}")

        access_token = tokens.get("access_token")
        if not access_token:
            return _error_response(request, "No access_token in Keycloak's response")

        validator = TokenValidator(settings)
        try:
            claims = validator.validate(access_token)
        except TokenValidationError as exc:
            return _error_response(request, f"Received an invalid token: {exc}")

        # Checked before resolving a local user - an unauthorized caller must not mint a User
        # row just by presenting a validly-signed-but-ungrouped token.
        try:
            authorize(claims, settings)
        except AuthorizationError:
            return _error_response(request, "You are not authorized to use this service. Contact an administrator.")
        except ValueError:
            _logger.exception("PYOBS_AUTH['REQUIRED_ROLES'] is malformed")
            raise

        user_resolver = settings.resolve_user_callable()
        user = user_resolver(claims)
        if user is None:
            return _error_response(request, "No local user for this token")
        if settings.enforce_local_active and not user.is_active:
            return _error_response(request, "This account is pending activation. Contact an administrator.")

        login(request, user, backend=_login_backend())
        # Set after login(), which rotates the session key - setting it before would risk the
        # value getting lost if that rotation ever stopped preserving existing session data.
        id_token = tokens.get("id_token")
        if id_token:
            request.session[SESSION_ID_TOKEN_KEY] = id_token
        # Kept so KeycloakSessionRefreshMiddleware can silently refresh and re-authorize once the
        # access token expires, instead of a browser session outliving revocation until logout -
        # see pyobs-core's shared-authz-keycloak.md "Revocation model and freshness".
        refresh_token = tokens.get("refresh_token")
        if refresh_token:
            session_engine = getattr(django_settings, "SESSION_ENGINE", "django.contrib.sessions.backends.db")
            if session_engine.endswith(".signed_cookies"):
                # A cookie-backed session serializes into the browser - signed, but not
                # encrypted, so storing a bearer credential that can mint fresh access tokens
                # indefinitely there would hand it to the client. Skip storing it; the session
                # simply won't be refreshable (KeycloakSessionRefreshMiddleware is a no-op for
                # it), same as before this feature existed.
                _logger.warning(
                    "SESSION_ENGINE=%s is cookie-backed - not storing the Keycloak refresh token "
                    "in the session. KeycloakSessionRefreshMiddleware will be a no-op for this "
                    "session; group/role revocation only takes effect at next login. Switch to a "
                    "server-side SESSION_ENGINE (db/cached_db) to enable session refresh.",
                    session_engine,
                )
            else:
                request.session[SESSION_REFRESH_TOKEN_KEY] = refresh_token
                request.session[SESSION_ACCESS_EXPIRES_KEY] = claims["exp"]

        return HttpResponseRedirect(next_url)


class LogoutView(View):
    """Ends the local Django session and, only if this session was established via Keycloak
    (an id_token was stored at login), also ends the Keycloak SSO session via RP-Initiated
    Logout - so a plain local-password session just gets an ordinary local logout, unaffected."""

    http_method_names = ["post"]

    def post(self, request: HttpRequest) -> HttpResponse:
        id_token = request.session.pop(SESSION_ID_TOKEN_KEY, None)
        logout(request)

        if id_token is None:
            next_url = request.POST.get("next") or request.GET.get("next") or "/"
            return HttpResponseRedirect(next_url)

        # post_logout_redirect_uri here deliberately comes only from PYOBS_AUTH (a fixed,
        # pre-registered absolute URL, like REDIRECT_URI for login) rather than from a per-request
        # `next` - Keycloak validates it against "Valid post logout redirect URIs" for the client,
        # so an arbitrary relative path wouldn't match and the redirect would fail.
        settings = get_settings()
        client = KeycloakClient(settings)
        return HttpResponseRedirect(client.end_session_url(id_token_hint=id_token))


class EmergencyLoginView(View):
    """The link printed by `manage.py emergency_link`. Only the POST uses it up, so a link preview or
    a scanner fetching the URL doesn't."""

    http_method_names = ["get", "post"]

    def get(self, request: HttpRequest, token: str) -> HttpResponse:
        return render(request, "pyobs_auth/emergency.html")

    def post(self, request: HttpRequest, token: str) -> HttpResponse:
        user = consume_token(token)
        if user is None:
            _logger.warning("Emergency login refused: invalid, expired or used link")
            return _error_response(request, "This link is not valid, has expired or was already used.", status=403)

        # nothing of an earlier session may carry over, e.g. a Keycloak refresh token
        request.session.flush()
        login(request, user, backend=_login_backend())
        # a point in time, not "after this long without a request"
        request.session.set_expiry(timezone.now() + SESSION_LIFETIME)
        _logger.warning("Emergency login as %s", user.get_username())
        return HttpResponseRedirect(_admin_index() if user.is_staff else get_script_prefix())


def _admin_index() -> str:
    try:
        return reverse("admin:index")
    except NoReverseMatch:  # a service without Django admin
        return get_script_prefix()


def admin_login(request: HttpRequest) -> HttpResponse:
    """Replaces Django admin's own login page, which only knows passwords.

    Goes before the admin in the URLconf::

        path("admin/login/", admin_login),
        path("admin/", admin.site.urls),
    """
    from django.contrib import admin

    if password_login_enabled() or admin.site.has_permission(request):
        return admin.site.login(request)
    if request.user.is_authenticated:
        return _error_response(request, "This account is not allowed to use the admin.", status=403)
    next_url = request.GET.get("next", "")
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        next_url = _admin_index()
    return HttpResponseRedirect(f"{reverse('pyobs_auth:login')}?{urlencode({'next': next_url})}")
