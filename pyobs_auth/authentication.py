"""DRF authentication backed by pyobs-auth's JWKS token validation.

Single issuer only (the one Keycloak realm in PYOBS_AUTH) - there is deliberately no multi-issuer
support here. See pyobs-core's shared-auth design doc for why: any upstream identity provider
(including a self-hosted observation-portal) is meant to be brokered *behind* Keycloak, not
validated directly by this class, so archive/portal/etc. only ever need to trust one
issuer.

This class is written to be safe to stack alongside another Bearer-scheme authenticator that
can't be modified (e.g. an existing legacy OAuth2 BearerAuthentication) - see below.

The primary authorization gate is claims-based (`PYOBS_AUTH['REQUIRED_GROUPS']`/`REQUIRED_ROLES'`,
see `pyobs_auth.authorization`) - Keycloak group/role membership carried in the token, checked
before the user's first login even needs to happen. The local `is_active` check only applies when
`PYOBS_AUTH['ENFORCE_LOCAL_ACTIVE']` is set, preserving it as an opt-in, Keycloak-independent kill
switch rather than the default gate.
"""

from __future__ import annotations

from rest_framework import authentication, exceptions

from .bearer import BearerError, authenticate_bearer


class KeycloakAuthentication(authentication.BaseAuthentication):
    www_authenticate_realm = "api"

    def authenticate(self, request):
        # DRF stops the whole authenticator chain on a raise, unlike a `None` return, which just
        # falls through to the next class. `authenticate_bearer` returns None for anything that is
        # not ours, so another Bearer-scheme authenticator (e.g. a legacy OAuth2
        # BearerAuthentication that can't be modified) still gets its turn.
        try:
            return authenticate_bearer(authentication.get_authorization_header(request))
        except BearerError as exc:
            # 401 for both, whatever `exc.status` says: that is what DRF services have always seen.
            raise exceptions.AuthenticationFailed(str(exc)) from exc

    def authenticate_header(self, request):
        return f'Bearer realm="{self.www_authenticate_realm}"'
