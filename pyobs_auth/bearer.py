"""Bearer-token authentication without DRF, for plain Django views and middleware.

`pyobs_auth.authentication.KeycloakAuthentication` is a thin DRF wrapper around this, so both
paths apply the same checks in the same order.
"""

from __future__ import annotations

import logging
from typing import Any

from .authorization import AuthorizationError, authorize
from .settings import get_settings
from .validation import TokenValidationError, TokenValidator

_logger = logging.getLogger(__name__)


class BearerError(Exception):
    """A bearer token that was meant for us, but is refused.

    `status` is the HTTP status to answer with: 401 for a token that is not valid, 403 for a valid
    token whose user is not allowed in.
    """

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.status = status


def authenticate_bearer(authorization: str | bytes | None) -> tuple[Any, dict[str, Any]] | None:
    """Authenticate the value of an ``Authorization`` header.

    Returns ``(user, claims)``, or ``None`` if there is nothing for us to check: no header, another
    scheme, or a token that does not claim to be from our issuer. Raises `BearerError` otherwise.

    A bearer header needs ``PYOBS_AUTH`` to be configured, so a service where Keycloak is optional
    has to check `pyobs_auth.settings.keycloak_configured` first.
    """
    if isinstance(authorization, bytes):
        authorization = authorization.decode("latin-1")
    parts = (authorization or "").split()
    if not parts or parts[0].lower() != "bearer":
        return None
    if len(parts) != 2:
        raise BearerError("Invalid Authorization header", 401)

    token = parts[1]
    settings = get_settings()
    validator = TokenValidator(settings)

    # A token that does not even claim to be from our issuer is not ours to refuse: another
    # Bearer-scheme authenticator may still accept it.
    if validator.unverified_issuer(token) != settings.issuer:
        return None

    try:
        claims = validator.validate(token)
    except TokenValidationError as exc:
        raise BearerError(str(exc), 401) from exc

    # Checked before resolving a local user - an unauthorized caller must not mint a User
    # row just by presenting a validly-signed-but-ungrouped token.
    try:
        authorize(claims, settings)
    except AuthorizationError as exc:
        raise BearerError(str(exc), 403) from exc
    except ValueError:
        _logger.exception("PYOBS_AUTH['REQUIRED_ROLES'] is malformed")
        raise

    user_resolver = settings.resolve_user_callable()
    user = user_resolver(claims)
    if user is None:
        raise BearerError("No local user for this token", 403)
    if settings.enforce_local_active and not user.is_active:
        raise BearerError("Account pending activation", 403)

    return (user, claims)
