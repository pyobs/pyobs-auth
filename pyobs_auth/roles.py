"""The Keycloak client role that opens a service's Django admin (`/admin/`)."""

from __future__ import annotations

from typing import Any

from django.conf import settings as django_settings

DJANGO_ADMIN_ROLE = "django-admin"


def _client_id() -> str:
    # Not get_settings(), which raises unless Keycloak is configured completely.
    return (getattr(django_settings, "PYOBS_AUTH", None) or {}).get("CLIENT_ID", "")


def has_client_role(claims: dict[str, Any], role: str) -> bool:
    """Whether the token carries `role` of this service's own client."""
    client = (claims.get("resource_access") or {}).get(_client_id()) or {}
    return role in (client.get("roles") or [])


def issued_to_this_service(claims: dict[str, Any]) -> bool:
    """Whether the token comes from this service's own login, not from another client (the app calling
    this service's API). Those may lack this client's roles without anything having been revoked."""
    return claims.get("azp", _client_id()) == _client_id()


def sync_django_admin(user: Any, claims: dict[str, Any]) -> None:
    """Make `user` a full Django admin if they have the `django-admin` client role, and take that
    away again if they don't. Call it from a USER_RESOLVER.

    Sets `is_superuser` together with `is_staff`, since staff without any model permissions gets an
    empty admin. Keycloak decides: a user who was made staff or superuser locally loses that at the
    next login without the role. Local accounts that never log in through Keycloak are not touched.

    Tokens issued to another client change nothing, see `issued_to_this_service()`.
    """
    if not issued_to_this_service(claims):
        return
    is_admin = has_client_role(claims, DJANGO_ADMIN_ROLE)
    if user.is_staff != is_admin or user.is_superuser != is_admin:
        user.is_staff = user.is_superuser = is_admin
        user.save(update_fields=["is_staff", "is_superuser"])
