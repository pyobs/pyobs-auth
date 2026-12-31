"""Config surface for pyobs-auth: one shared Keycloak realm, one client per service.

Read from the Django ``PYOBS_AUTH`` setting, e.g.::

    PYOBS_AUTH = {
        "SERVER_URL": "https://keycloak.example.org",
        "REALM": "pyobs",
        "CLIENT_ID": "archive",
        "CLIENT_SECRET": os.getenv("KEYCLOAK_CLIENT_SECRET"),
        "REDIRECT_URI": "https://archive.example.org/accounts/keycloak/callback/",
        "POST_LOGOUT_REDIRECT_URI": "https://archive.example.org/",
        # dotted path to a callable(claims: dict) -> django.contrib.auth.models.User
        "USER_RESOLVER": "pyobs_archive.authentication.keycloak.resolve_user",
        # optional claims-based authorization gate - see pyobs_auth.authorization
        "REQUIRED_GROUPS": ["/pyobs-archive"],
        "REQUIRED_ROLES": ["client:archive:archive-admin"],
        "ENFORCE_LOCAL_ACTIVE": False,
        # local passwords, see password_login_enabled() - None: only without Keycloak
        "PASSWORD_LOGIN": None,
    }
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any


@dataclass(frozen=True)
class KeycloakSettings:
    server_url: str
    realm: str
    client_id: str
    client_secret: str | None = None
    audience: str | None = None
    redirect_uri: str | None = None
    post_logout_redirect_uri: str | None = None
    scopes: tuple[str, ...] = field(default_factory=lambda: ("openid", "profile", "email"))
    user_resolver: str | None = None
    idp_hint: str | None = None
    required_groups: tuple[str, ...] = field(default_factory=tuple)
    required_roles: tuple[str, ...] = field(default_factory=tuple)
    enforce_local_active: bool = False

    @property
    def issuer(self) -> str:
        return f"{self.server_url.rstrip('/')}/realms/{self.realm}"

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    @property
    def expected_audience(self) -> str:
        return self.audience or self.client_id

    def resolve_user_callable(self) -> Callable[[dict[str, Any]], Any]:
        if not self.user_resolver:
            raise ImproperlyConfiguredError(
                "PYOBS_AUTH['USER_RESOLVER'] is not set - pyobs-auth needs a"
                " callable(claims: dict) -> User to map a validated token to a local user"
            )
        module_path, _, attr = self.user_resolver.rpartition(".")
        if not module_path:
            raise ImproperlyConfiguredError(f"PYOBS_AUTH['USER_RESOLVER'] is not a dotted path: {self.user_resolver!r}")
        module = import_module(module_path)
        return getattr(module, attr)


class ImproperlyConfiguredError(Exception):
    pass


def _as_tuple(value: Any) -> tuple[str, ...]:
    """A bare string (a common mistake for a "one group" REQUIRED_GROUPS/REQUIRED_ROLES value)
    would otherwise silently `tuple()`-split into individual characters instead of raising -
    normalize it to a one-element tuple instead."""
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _as_bool(value: Any) -> bool:
    """`bool("False")` is True - a string value (e.g. from naive env-var parsing) needs an
    explicit check rather than Python's default truthiness."""
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return bool(value)


_REQUIRED_KEYS = ("SERVER_URL", "REALM", "CLIENT_ID")


def keycloak_configured() -> bool:
    """Whether PYOBS_AUTH holds what `get_settings` needs, for services where Keycloak is optional."""
    from django.conf import settings as django_settings

    raw: dict[str, Any] = getattr(django_settings, "PYOBS_AUTH", None) or {}
    return all(raw.get(key) for key in _REQUIRED_KEYS)


def password_login_enabled() -> bool:
    """Whether local passwords are accepted: PYOBS_AUTH['PASSWORD_LOGIN'], or if that is unset, None
    or empty, only where nobody could log in through Keycloak in the browser."""
    from django.conf import settings as django_settings

    raw: dict[str, Any] = getattr(django_settings, "PYOBS_AUTH", None) or {}
    explicit = raw.get("PASSWORD_LOGIN")
    if explicit is None or explicit == "":
        return not (keycloak_configured() and raw.get("REDIRECT_URI"))
    return _as_bool(explicit)


def get_settings() -> KeycloakSettings:
    """Build KeycloakSettings from Django's PYOBS_AUTH setting."""
    from django.conf import settings as django_settings

    raw: dict[str, Any] | None = getattr(django_settings, "PYOBS_AUTH", None)
    if not raw:
        raise ImproperlyConfiguredError("PYOBS_AUTH setting is missing")

    missing = [key for key in _REQUIRED_KEYS if not raw.get(key)]
    if missing:
        raise ImproperlyConfiguredError(f"PYOBS_AUTH is missing required key(s): {', '.join(missing)}")

    return KeycloakSettings(
        server_url=raw["SERVER_URL"],
        realm=raw["REALM"],
        client_id=raw["CLIENT_ID"],
        client_secret=raw.get("CLIENT_SECRET"),
        audience=raw.get("AUDIENCE"),
        redirect_uri=raw.get("REDIRECT_URI"),
        post_logout_redirect_uri=raw.get("POST_LOGOUT_REDIRECT_URI"),
        scopes=tuple(raw.get("SCOPES", ("openid", "profile", "email"))),
        user_resolver=raw.get("USER_RESOLVER"),
        idp_hint=raw.get("IDP_HINT"),
        required_groups=_as_tuple(raw.get("REQUIRED_GROUPS")),
        required_roles=_as_tuple(raw.get("REQUIRED_ROLES")),
        enforce_local_active=_as_bool(raw.get("ENFORCE_LOCAL_ACTIVE", False)),
    )
