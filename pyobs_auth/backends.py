"""Authentication backends for services that turn password logins off once Keycloak is set up::

    AUTHENTICATION_BACKENDS = [
        "pyobs_auth.backends.PasswordBackend",
        "pyobs_auth.backends.KeycloakBackend",
    ]
    PYOBS_AUTH_LOGIN_BACKEND = "pyobs_auth.backends.KeycloakBackend"

Django stores the backend of a login in its session and asks that backend for the user on every
request. Two backends therefore tell password sessions from the others, so that turning password
login off also ends the password sessions that are still open.
"""

from __future__ import annotations

from typing import Any

from django.contrib.auth.backends import ModelBackend

from .settings import password_login_enabled


class PasswordBackend(ModelBackend):
    """Local username and password, only while `password_login_enabled()`."""

    def authenticate(self, request: Any, username: Any = None, password: Any = None, **kwargs: Any) -> Any:
        if not password_login_enabled():
            return None
        return super().authenticate(request, username=username, password=password, **kwargs)

    def get_user(self, user_id: Any) -> Any:
        if not password_login_enabled():
            return None
        return super().get_user(user_id)


class KeycloakBackend(ModelBackend):
    """The sessions of Keycloak logins and emergency links. Never accepts a password."""

    def authenticate(self, request: Any, username: Any = None, password: Any = None, **kwargs: Any) -> Any:
        return None
