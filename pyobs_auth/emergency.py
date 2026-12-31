"""One-time login links, for getting in when Keycloak is down.

`manage.py emergency_link` creates one, so shell access on the server is what proves who you are.
A link is a row in Django's session table, under a hash of the token: that table exists in every
service, whatever its database, and is shared by all of its containers. Not a signed token without
storage, because that would let anyone who knows SECRET_KEY make their own links.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta
from typing import Any

from django.contrib.auth import get_user_model
from django.utils import timezone

LINK_LIFETIME = timedelta(minutes=10)
SESSION_LIFETIME = timedelta(hours=1)

_USER_KEY = "pyobs_auth_emergency_user"


def _row_key(token: str) -> str:
    # session_key holds 40 characters
    return hashlib.sha256(token.encode()).hexdigest()[:40]


def _sessions() -> Any:
    # Imported late: a service with cookie sessions may not have the table's app installed.
    from django.contrib.sessions.models import Session

    return Session.objects


def create_token(user: Any) -> str:
    token = secrets.token_urlsafe(32)
    sessions = _sessions()
    sessions.create(
        session_key=_row_key(token),
        session_data=sessions.encode({_USER_KEY: str(user.pk)}),
        expire_date=timezone.now() + LINK_LIFETIME,
    )
    return token


def consume_token(token: str) -> Any:
    """The active user the link was made for, exactly once and only before it expires, else None."""
    row = _sessions().filter(session_key=_row_key(token)).first()
    if row is None:
        return None
    user_id = row.get_decoded().get(_USER_KEY)
    if user_id is None:
        return None
    # only one of several concurrent requests gets to delete the row
    deleted, _ = _sessions().filter(session_key=row.session_key).delete()
    if not deleted or row.expire_date < timezone.now():
        return None
    return get_user_model().objects.filter(pk=user_id, is_active=True).first()
