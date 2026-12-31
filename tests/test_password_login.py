from datetime import timedelta
from io import StringIO

import pytest
from django.conf import settings
from django.contrib.auth.models import User
from django.contrib.sessions.models import Session
from django.core.management import CommandError, call_command
from django.test import Client, override_settings
from django.utils import timezone

from pyobs_auth import password_login_enabled
from pyobs_auth.roles import sync_django_admin

PASSWORD = "pyobs_auth.backends.PasswordBackend"
KEYCLOAK = "pyobs_auth.backends.KeycloakBackend"
OFF = settings.PYOBS_AUTH
ON = {**OFF, "PASSWORD_LOGIN": True}

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _backends():
    with override_settings(AUTHENTICATION_BACKENDS=[PASSWORD, KEYCLOAK], PYOBS_AUTH_LOGIN_BACKEND=KEYCLOAK):
        yield


@pytest.fixture
def admin():
    return User.objects.create_superuser("admin", password="secret")


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({}, False),
        ({"PASSWORD_LOGIN": None}, False),
        ({"PASSWORD_LOGIN": ""}, False),
        ({"PASSWORD_LOGIN": "true"}, True),
        ({"SERVER_URL": ""}, True),
        ({"SERVER_URL": "", "PASSWORD_LOGIN": "false"}, False),
        # only the API takes Keycloak tokens, nobody could log in in the browser
        ({"REDIRECT_URI": ""}, True),
    ],
)
def test_password_login_enabled(changes, expected):
    with override_settings(PYOBS_AUTH={**OFF, **changes}):
        assert password_login_enabled() is expected


def test_passwords_are_refused_with_keycloak_and_accepted_without(admin):
    assert not Client().login(username="admin", password="secret")
    with override_settings(PYOBS_AUTH={}):
        assert Client().login(username="admin", password="secret")


def test_turning_passwords_off_ends_password_sessions_but_not_keycloak_ones(admin):
    by_password, by_keycloak = Client(), Client()
    with override_settings(PYOBS_AUTH=ON):
        assert by_password.login(username="admin", password="secret")
        by_keycloak.force_login(admin, backend=KEYCLOAK)
        assert by_password.get("/admin/").status_code == 200

    assert by_password.get("/admin/").status_code == 302
    assert by_keycloak.get("/admin/").status_code == 200


def test_admin_login_goes_to_keycloak_and_only_passes_local_targets_on():
    response = Client().get("/admin/login/?next=/admin/auth/")
    assert response.url == "/accounts/keycloak/login/?next=%2Fadmin%2Fauth%2F"
    response = Client().get("/admin/login/?next=https://evil.example.org/")
    assert response.url == "/accounts/keycloak/login/?next=%2Fadmin%2F"


def test_admin_login_does_not_accept_a_posted_password(admin):
    client = Client()
    client.post("/admin/login/", {"username": "admin", "password": "secret"})
    assert "_auth_user_id" not in client.session


def test_admin_login_tells_a_user_without_the_role_instead_of_looping():
    client = Client()
    client.force_login(User.objects.create(username="plain"), backend=KEYCLOAK)
    assert client.get("/admin/", follow=True).status_code == 403


def test_admin_login_keeps_the_form_while_passwords_are_on(admin):
    with override_settings(PYOBS_AUTH=ON):
        assert b'name="password"' in Client().get("/admin/login/").content


def _link(**options) -> str:
    out = StringIO()
    call_command("emergency_link", stdout=out, stderr=StringIO(), **options)
    return out.getvalue().splitlines()[1]


def _path(link: str) -> str:
    return link.removeprefix("https://archive.example.org")


def test_emergency_link_logs_in_once_for_an_hour(admin):
    link = _link(username="admin")
    assert link.startswith("https://archive.example.org/accounts/keycloak/emergency/")

    client = Client()
    assert client.get(_path(link)).status_code == 200  # a preview doesn't use it up
    assert client.post(_path(link)).url == "/admin/"
    assert client.get("/admin/").status_code == 200
    assert 3500 < client.session.get_expiry_age() <= 3600

    assert Client().post(_path(link)).status_code == 403


def test_emergency_link_needs_a_csrf_token(admin):
    link = _path(_link(username="admin"))
    assert Client(enforce_csrf_checks=True).post(link).status_code == 403
    assert Client().post(link).status_code == 302  # refused before the link was used up


def test_emergency_link_expires(admin):
    link = _link(username="admin")
    Session.objects.update(expire_date=timezone.now() - timedelta(seconds=1))
    assert Client().post(_path(link)).status_code == 403


def test_emergency_link_is_refused_for_a_user_deactivated_since(admin):
    link = _link(username="admin")
    User.objects.update(is_active=False)
    assert Client().post(_path(link)).status_code == 403


def test_emergency_token_is_not_stored_and_an_ordinary_session_key_is_no_token(admin):
    token = _path(_link(username="admin")).rstrip("/").rsplit("/", 1)[1]
    assert not Session.objects.filter(session_key=token).exists()

    client = Client()
    client.force_login(admin, backend=KEYCLOAK)
    assert Client().post(f"/accounts/keycloak/emergency/{client.session.session_key}/").status_code == 403


def test_emergency_link_username(admin):
    with override_settings(ADMIN_USERNAME="admin"):
        assert _link()
    with pytest.raises(CommandError, match="--username.*Superusers: admin"):
        _link()
    with pytest.raises(CommandError, match="No active user 'nobody'"):
        _link(username="nobody")


def test_emergency_link_url_option(admin):
    link = _link(username="admin", url="https://other.example.org/")
    assert link.startswith("https://other.example.org/accounts/keycloak/emergency/")


def _claims(*roles, client="archive", **more):
    return {"resource_access": {client: {"roles": list(roles)}}, **more}


def test_django_admin_role_is_granted_and_revoked():
    user = User.objects.create(username="person")
    sync_django_admin(user, _claims("django-admin", azp="archive"))
    user.refresh_from_db()
    assert user.is_staff and user.is_superuser

    sync_django_admin(user, _claims("something-else"))
    user.refresh_from_db()
    assert not user.is_staff and not user.is_superuser


def test_django_admin_role_of_another_client_does_not_count():
    user = User.objects.create(username="person")
    sync_django_admin(user, _claims("django-admin", client="portal"))
    assert not user.is_staff


def test_tokens_issued_to_another_client_change_nothing():
    user = User.objects.create(username="person", is_staff=True, is_superuser=True)
    sync_django_admin(user, {"azp": "web-client"})
    user.refresh_from_db()
    assert user.is_staff and user.is_superuser

    plain = User.objects.create(username="plain")
    sync_django_admin(plain, _claims("django-admin", azp="web-client"))
    assert not plain.is_staff
