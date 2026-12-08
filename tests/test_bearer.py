import subprocess
import sys

import pytest
import responses
from django.conf import settings as django_settings
from django.contrib.auth.models import User
from django.test import override_settings

from pyobs_auth import BearerError, authenticate_bearer, keycloak_configured
from pyobs_auth.settings import ImproperlyConfiguredError

from .helpers import generate_signing_keys, register_discovery_and_jwks


def pyobs_auth_settings(**overrides):
    return override_settings(PYOBS_AUTH={**django_settings.PYOBS_AUTH, **overrides})


def refused_with(header):
    with pytest.raises(BearerError) as exc:
        authenticate_bearer(header)
    return exc.value.status


@pytest.fixture
def sign(signing_keys, make_claims, monkeypatch):
    """Authorization header for a token with the given claims, with Keycloak mocked."""
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        register_discovery_and_jwks(mock, signing_keys, monkeypatch)
        yield lambda **claims: f"Bearer {signing_keys.sign(make_claims(**claims))}"


@pytest.mark.parametrize("header", [None, "", b"", "Token sometoken", "Bearer not-a-jwt", b"Bearer \xff\xfe"])
def test_nothing_to_check(header):
    assert authenticate_bearer(header) is None


@pytest.mark.parametrize("header", ["Bearer", "Bearer one two"])
def test_malformed_header_is_401(header):
    assert refused_with(header) == 401


@pytest.mark.django_db
def test_valid_token_as_str_and_bytes(sign):
    header = sign(sub="someone")
    for value in (header, header.encode()):
        user, claims = authenticate_bearer(value)
        assert user.username == "someone"
        assert claims["sub"] == "someone"


def test_other_issuer_is_not_ours(sign):
    assert authenticate_bearer(sign(iss="https://elsewhere.example.org/realms/x")) is None


@pytest.mark.parametrize("claims", [{"exp": 1}, {"aud": "another-service"}])
def test_invalid_token_is_401(sign, claims):
    assert refused_with(sign(**claims)) == 401


def test_bad_signature_is_401(sign, make_claims):
    assert refused_with(f"Bearer {generate_signing_keys().sign(make_claims())}") == 401


@pytest.mark.django_db
def test_missing_group_is_403_and_mints_no_user(sign):
    with pyobs_auth_settings(REQUIRED_GROUPS=["/pyobs-web-admin"]):
        assert refused_with(sign(sub="outsider", groups=[])) == 403
    assert not User.objects.filter(username="outsider").exists()


@pytest.mark.django_db
def test_resolver_rejection_is_403(sign):
    with pyobs_auth_settings(USER_RESOLVER="tests.helpers.resolve_user_or_reject"):
        assert refused_with(sign(email="reject@example.org")) == 403


@pytest.mark.django_db
def test_inactive_user(sign):
    User.objects.create(username="inactive", is_active=False)
    header = sign(sub="inactive")
    assert authenticate_bearer(header) is not None
    with pyobs_auth_settings(ENFORCE_LOCAL_ACTIVE=True):
        assert refused_with(header) == 403


@pytest.mark.parametrize("missing", ["SERVER_URL", "REALM", "CLIENT_ID"])
def test_keycloak_not_configured(missing):
    assert keycloak_configured()
    with pyobs_auth_settings(**{missing: ""}):
        assert not keycloak_configured()
        with pytest.raises(ImproperlyConfiguredError):
            authenticate_bearer("Bearer abc")


def test_keycloak_not_configured_without_the_setting():
    with override_settings(PYOBS_AUTH=None):
        assert not keycloak_configured()


def test_does_not_need_drf():
    code = "import sys, pyobs_auth.bearer; sys.exit('rest_framework' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
