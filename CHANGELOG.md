# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries for releases before this file existed were generated from commit subjects.

## [Unreleased]

## [2.4.0] - 2026-12-31

- Fix open redirect: `next` is only followed after login and logout if it stays on the same host. Before, a prepared link could send users to another site. Without a valid `next`, users go to the service's own root, also under a sub-path. `safe_next_url()` does the check for a service's own views.
- Add `PasswordBackend` and `KeycloakBackend`: password logins are off where Keycloak is configured, and open password sessions end. `PYOBS_AUTH["PASSWORD_LOGIN"]` overrides that. Nothing changes for services that keep Django's `ModelBackend`.
- Add `manage.py emergency_link`, which prints a one-time login link for when Keycloak is down
- Add `sync_django_admin()` for a `USER_RESOLVER`: the Keycloak client role `django-admin` makes a user a full Django admin, and its absence takes that away
- Add `admin_login`, which sends `/admin/login/` to Keycloak while password logins are off

## [2.3.0] - 2026-12-20

- Add `pyobs_auth/session-expired.js`: sends the browser to the login page when a fetch/XHR call answers 401 or is redirected to the login page, after asking with `confirm()` if the page reports unsaved changes through `window.pyobsHasUnsavedChanges`. Needs `{% static %}` of the file, so projects that include it must require this version.

## [2.2.0] - 2026-12-08

- Add `authenticate_bearer()` to check bearer tokens without DRF, with 401 and 403 told apart in `BearerError`
- Add `keycloak_configured()` for services where Keycloak is optional
- `KeycloakAuthentication` now uses `authenticate_bearer()`; its responses are unchanged, except that an Authorization header with undecodable bytes is no longer a server error

## [2.1.0] - 2026-08-31

- Add API/architecture docs and retrospective plan for the authorize() gate (#15)
- Recommend ENFORCE_LOCAL_ACTIVE=True in example config and docs, preserving pre-2.1 activation behavior by default
- Lower non-invalid_grant refresh-failure log to debug; avoids warning-per-request flood during a Keycloak outage
- Address review: signed-cookie sessions, refresh-failure handling, auth ordering, config parsing
- Centralize authorization via Keycloak groups/roles

## [2.0.0] - 2026-08-26

- Remove cross-repo specs/ link from Sphinx docs
- Add Dependabot auto-merge workflow for patch/minor updates
- Add .readthedocs.yml
- Add Sphinx docs from scratch
- Update pyobs-robotic-backend references to pyobs-portal
- Add IDP_HINT support for one-click IdP login
- Render a styled error page instead of bare-text 400s
- Refuse login/authentication for inactive resolved users
- Allow Django 6, not just 5.2, in the dependency pin
- Add Keycloak SSO logout (RP-Initiated Logout)
- Fix redirect to blank Location when next param is present but empty
- KeycloakAuthentication: defer instead of raising for tokens from another issuer
- Add GitHub Actions workflow to publish to PyPI on version tags
- to version 2.0.0.dev0
- Initial implementation: Keycloak/OIDC client, JWKS validation, DRF authentication
