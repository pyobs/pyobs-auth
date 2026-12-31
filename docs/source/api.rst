API Reference
#############

Python API — this library has no REST API of its own, just the browser-facing views below.

KeycloakClient
**************
.. autoclass:: pyobs_auth.client.KeycloakClient
   :members:
   :show-inheritance:

.. autoclass:: pyobs_auth.client.AuthorizationRequest
   :members:

.. autoclass:: pyobs_auth.client.TokenExchangeError

TokenValidator
**************
.. autoclass:: pyobs_auth.validation.TokenValidator
   :members:
   :show-inheritance:

.. autoclass:: pyobs_auth.validation.TokenValidationError

KeycloakAuthentication
************************
.. autoclass:: pyobs_auth.authentication.KeycloakAuthentication
   :members:
   :show-inheritance:

``authenticate_bearer()``
**************************
.. autofunction:: pyobs_auth.bearer.authenticate_bearer

.. autoclass:: pyobs_auth.bearer.BearerError

.. autofunction:: pyobs_auth.settings.keycloak_configured

``authorize()``
****************
.. autofunction:: pyobs_auth.authorization.authorize

.. autoclass:: pyobs_auth.authorization.AuthorizationError

KeycloakSessionRefreshMiddleware
*********************************
.. autoclass:: pyobs_auth.middleware.KeycloakSessionRefreshMiddleware
   :members:
   :show-inheritance:

Views
*****
.. autoclass:: pyobs_auth.views.LoginView
   :members:
   :show-inheritance:

.. autoclass:: pyobs_auth.views.CallbackView
   :members:
   :show-inheritance:

.. autoclass:: pyobs_auth.views.LogoutView
   :members:
   :show-inheritance:

.. autoclass:: pyobs_auth.views.EmergencyLoginView
   :members:
   :show-inheritance:

.. autofunction:: pyobs_auth.views.admin_login

Password logins and Django admin
********************************
.. automodule:: pyobs_auth.backends
   :members:

.. autofunction:: pyobs_auth.roles.sync_django_admin

.. autofunction:: pyobs_auth.settings.password_login_enabled

.. autofunction:: pyobs_auth.redirects.safe_next_url

Settings
********
.. autoclass:: pyobs_auth.settings.KeycloakSettings
   :members:

.. autoclass:: pyobs_auth.settings.ImproperlyConfiguredError
