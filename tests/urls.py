from django.contrib import admin
from django.urls import include, path

from pyobs_auth.views import admin_login

urlpatterns = [
    path("accounts/keycloak/", include("pyobs_auth.urls")),
    path("admin/login/", admin_login),
    path("admin/", admin.site.urls),
]
