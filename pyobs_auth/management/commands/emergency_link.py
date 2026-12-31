from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.urls import reverse

from pyobs_auth.emergency import LINK_LIFETIME, create_token


class Command(BaseCommand):
    help = "Print a one-time login link for a local user, for when Keycloak is down."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--username", help="Who to log in as (default: ADMIN_USERNAME)")
        parser.add_argument("--url", help="Address of this service, e.g. https://archive.example.org")

    def handle(self, *args: Any, **options: Any) -> None:
        users = get_user_model().objects.filter(is_active=True)
        username = options["username"] or getattr(django_settings, "ADMIN_USERNAME", "")
        user = users.filter(username=username).first() if username else None
        if user is None:
            problem = f"No active user {username!r}." if username else "Say who to log in as with --username."
            admins = ", ".join(users.filter(is_superuser=True).values_list("username", flat=True))
            raise CommandError(f"{problem} Superusers: {admins or 'none, create one with createsuperuser'}")

        token = create_token(user)
        redirect_uri = (getattr(django_settings, "PYOBS_AUTH", None) or {}).get("REDIRECT_URI")
        if options["url"]:
            link = options["url"].rstrip("/") + reverse("pyobs_auth:emergency", args=[token])
        elif redirect_uri:
            # next to .../callback/, which is known to be right from outside
            link = urljoin(redirect_uri, f"../emergency/{token}/")
        else:
            link = reverse("pyobs_auth:emergency", args=[token])

        minutes = int(LINK_LIFETIME.total_seconds() // 60)
        self.stdout.write(f"Logs in as {user.get_username()}, valid for {minutes} minutes, works once:\n{link}")
        if not link.startswith("http"):
            self.stdout.write("Put the address of this service in front, or use --url.")
        if not (user.is_staff and user.is_superuser):
            self.stderr.write(f"Note: {user.get_username()} is not a full admin, /admin/ will not (fully) work.")
