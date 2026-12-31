from __future__ import annotations

from django.http import HttpRequest
from django.utils.http import url_has_allowed_host_and_scheme


def safe_next_url(request: HttpRequest, url: str | None, default: str) -> str:
    """``url`` if it stays on the host of this request, otherwise ``default``.

    For redirect targets that come from the browser, e.g. ``?next=``.
    """
    if url and url_has_allowed_host_and_scheme(
        url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return url
    return default
