/*
 * Sends the browser to the login page once the session has ended on the server (for example after
 * the laptop slept long enough for the Keycloak refresh token to expire, see
 * KeycloakSessionRefreshMiddleware). Without this, fetch/XHR calls just fail and the page shows
 * nothing or a generic error.
 *
 * Include it once in the base template, with the login URL of the project:
 *
 *   <script src="{% static 'pyobs_auth/session-expired.js' %}" data-login-url="{% url 'login' %}"></script>
 *
 * A request counts as "session ended" if it goes to this site and either answers 401, or was
 * redirected to the login page (what a login middleware does for fetch). 403 does not count, since
 * that also means "not allowed". Network errors do not count either, so waking up with the network
 * still down does not bounce anyone.
 *
 * A page with unsaved input can ask first: define window.pyobsHasUnsavedChanges as a function that
 * returns true in that case. The user is then asked with confirm() and can stay to save a copy of
 * their input. They are asked once per page load.
 */
(function () {
  "use strict";

  var script =
    document.currentScript || document.querySelector("script[data-login-url][src*='session-expired']");
  var loginUrl = script && script.getAttribute("data-login-url");
  if (!loginUrl) return;

  var loginPath = new URL(loginUrl, window.location.href).pathname;
  var handled = false;

  function parse(url) {
    try {
      return new URL(url, window.location.href);
    } catch (e) {
      return null;
    }
  }

  function endsSession(status, requestedUrl, finalUrl, redirected) {
    var url = parse(finalUrl || requestedUrl);
    if (!url || url.origin !== window.location.origin) return false;
    if (status === 401) return true;
    return Boolean(redirected) && url.pathname === loginPath;
  }

  function goToLogin() {
    if (handled || window.location.pathname === loginPath) return;
    handled = true;
    var ask = window.pyobsHasUnsavedChanges;
    if (
      typeof ask === "function" &&
      ask() &&
      !window.confirm("Your session has expired. Go to the login page? Unsaved changes on this page will be lost.")
    ) {
      return;
    }
    var next = window.location.pathname + window.location.search;
    window.location.assign(loginUrl + (loginUrl.indexOf("?") < 0 ? "?" : "&") + "next=" + encodeURIComponent(next));
  }

  if (typeof window.fetch === "function") {
    var originalFetch = window.fetch;
    window.fetch = function (input) {
      var requested = typeof input === "string" || input instanceof URL ? String(input) : input && input.url;
      return originalFetch.apply(this, arguments).then(function (response) {
        if (endsSession(response.status, requested, response.url, response.redirected)) goToLogin();
        return response;
      });
    };
  }

  var originalSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function () {
    this.addEventListener("load", function () {
      // XHR follows redirects without telling, so compare the final URL with the login page.
      var redirected = Boolean(this.responseURL) && parse(this.responseURL).pathname === loginPath;
      if (endsSession(this.status, this.responseURL, this.responseURL, redirected)) goToLogin();
    });
    return originalSend.apply(this, arguments);
  };
})();
