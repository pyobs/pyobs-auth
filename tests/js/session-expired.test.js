import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";

const source = readFileSync("pyobs_auth/static/pyobs_auth/session-expired.js", "utf8");
const origin = window.location.origin;

let assign;
let realFetch;
const realSend = XMLHttpRequest.prototype.send;

function load(loginUrl = "/login/") {
  document.head.innerHTML = `<script src="/static/pyobs_auth/session-expired.js" data-login-url="${loginUrl}"></script>`;
  new Function(source)();
}

function answer(status, { url = `${origin}/api/x/`, redirected = false } = {}) {
  const response = new Response("{}", { status });
  Object.defineProperty(response, "url", { value: url });
  Object.defineProperty(response, "redirected", { value: redirected });
  return response;
}

beforeEach(() => {
  assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, assign, pathname: "/tasks/", search: "?a=1", origin, href: `${origin}/tasks/?a=1` });
  realFetch = vi.fn();
  window.fetch = realFetch;
  delete window.pyobsHasUnsavedChanges;
});

afterEach(() => {
  XMLHttpRequest.prototype.send = realSend; // each load() wraps it again
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("session-expired fetch", () => {
  it("goes to the login page on 401 and keeps the page as next", async () => {
    load();
    realFetch.mockResolvedValue(answer(401));
    await window.fetch("/api/x/");
    expect(assign).toHaveBeenCalledWith("/login/?next=%2Ftasks%2F%3Fa%3D1");
  });

  it("goes to the login page when a request was redirected there", async () => {
    load();
    realFetch.mockResolvedValue(answer(200, { url: `${origin}/login/?next=/api/x/`, redirected: true }));
    await window.fetch("/api/x/");
    expect(assign).toHaveBeenCalledOnce();
  });

  it("returns the response untouched", async () => {
    load();
    const response = answer(401);
    realFetch.mockResolvedValue(response);
    expect(await window.fetch("/api/x/")).toBe(response);
  });

  it("ignores 403, 500, and plain 200", async () => {
    load();
    for (const status of [403, 500, 200]) {
      realFetch.mockResolvedValueOnce(answer(status));
      await window.fetch("/api/x/");
    }
    expect(assign).not.toHaveBeenCalled();
  });

  it("ignores network errors", async () => {
    load();
    realFetch.mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(window.fetch("/api/x/")).rejects.toThrow();
    expect(assign).not.toHaveBeenCalled();
  });

  it("ignores other sites", async () => {
    load();
    realFetch.mockResolvedValue(answer(401, { url: "https://other.example/api" }));
    await window.fetch("https://other.example/api");
    expect(assign).not.toHaveBeenCalled();
  });

  it("redirects only once for parallel requests", async () => {
    load();
    realFetch.mockImplementation(() => Promise.resolve(answer(401)));
    await Promise.all([window.fetch("/a"), window.fetch("/b"), window.fetch("/c")]);
    expect(assign).toHaveBeenCalledOnce();
  });

  it("does nothing on the login page itself", async () => {
    vi.stubGlobal("location", { ...window.location, assign, pathname: "/login/", search: "", origin });
    load();
    realFetch.mockResolvedValue(answer(401));
    await window.fetch("/api/x/");
    expect(assign).not.toHaveBeenCalled();
  });

  it("adds next with & if the login URL has a query", async () => {
    load("/login/?x=1");
    realFetch.mockResolvedValue(answer(401));
    await window.fetch("/api/x/");
    expect(assign).toHaveBeenCalledWith("/login/?x=1&next=%2Ftasks%2F%3Fa%3D1");
  });
});

describe("session-expired XHR", () => {
  function send(status, responseURL) {
    const xhr = new XMLHttpRequest();
    Object.defineProperty(xhr, "status", { value: status });
    Object.defineProperty(xhr, "responseURL", { value: responseURL });
    xhr.open("GET", "/frames/");
    xhr.send();
    xhr.dispatchEvent(new Event("load"));
  }

  it("goes to the login page on 401", () => {
    load();
    send(401, `${origin}/frames/`);
    expect(assign).toHaveBeenCalledOnce();
  });

  it("goes to the login page when XHR was redirected there", () => {
    load();
    send(200, `${origin}/login/?next=/frames/`);
    expect(assign).toHaveBeenCalledOnce();
  });

  it("ignores 200 and 403", () => {
    load();
    send(200, `${origin}/frames/`);
    send(403, `${origin}/frames/`);
    expect(assign).not.toHaveBeenCalled();
  });
});

describe("session-expired unsaved changes", () => {
  it("asks first and leaves if confirmed", async () => {
    load();
    window.pyobsHasUnsavedChanges = () => true;
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    realFetch.mockResolvedValue(answer(401));
    await window.fetch("/api/x/");
    expect(confirm).toHaveBeenCalledOnce();
    expect(assign).toHaveBeenCalledOnce();
  });

  it("stays, and does not ask again, if cancelled", async () => {
    load();
    window.pyobsHasUnsavedChanges = () => true;
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    realFetch.mockResolvedValue(answer(401));
    await window.fetch("/api/x/");
    await window.fetch("/api/y/");
    expect(confirm).toHaveBeenCalledOnce();
    expect(assign).not.toHaveBeenCalled();
  });

  it("does not ask without unsaved changes", async () => {
    load();
    window.pyobsHasUnsavedChanges = () => false;
    const confirm = vi.spyOn(window, "confirm");
    realFetch.mockResolvedValue(answer(401));
    await window.fetch("/api/x/");
    expect(confirm).not.toHaveBeenCalled();
    expect(assign).toHaveBeenCalledOnce();
  });
});

describe("session-expired without login URL", () => {
  it("leaves fetch alone", () => {
    document.head.innerHTML = `<script src="/static/pyobs_auth/session-expired.js"></script>`;
    new Function(source)();
    expect(window.fetch).toBe(realFetch);
  });
});
