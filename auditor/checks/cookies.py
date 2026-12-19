"""
Dev B: session cookie security check.

Runs inside the Daytona sandbox. Standard library only.
The sandbox runner puts a CONFIG line above this script.

To test on your laptop instead:
    python auditor/checks/cookies.py http://localhost:5050

Logs in with the first test account and inspects the flags on every cookie the login sets.
Prints exactly one line:  AUDIT_RESULT {...json...}
Never prints cookie values or passwords. The Secure flag is listed under "skipped" on plain HTTP.
"""
import json
import urllib.error
import urllib.request

try:
    CONFIG  # noqa: F821  (injected by the sandbox runner)
except NameError:
    import sys
    CONFIG = {
        "target": sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5050",
        "accounts": {"alice": "alice-demo-pass", "bob": "bob-demo-pass"},
        "timeout": 10,
        "max_requests": 25,
    }

TARGET = CONFIG["target"].rstrip("/")
TIMEOUT = CONFIG.get("timeout", 10)
IS_HTTPS = TARGET.startswith("https://")
LOGIN_PATH = "/api/login"

# Severity of a missing flag: (session cookie, any other cookie)
SEVERITY = {"httponly": ("medium", "low"), "secure": ("medium", "low"), "samesite": ("low", "informational")}


def login(username, password):
    """POST the JSON login. Returns (status, list of raw Set-Cookie header values)."""
    req = urllib.request.Request(
        TARGET + LOGIN_PATH, method="POST",
        data=json.dumps({"username": username, "password": password}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "audit-bot"})
    try:
        resp = urllib.request.urlopen(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        resp = e
    return resp.status if hasattr(resp, "status") else resp.code, resp.headers.get_all("Set-Cookie") or []


def parse_set_cookie(raw):
    """Returns (name, flags). The cookie's value is dropped here and never kept."""
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        key, _, val = p.partition("=")
        attrs[key.strip().lower()] = val.strip()
    return name, {"HttpOnly": "httponly" in attrs, "Secure": "secure" in attrs,
                  "SameSite": attrs.get("samesite") or None}


def is_session_cookie(name):
    n = name.lower()
    return "sess" in n or n in ("sid", "connect.sid", "jsessionid", "phpsessid", "auth", "token")


def result(name, flag, failed, session, flags, title):
    severity = SEVERITY[flag][0 if session else 1]
    return {"id": f"cookie_{name}_{flag}", "title": title, "outcome": "fail" if failed else "pass",
            "severity": severity, "component": f"Set-Cookie: {name} ({'POST ' + LOGIN_PATH})",
            "evidence": {"request": f"POST {LOGIN_PATH} as a test account", "cookie": name,
                         "session_cookie": session, "flags": flags}}


def run():
    username, password = next(iter(CONFIG["accounts"].items()))
    status, raw_cookies = login(username, password)
    if status != 200 or not raw_cookies:
        reason = "login with the test account failed" if status != 200 else "login set no cookies"
        return [{"id": "cookie_login", "title": "Cookie flags could not be checked", "outcome": "inconclusive",
                 "severity": "informational", "component": f"POST {LOGIN_PATH}",
                 "evidence": {"status_code": status, "reason": reason}}], []

    results, skipped = [], []
    for raw in raw_cookies:
        name, flags = parse_set_cookie(raw)
        session = is_session_cookie(name)
        kind = "Session cookie" if session else "Cookie"
        results.append(result(name, "httponly", not flags["HttpOnly"], session, flags,
                              f"{kind} '{name}' readable by JavaScript (no HttpOnly)"))
        samesite = (flags["SameSite"] or "").lower()
        weak_samesite = samesite not in ("lax", "strict") and not (samesite == "none" and flags["Secure"])
        results.append(result(name, "samesite", weak_samesite, session, flags,
                              f"{kind} '{name}' sent on cross-site requests (no SameSite)"))
        if IS_HTTPS:
            results.append(result(name, "secure", not flags["Secure"], session, flags,
                                  f"{kind} '{name}' can be sent over plain HTTP (no Secure)"))
        elif not skipped:
            skipped.append("Secure flag: only meaningful on HTTPS, and this site is plain HTTP")
    return results, skipped


output = {"check": "cookie_security", "status": "completed", "error": None,
          "requests_made": 1, "results": [], "skipped": []}
try:
    output["results"], output["skipped"] = run()
except Exception as e:  # never crash the pipeline
    output.update(status="error", error=f"{type(e).__name__}: {str(e)[:200]}")
print("AUDIT_RESULT " + json.dumps(output))
