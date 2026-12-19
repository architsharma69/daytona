"""
Dev B: HTTP security header check.

Runs inside the Daytona sandbox. Standard library only.
The sandbox runner puts a CONFIG line above this script.

To test on your laptop instead:
    python auditor/checks/headers.py http://localhost:5050

Prints exactly one line:  AUDIT_RESULT {...json...}
HTTPS-only headers (HSTS) are listed under "skipped" when the site is plain HTTP.
"""
import json
import re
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
COMPONENT = "HTTP response headers (GET /)"


def fetch_headers(path="/"):
    req = urllib.request.Request(TARGET + path, method="GET", headers={"User-Agent": "audit-bot"})
    try:
        resp = urllib.request.urlopen(req, timeout=TIMEOUT)
        return resp.status, resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers


def result(rid, title, failed, severity, header, value, extra=None):
    evidence = {"request": "GET /", "status_code": STATUS, "header": header, "value": value}
    evidence.update(extra or {})
    return {"id": rid, "title": title, "outcome": "fail" if failed else "pass",
            "severity": severity, "component": COMPONENT, "evidence": evidence}


def run():
    global STATUS
    STATUS, h = fetch_headers("/")
    csp = h.get("Content-Security-Policy")
    xfo = h.get("X-Frame-Options")
    frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    nosniff = (h.get("X-Content-Type-Options") or "").strip().lower() == "nosniff"
    results = [
        result("missing_csp", "Missing Content-Security-Policy", not csp, "medium",
               "Content-Security-Policy", csp),
        result("missing_clickjacking_protection", "Missing anti-clickjacking protection",
               not (xfo or frame_ancestors), "medium", "X-Frame-Options",
               xfo, {"csp_frame_ancestors": frame_ancestors}),
        result("missing_nosniff", "Missing X-Content-Type-Options: nosniff", not nosniff, "low",
               "X-Content-Type-Options", h.get("X-Content-Type-Options")),
        result("missing_referrer_policy", "Missing Referrer-Policy", not h.get("Referrer-Policy"), "low",
               "Referrer-Policy", h.get("Referrer-Policy")),
    ]
    skipped = []
    if IS_HTTPS:
        hsts = h.get("Strict-Transport-Security")
        results.append(result("missing_hsts", "Missing Strict-Transport-Security (HSTS)", not hsts, "medium",
                              "Strict-Transport-Security", hsts))
    else:
        skipped.append("Strict-Transport-Security: only meaningful on HTTPS, and this site is plain HTTP")

    for name in ("Server", "X-Powered-By"):
        value = h.get(name)
        if value and re.search(r"\d", value):  # a version number is shown
            results.append(result("server_version_disclosure", f"{name} header reveals software versions",
                                  True, "informational", name, value))
    return results, skipped


STATUS = None
output = {"check": "security_headers", "status": "completed", "error": None,
          "requests_made": 1, "results": [], "skipped": []}
try:
    output["results"], output["skipped"] = run()
except Exception as e:  # never crash the pipeline
    output.update(status="error", error=f"{type(e).__name__}: {str(e)[:200]}")
print("AUDIT_RESULT " + json.dumps(output))
