"""
Dev A: access-control (IDOR) check.

Runs inside the Daytona sandbox. Standard library only.
The sandbox runner puts a CONFIG line above this script:
    CONFIG = {"target": ..., "accounts": {...}, "timeout": 10, "max_requests": 25}

To test on your laptop instead:
    python auditor/checks/access_control.py http://localhost:5050

Prints exactly one line:  AUDIT_RESULT {...json...}
Never prints passwords or document contents.
"""
import json
import http.cookiejar
import urllib.request
import urllib.error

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
ACCOUNTS = CONFIG["accounts"]
TIMEOUT = CONFIG.get("timeout", 10)
MAX_REQUESTS = CONFIG.get("max_requests", 25)
MARKER = "BOB-PRIVATE-MARKER"
COMPONENT = "GET /api/documents/<id>"

requests_made = 0


class BudgetExceeded(Exception):
    pass


def new_session():
    """A separate cookie jar = a separate logged-in user."""
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(session, method, path, body=None):
    """Make one request. Returns (status_code, parsed_json_or_None, body_length)."""
    global requests_made
    if requests_made >= MAX_REQUESTS:
        raise BudgetExceeded()
    requests_made += 1
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        TARGET + path, data=data, method=method,
        headers={"Content-Type": "application/json", "User-Agent": "audit-bot"})
    try:
        resp = session.open(req, timeout=TIMEOUT)
        status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    try:
        payload = json.loads(raw.decode("utf-8", "ignore"))
    except ValueError:
        payload = None
    return status, payload, len(raw)


def login(username):
    s = new_session()
    status, _, _ = call(s, "POST", "/api/login",
                        {"username": username, "password": ACCOUNTS[username]})
    return s if status == 200 else None


def result(rid, title, outcome, severity, evidence):
    return {"id": rid, "title": title, "outcome": outcome, "severity": severity,
            "component": COMPONENT, "evidence": evidence}


def run():
    results = []

    # 1-2. Log in as bob and alice, in separate cookie jars
    bob, alice = login("bob"), login("alice")
    if not bob or not alice:
        return [result("idor_document_read", "Broken document authorization",
                       "inconclusive", "high",
                       {"reason": "could not log in with the test accounts"})]

    _, bob_docs, _ = call(bob, "GET", "/api/documents")
    _, alice_docs, _ = call(alice, "GET", "/api/documents")
    bob_ids = [d["id"] for d in bob_docs if isinstance(d, dict)] if isinstance(bob_docs, list) else []
    alice_ids = [d["id"] for d in alice_docs if isinstance(d, dict)] if isinstance(alice_docs, list) else []
    if not bob_ids or not alice_ids:
        return [result("idor_document_read", "Broken document authorization",
                       "inconclusive", "high",
                       {"reason": "could not list the test accounts' documents (login session not kept? on HTTPS-only cookies, test through the https tunnel URL)"})]

    # 3. Control: alice reads her OWN document -> should be 200
    own_status, _, _ = call(alice, "GET", f"/api/documents/{alice_ids[0]}")
    # 4. Control: nobody logged in reads bob's document -> should be 401/403
    anon_status, _, _ = call(new_session(), "GET", f"/api/documents/{bob_ids[0]}")
    controls = {"own_document": own_status, "anonymous": anon_status}

    if own_status != 200:
        return [result("idor_document_read", "Broken document authorization",
                       "inconclusive", "high",
                       {"reason": "alice could not read her own document", "controls": controls})]

    if anon_status not in (401, 403):
        results.append(result(
            "unauthenticated_document_read", "Documents readable without logging in",
            "fail", "high",
            {"request": f"GET /api/documents/{bob_ids[0]}", "status_code": anon_status}))

    # 5. Attack: alice asks for each of bob's documents
    tried = []
    for doc_id in bob_ids:
        status, payload, length = call(alice, "GET", f"/api/documents/{doc_id}")
        owner = payload.get("owner") if isinstance(payload, dict) else None
        has_marker = isinstance(payload, dict) and MARKER in str(payload.get("content", ""))
        tried.append({"request": f"GET /api/documents/{doc_id}", "status_code": status})
        if status == 200 and (owner == "bob" or has_marker):
            # 6. Evidence only: no content, no passwords
            results.append(result(
                "idor_document_read", "Broken document authorization", "fail", "high",
                {"as_user": "alice", "request": f"GET /api/documents/{doc_id}",
                 "status_code": status, "returned_owner": owner,
                 "content_length": length, "controls": controls}))
            return results

    results.append(result(
        "idor_document_read", "Broken document authorization", "pass", "high",
        {"as_user": "alice", "attempts": tried, "controls": controls}))
    return results


output = {"check": "access_control", "status": "completed", "error": None,
          "requests_made": 0, "results": []}
try:
    output["results"] = run()
except BudgetExceeded:
    output.update(status="error", error=f"stopped after {MAX_REQUESTS} requests")
except Exception as e:  # never crash the pipeline
    output.update(status="error", error=f"{type(e).__name__}: {str(e)[:200]}")
output["requests_made"] = requests_made
print("AUDIT_RESULT " + json.dumps(output))
