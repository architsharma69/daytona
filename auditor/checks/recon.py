"""
Dev B: recon. Gives the AI the facts it needs to choose checks.

Runs inside the Daytona sandbox. Standard library only.
The sandbox runner puts a CONFIG line above this script.

To test on your laptop instead:
    python auditor/checks/recon.py http://localhost:5050

Prints exactly one line:  AUDIT_RESULT {...json...}
The facts are under "data"; "results" is always empty (recon finds no problems itself).
Never prints page text (our login page shows the demo passwords), passwords or cookie values.
"""
import json
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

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
TARGET_HOST = urllib.parse.urlparse(TARGET).netloc
TIMEOUT = CONFIG.get("timeout", 10)
MAX_REQUESTS = CONFIG.get("max_requests", 25)
MAX_LINKS = 20

requests_made = 0


class BudgetExceeded(Exception):
    pass


def new_session():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def fetch(session, method, url, form=None):
    """One request (redirects followed). Returns (status, headers, body_bytes, final_url)."""
    global requests_made
    if requests_made >= MAX_REQUESTS:
        raise BudgetExceeded()
    requests_made += 1
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": "audit-bot"})
    try:
        resp = session.open(req, timeout=TIMEOUT)
        return resp.status, resp.headers, resp.read(), resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(), e.geturl()


class PageParser(HTMLParser):
    """Collects structure only: title, forms and their field names/types, links. No text."""

    def __init__(self):
        super().__init__()
        self.title, self._in_title, self.links, self.forms = "", False, [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self.forms.append({"action": a.get("action") or "", "method": (a.get("method") or "get").lower(),
                               "fields": []})
        elif tag in ("input", "textarea", "select") and self.forms:
            self.forms[-1]["fields"].append({"name": a.get("name", ""), "type": (a.get("type") or "text").lower()})

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def parse(body, page_url):
    p = PageParser()
    p.feed(body.decode("utf-8", "ignore"))
    links = []
    for href in p.links:
        u = urllib.parse.urlparse(urllib.parse.urljoin(page_url, href))
        if u.netloc == TARGET_HOST and u.path not in links:
            links.append(u.path)
    for f in p.forms:
        f["action"] = urllib.parse.urlparse(urllib.parse.urljoin(page_url, f["action"])).path
    return p.title.strip()[:100], p.forms, links[:MAX_LINKS]


def path_of(url):
    return urllib.parse.urlparse(url).path or "/"


def try_test_login(forms):
    """Log in through the site's own form with the first test account; list what a user can see."""
    form = next((f for f in forms if any(x["type"] == "password" for x in f["fields"])), None)
    if not form or not CONFIG.get("accounts"):
        return {"attempted": False}
    user_field = next((x["name"] for x in form["fields"] if x["type"] in ("text", "email") and x["name"]), None)
    pass_field = next(x["name"] for x in form["fields"] if x["type"] == "password")
    if not user_field or not pass_field:
        return {"attempted": False, "reason": "login form fields not recognised"}
    username, password = next(iter(CONFIG["accounts"].items()))
    status, _, body, final_url = fetch(new_session(), form["method"].upper(), TARGET + form["action"],
                                       {user_field: username, pass_field: password})
    _, after_forms, after_links = parse(body, final_url)
    still_login_page = any(x["type"] == "password" for f in after_forms for x in f["fields"])
    ok = status == 200 and not still_login_page
    return {"attempted": True, "succeeded": ok, "status_code": status,
            "landing_path": path_of(final_url), "links": after_links if ok else []}


def run():
    status, headers, body, final_url = fetch(new_session(), "GET", TARGET + "/")
    title, forms, links = parse(body, final_url)
    return {
        "status_code": status,
        "https": TARGET.startswith("https://"),
        "landing_path": path_of(final_url),
        "header_names": sorted({k for k in headers.keys()}),
        "title": title,
        "has_password_field": any(x["type"] == "password" for f in forms for x in f["fields"]),
        "forms": forms,
        "links": links,
        "test_login": try_test_login(forms),
    }


output = {"check": "recon", "status": "completed", "error": None,
          "requests_made": 0, "results": [], "data": {}}
try:
    output["data"] = run()
except BudgetExceeded:
    output.update(status="error", error=f"stopped after {MAX_REQUESTS} requests")
except Exception as e:  # never crash the pipeline
    output.update(status="error", error=f"{type(e).__name__}: {str(e)[:200]}")
output["requests_made"] = requests_made
print("AUDIT_RESULT " + json.dumps(output))
