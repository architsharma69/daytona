"""
Dev A: deliberately vulnerable document site (OUR OWN demo target).

Vulnerable mode (default):  python target_site/app.py
Fixed mode:                 FIXED=1 python target_site/app.py

All users, passwords and documents are fake demo data.
"""
import os
from flask import (Flask, request, session, redirect, url_for,
                   jsonify, abort, render_template_string)
from werkzeug.serving import WSGIRequestHandler

FIXED = os.environ.get("FIXED") == "1"

app = Flask(__name__)
app.secret_key = "demo-only-secret-not-for-production"

# ---------------------------------------------------------------- cookies
if FIXED:
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        # Secure cookies only travel over HTTPS. Inside the Daytona sandbox (plan B) the site
        # runs on plain http://localhost, so sandbox_host.py sets SECURE_COOKIES=0 there.
        SESSION_COOKIE_SECURE=os.environ.get("SECURE_COOKIES", "1") == "1",
        SESSION_COOKIE_SAMESITE="Lax",
    )
else:
    # Planted flaws: Flask's default HttpOnly=True, so we switch it off on purpose.
    app.config.update(
        SESSION_COOKIE_HTTPONLY=False,
        SESSION_COOKIE_SECURE=False,
        # no SESSION_COOKIE_SAMESITE on purpose
    )

# ---------------------------------------------------------------- fake data
USERS = {"alice": "alice-demo-pass", "bob": "bob-demo-pass"}

DOCS = {
    1: {"id": 1, "owner": "alice", "title": "Alice: grocery list",
        "content": "Eggs, milk, bread, coffee, bananas."},
    2: {"id": 2, "owner": "bob", "title": "Bob: surprise party plan",
        "content": "BOB-PRIVATE-MARKER Party for Carol on Friday 8pm. Don't tell her!"},
    3: {"id": 3, "owner": "alice", "title": "Alice: holiday plans",
        "content": "Bali in March. Book flights before Feb."},
    4: {"id": 4, "owner": "bob", "title": "Bob: gift ideas",
        "content": "BOB-PRIVATE-MARKER Ideas: headphones, a plant, a cookbook."},
}


def current_user():
    return session.get("user")


def can_read(doc):
    """Who may read a document?"""
    if FIXED:
        return doc["owner"] == current_user()   # proper ownership check
    return True                                 # PLANTED IDOR: only checks login, not ownership


def do_login(username, password):
    """Returns True and sets the session if the credentials are right."""
    if USERS.get(username) == password:
        session["user"] = username
        return True
    return False


def add_remember_cookie(resp, username):
    if FIXED:
        resp.set_cookie("remember_user", username, httponly=True,
                        secure=app.config["SESSION_COOKIE_SECURE"], samesite="Lax")
    else:
        resp.set_cookie("remember_user", username)   # planted: no flags at all
    return resp


# ---------------------------------------------------------------- security headers
@app.after_request
def security_headers(resp):
    if FIXED:
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Referrer-Policy"] = "no-referrer"
    # vulnerable mode: no security headers at all (planted)
    return resp


class GenericServerHeader(WSGIRequestHandler):
    """Fixed mode: send "Server: DocVault" instead of "Werkzeug/x.y Python/x.y".

    The dev server writes the Server header itself, before the app's headers, so it can't be
    changed in after_request (that would add a second Server header). In real production, run a
    WSGI server such as gunicorn behind a reverse proxy that strips or generalises the header.
    """
    def version_string(self):
        return "DocVault"


# ---------------------------------------------------------------- HTML pages
PAGE = """<!doctype html><title>DocVault</title>
<style>body{font-family:sans-serif;max-width:640px;margin:40px auto}
.box{border:1px solid #ddd;border-radius:8px;padding:16px;margin:12px 0}</style>
<h1>DocVault {{ '(FIXED)' if fixed else '' }}</h1>
{% if user %}<p>Logged in as <b>{{ user }}</b> · <a href="/logout">log out</a></p>{% endif %}
{{ body|safe }}"""


def page(body):
    return render_template_string(PAGE, body=body, user=current_user(), fixed=FIXED)


@app.get("/")
def home():
    if current_user():
        return redirect(url_for("dashboard"))
    return page("""<form method="post" action="/login" class="box">
      <p><input name="username" placeholder="username"></p>
      <p><input name="password" type="password" placeholder="password"></p>
      <button>Log in</button></form>
      <p style="color:#888">Demo accounts: alice / alice-demo-pass, bob / bob-demo-pass</p>""")


@app.post("/login")
def login_form():
    username = request.form.get("username", "")
    if do_login(username, request.form.get("password", "")):
        return add_remember_cookie(redirect(url_for("dashboard")), username)
    return page('<p style="color:red">Wrong username or password.</p><a href="/">Try again</a>'), 401


@app.get("/logout")
def logout():
    session.clear()
    resp = redirect(url_for("home"))
    resp.delete_cookie("remember_user")
    return resp


@app.get("/dashboard")
def dashboard():
    if not current_user():
        return redirect(url_for("home"))
    mine = [d for d in DOCS.values() if d["owner"] == current_user()]
    items = "".join(f'<li><a href="/doc/{d["id"]}">{d["title"]}</a></li>' for d in mine)
    return page(f'<div class="box"><h3>Your documents</h3><ul>{items}</ul></div>')


@app.get("/doc/<int:doc_id>")
def doc_page(doc_id):
    if not current_user():
        return redirect(url_for("home"))
    doc = DOCS.get(doc_id)
    if not doc or not can_read(doc):
        abort(404)
    return page(f'<div class="box"><h3>{doc["title"]}</h3><p>{doc["content"]}</p>'
                f'<small>owner: {doc["owner"]}</small></div><a href="/dashboard">back</a>')


# ---------------------------------------------------------------- JSON API (used by the checks)
@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    if do_login(username, data.get("password", "")):
        return add_remember_cookie(jsonify({"user": username}), username)
    return jsonify({"error": "invalid credentials"}), 401


@app.get("/api/documents")
def api_documents():
    if not current_user():
        return jsonify({"error": "not logged in"}), 401
    return jsonify([{"id": d["id"], "title": d["title"]}
                    for d in DOCS.values() if d["owner"] == current_user()])


@app.get("/api/documents/<int:doc_id>")
def api_document(doc_id):
    if not current_user():
        return jsonify({"error": "not logged in"}), 401
    doc = DOCS.get(doc_id)
    if not doc or not can_read(doc):
        return jsonify({"error": "not found"}), 404
    return jsonify(doc)


if __name__ == "__main__":
    print(f"DocVault running in {'FIXED' if FIXED else 'VULNERABLE'} mode on http://localhost:5050")
    # Never use debug=True while the tunnel is open (remote code execution risk).
    # Vulnerable mode keeps Werkzeug's default handler, so the version leak stays (planted).
    handler = GenericServerHeader if FIXED else WSGIRequestHandler
    app.run(host="127.0.0.1", port=5050, debug=False, request_handler=handler)
