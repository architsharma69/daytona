# Build plan: AI Website Security Auditor (150 min)

**Goal:** a narrow, reliable demo. A user enters the URL of our deliberately vulnerable site, an AI
picks which checks to run, Daytona runs them in an isolated sandbox, and the user gets an
evidence-backed report. The headline finding is Alice reading Bob's private document.

**Sponsors:** Daytona runs every check. Qwen plans the audit and writes the report. Nosana is an
independent reviewer of the findings. Alook is not part of the product.

---

## 1. Who does what

| Person | Owns | Folders and files |
|---|---|---|
| **Dev A: Target** | The vulnerable Flask site, getting it online, the access-control check, the fixed mode | `target_site/`, `auditor/checks/access_control.py` |
| **Dev B: Sandbox and checks** | The Daytona runner, the check catalog, the recon, header and cookie checks | `auditor/sandbox_runner.py`, `auditor/catalog.py`, `auditor/checks/` (except access control) |
| **Dev C: Agent and UI** | Qwen planning and reporting, the pipeline, the Streamlit app, adding Nosana | `auditor/agent.py`, `auditor/pipeline.py`, `auditor/reviewer.py`, `app.py` |
| **Person 4: Nosana and pitch** | A working Nosana model, then the demo script and pitch | `.env` values, `PITCH.md` |

Everyone works only in their own files, so we can all commit straight to `main`. Run
`git pull --rebase` before every push. Shared files have one owner: Dev C owns `requirements.txt`,
and Dev B owns `auditor/catalog.py`. Ask the owner before changing them.

---

## 2. Timeline

| Time | Dev A | Dev B | Dev C | Person 4 |
|---|---|---|---|---|
| **T+0 to 15** | Set up; start the Flask site skeleton | **Daytona network test** (see 6.1) | Set up; Qwen hello world; app skeleton | Nosana: find a working model |
| **T+15 to 45** | Finish the site; put it online (5.4); send the URL to the team | Runner and recon | Pipeline with fixture data; plan prompt | Nosana working with `03_nosana_chat.py` |
| **T+45 to 60** | Write `access_control.py` | `headers.py` | Report prompt; report view in the UI | Send the Nosana model name to Dev C; write the pitch |
| **T+60: Checkpoint 1** | | | | |
| | **Must have:** one real check end to end (URL → Daytona → Qwen → report in the UI). This is the minimum we can submit. | | | |
| **T+60 to 100** | Fixed mode (`FIXED=1`); help test the checks | `cookies.py`; harden the runner | **Agent loop (8.5)**, only if checkpoint 1 passed; add the Nosana reviewer; UI polish; Markdown download | Draft the demo script against the real app |
| **T+100: Checkpoint 2, feature freeze** | | | | |
| | **Must have:** all three checks, the IDOR confirmed, a full demo run. After this point, **bug fixes only**. | | | |
| **T+100 to 130** | Before/after demo | Fix bugs | Fix bugs | **Record a backup video of a full demo run** |
| **T+130 to 150** | Rehearse | Rehearse | Rehearse | Rehearse the pitch |

**If something is late:** at T+60, if Daytona can't reach the target, switch to plan B in 6.1
straight away, without discussing it. At T+100, if Nosana isn't working, ship without it; the
reviewer is optional by design.

---

## 3. Setup (everyone, first 5 minutes)

```bash
git pull
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python hacksprint-starter/00_check_setup.py      # run from the repo root
```

Dev C adds these to `requirements.txt` at T+0: `flask`, `streamlit`.

New `.env` entries (add them to the README template too):

```env
TARGET_URL=https://<tunnel-url-from-dev-a>
ALLOWED_HOSTS=<same host as TARGET_URL, no https://>
```

The test accounts are synthetic, so put them in code (`auditor/catalog.py`), not in `.env`.

---

## 4. Repo layout

```
target_site/
  app.py                 # Dev A: vulnerable Flask app
auditor/
  __init__.py
  config.py              # Dev C: loads .env, builds Qwen, Nosana and Daytona clients
  catalog.py             # Dev B: list of checks, test accounts, severities
  sandbox_runner.py      # Dev B: run a check script inside Daytona
  agent.py               # Dev C: Qwen plan and Qwen report
  reviewer.py            # Dev C: Nosana second opinion (optional)
  pipeline.py            # Dev C: run_audit(url, log) -> report dict
  checks/
    recon.py             # Dev B
    headers.py           # Dev B
    cookies.py           # Dev B
    access_control.py    # Dev A
  fixtures/
    sample_results.json  # Dev C: fake check output for building the UI early
app.py                   # Dev C: Streamlit UI
PITCH.md                 # Person 4
```

Copy the client code you need from `hacksprint-starter/common.py` into `auditor/config.py`. Don't
import from the starter folder.

---

## 5. Dev A: target site

### 5.1 Data (synthetic only)

| User | Password | Documents |
|---|---|---|
| alice | `alice-demo-pass` | id 1 "Alice: grocery list", id 3 "Alice: holiday plans" |
| bob | `bob-demo-pass` | id 2 "Bob: surprise party plan", id 4 "Bob: gift ideas" |

Every document has an `owner` field. Bob's document contents include the marker
`BOB-PRIVATE-MARKER` so the check can prove it received Bob's data.

### 5.2 Routes

HTML pages for the demo, and a JSON API that the checks use, so the checks never have to parse
HTML.

| Route | What it does | Planted flaw |
|---|---|---|
| `GET /` | Login form | |
| `POST /login`, `GET /logout` | Form login | |
| `GET /dashboard` | Lists **your own** documents | |
| `GET /doc/<id>` | Shows a document | **IDOR:** checks you are logged in, not that you own it |
| `POST /api/login` | JSON body `{"username","password"}`; sets the session cookie; returns `{"user": "alice"}` | |
| `GET /api/documents` | Your own documents: `[{"id", "title"}]` | |
| `GET /api/documents/<id>` | `{"id","title","owner","content"}`; 401 if not logged in | **IDOR:** same as above |

### 5.3 Planted misconfigurations (when `FIXED` is not set)

- No security headers at all: no CSP, X-Frame-Options, X-Content-Type-Options, HSTS or
  Referrer-Policy.
- `SESSION_COOKIE_HTTPONLY = False`. Flask's default is True, so this must be set explicitly.
- `SESSION_COOKIE_SECURE = False`, and no `SESSION_COOKIE_SAMESITE`.
- An extra `remember_user=<username>` cookie with no flags.

**Fixed mode (`FIXED=1`):** add an ownership check (another user's document returns 404), add the
headers in an `@app.after_request`, and set all the cookie flags. This gives us the before/after
demo for free.

### 5.4 Getting the site online

**The Daytona sandbox runs in the cloud and cannot reach `localhost` on your laptop.**

```bash
python target_site/app.py                       # port 5050; port 5000 clashes with AirPlay on macOS
brew install cloudflared
cloudflared tunnel --url http://localhost:5050  # prints a https://....trycloudflare.com URL
```

Send the URL to the team and put it in `.env` as `TARGET_URL`. The URL changes every time
cloudflared restarts, so keep that terminal open. The tunnel gives us HTTPS for free, which also
makes the HSTS and `Secure` cookie checks meaningful.

> **Never run with `debug=True`** while the tunnel is open. Werkzeug's debugger would let anyone on
> the internet run code on your laptop.

### 5.5 `access_control.py` (the headline check)

1. Log in as **bob** and call `GET /api/documents` to get Bob's document ids.
2. Log in as **alice** in a separate cookie jar.
3. **Control test:** Alice reads her own document and should get 200. If this fails, report
   `inconclusive`, because the test setup is broken, not the site.
4. **Control test:** read one of Bob's documents with no login. Expect 401 or 403.
5. **Attack test:** Alice requests each of Bob's ids. If the response is 200 and `owner == "bob"`
   (or the marker is present), report `fail`.
6. Evidence: method, path, status code, the owner field, and the content length.
   **Never include the document content or any password.**

Follow the output contract in section 7.

---

## 6. Dev B: sandbox and checks

### 6.1 First 15 minutes: Daytona network test (this decides the plan)

```python
from auditor.config import daytona_client   # or use the starter's common.py for now
d = daytona_client()
sb = d.v0.create()
try:
    code = 'import urllib.request as u; print(u.urlopen("https://example.com", timeout=10).status)'
    print(sb.process.code_run(code).result)
    # Repeat with TARGET_URL as soon as Dev A has the tunnel up
finally:
    d.v0.delete(sb)
```

- **Both print 200:** plan A, with the target on Dev A's laptop behind the tunnel.
- **The sandbox can't reach the internet, or the tunnel URL is blocked:** plan B. Upload
  `target_site/app.py` into the same sandbox, install Flask there, start it in the background, and
  point the checks at `http://localhost:5050` inside the sandbox. Look up the exact v0 SDK calls
  for file upload and background commands in the Daytona docs. Tell the team at once, because it
  changes Dev A's hosting work.

### 6.2 `catalog.py`

```python
ACCOUNTS = {"alice": "alice-demo-pass", "bob": "bob-demo-pass"}   # synthetic test accounts

CHECKS = {
    "security_headers": {"file": "headers.py", "needs_login": False,
        "description": "Inspects HTTP response headers for missing security protections."},
    "cookie_security": {"file": "cookies.py", "needs_login": True,
        "description": "Logs in with a test account and inspects cookie flags."},
    "access_control": {"file": "access_control.py", "needs_login": True,
        "description": "Uses two test accounts to check that users cannot read each other's documents."},
}
```

The AI may only choose from these names. The pipeline throws away anything else.

### 6.3 `sandbox_runner.py`

```python
def run_checks(check_names: list[str], config: dict, log) -> list[dict]:
    """Create ONE sandbox, run each check in turn, delete the sandbox. Returns the parsed results."""

def run_check(sandbox, check_name: str, config: dict) -> dict:
    """Run ONE check in an existing sandbox. run_checks uses this, and so does Dev C's agent loop (8.5)."""
```

- Insert the config as the first line of each script:
  `CONFIG = json.loads(<repr(json.dumps(config))>)`. The config holds `target`, `accounts`,
  `timeout` (10) and `max_requests` (25).
- Find the line that starts with `AUDIT_RESULT ` in the output and parse the JSON after it. If
  there's no such line or the JSON is invalid, return a result with `status: "error"` and the last
  500 characters of output. Never crash the pipeline.
- Use `try/finally: daytona.v0.delete(sandbox)`. Report the sandbox id through `log(...)` so the
  UI can show it.
- **Never log the config**, because it contains the test passwords.
- **Allowlist:** refuse to run if the host of `config["target"]` isn't in `ALLOWED_HOSTS`.

### 6.4 Check scripts

Use the **standard library only** (`urllib.request`, `http.cookiejar`, `json`) so nothing has to
be installed in the sandbox. Each script reads `CONFIG`, stops after `max_requests`, and prints one
`AUDIT_RESULT` line.

- **`recon.py`:** fetch `/`, then report the status code, header names, page title, whether there's a
  password field, and up to 20 same-site links. The AI uses this to plan.
- **`headers.py`:** look for CSP, anti-clickjacking (`X-Frame-Options` or CSP `frame-ancestors`),
  `X-Content-Type-Options: nosniff`, HSTS (HTTPS only) and `Referrer-Policy`. Also flag a
  `Server` or `X-Powered-By` header that reveals versions (Werkzeug does this).
- **`cookies.py`:** `POST /api/login` as alice and read the raw `Set-Cookie` headers with
  `resp.headers.get_all("Set-Cookie")`. For each cookie, check `HttpOnly`, `Secure` (when the site
  is HTTPS) and `SameSite`. Report the cookie name and its flags, **never its value**.

### 6.5 Default severities

The scripts set these, not the AI.

| Result | Severity |
|---|---|
| Another user's document readable (IDOR) | High |
| Session cookie without HttpOnly | Medium |
| Session cookie without Secure (HTTPS site) | Medium |
| Missing CSP | Medium |
| Missing anti-clickjacking protection | Medium |
| Missing HSTS (HTTPS site) | Medium |
| Cookie without SameSite | Low |
| Missing X-Content-Type-Options | Low |
| Missing Referrer-Policy | Low |
| Server version disclosed | Informational |

---

## 7. The contract between check scripts and the agent (agree on this first)

Each check prints exactly one line: `AUDIT_RESULT ` followed by this JSON.

```json
{
  "check": "access_control",
  "status": "completed",
  "error": null,
  "requests_made": 7,
  "results": [
    {
      "id": "idor_document_read",
      "title": "Broken document authorization",
      "outcome": "fail",
      "severity": "high",
      "component": "GET /api/documents/<id>",
      "evidence": {
        "as_user": "alice",
        "request": "GET /api/documents/2",
        "status_code": 200,
        "returned_owner": "bob",
        "content_length": 182,
        "controls": {"own_document": 200, "anonymous": 401}
      }
    }
  ]
}
```

- `status` is `completed` or `error`. `outcome` is `fail` (a problem found), `pass` or
  `inconclusive`.
- **Verification status comes from code, not the AI:** `fail` means **Confirmed**, and
  `inconclusive` means **Inconclusive**. The AI may suggest other risks, but those are always
  labelled **Potential (AI hypothesis, not tested)**.

Dev C: copy this example into `auditor/fixtures/sample_results.json`, add a headers result and a
cookies result, and build the whole UI against it before the real checks exist.

---

## 8. Dev C: agent, pipeline, UI

### 8.1 `agent.py` (Qwen, `qwen-plus`)

**`plan(target, recon) -> list[{"check", "reason"}]`**
- Send the recon result and the catalog descriptions. Ask for JSON in the form
  `{"checks": [{"check": "...", "reason": "..."}]}`.
- Use `response_format={"type": "json_object"}`. If Qwen rejects that option, drop it and pull the
  JSON out of the reply instead.
- Keep only names that are in `CATALOG`. If parsing fails or the list is empty, **run all checks**.
  The demo must never stall on a bad reply.
- Show the reasons in the UI: this is the "agent chooses the checks" moment.

**`report(target, results) -> dict`**
- Send **only the check results**, never the config or passwords.
- For each `fail` or `inconclusive` result, ask for a description, impact and remediation, in
  plain language for a small development team.
- Then rebuild each finding **in code** from the check result, taking name, severity, component,
  evidence and verification status from the check and only the text from Qwen. That way the AI
  can't upgrade a finding or invent evidence.
- Optionally allow up to 3 `potential_risks` from Qwen. They are always shown as Potential.
- Also ask for a 2–3 sentence executive summary.

Final report shape:

```json
{
  "target": "...", "generated_at": "...", "sandbox_id": "...",
  "summary": "...",
  "counts": {"critical": 0, "high": 1, "medium": 5, "low": 3, "informational": 1},
  "findings": [{
    "name": "...", "severity": "high", "component": "...",
    "description": "...", "evidence": {}, "impact": "...", "remediation": "...",
    "verification": "Confirmed", "review": null
  }],
  "potential_risks": [{"name": "...", "reasoning": "...", "verification": "Potential"}]
}
```

### 8.2 `pipeline.py`

```python
def run_audit(url: str, log) -> dict:
    # 1. allowlist check   2. recon in the sandbox   3. agent.plan
    # 4. run_checks        5. agent.report           6. reviewer.review (skipped if not configured)
```

When the agent loop (8.5) is ready, steps 3 and 4 become a single call to `agent.run_loop(...)`.
Keep the old `plan` + `run_checks` path as the fallback.

`log(stage, message, data=None)` is a callback the UI uses to show progress. Use **one sandbox**
for recon and all the checks, so it's created only once. Dev B's runner can take an optional
existing sandbox.

### 8.3 `reviewer.py` (Nosana, optional)

For each Confirmed finding, send the finding and its evidence to the Nosana model and ask for
`{"supported": true/false, "comment": "..."}`. Show this as a "Second opinion (Nosana)" badge on the
finding. If `NOSANA_API_KEY` or `NOSANA_MODEL` isn't set, or the call fails, skip it silently.
Never block the report on it.

### 8.4 `app.py` (Streamlit)

1. A URL field (pre-filled with `TARGET_URL`), a checkbox "I own or am authorized to test this
   site", and a **Run audit** button.
2. Live progress in `st.status`: recon → **AI plan with reasons** → **Daytona sandbox `<id>`
   created** → each check as it finishes → report → review → sandbox deleted.
3. The report: a severity count row, the summary, one expandable card per finding (severity colour,
   verification badge, evidence as JSON, remediation), then the Potential risks, visibly separate.
4. Buttons to download the report as JSON and as Markdown.

Run it with `streamlit run app.py` from the repo root.

### 8.5 Optional upgrade: tool-calling agent loop (T+60 to 100)

**Start this only once checkpoint 1 has passed.** It replaces the single planning call with a
real agent: Qwen runs one check, reads the result, and decides what to do next, until it decides
it's finished. It needs about 40 more lines and no new libraries. The check scripts, runner,
report format and reviewer all stay the same.

**Why:** the pitch says the agent "selects, sequences, and interprets" the checks. A loop where the
AI reacts to each result makes that true, and the UI can show its reasoning step by step.

**Tools.** Use one `run_check` tool whose `check` argument is limited to the catalog names, plus a
`finish` tool:

```python
TOOLS = [
    {"type": "function", "function": {
        "name": "run_check",
        "description": "Run one predefined security check in the isolated Daytona sandbox and return its results.",
        "parameters": {"type": "object", "properties": {
            "check": {"type": "string", "enum": list(CHECKS)},
            "reason": {"type": "string", "description": "One sentence: why this check, given what you know so far."},
        }, "required": ["check", "reason"]},
    }},
    {"type": "function", "function": {
        "name": "finish",
        "description": "Call when you have run every check that is relevant to this site.",
        "parameters": {"type": "object", "properties": {
            "reason": {"type": "string"},
        }, "required": ["reason"]},
    }},
]
```

**The loop** (in `agent.py`):

```python
def run_loop(target, recon, sandbox, log, max_steps=6) -> dict:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Target: {target}\nRecon: {json.dumps(recon)}"},
    ]
    results, trace = {}, []
    for step in range(max_steps):
        reply = qwen.chat.completions.create(model=QWEN_MODEL, messages=messages, tools=TOOLS)
        msg = reply.choices[0].message
        messages.append(msg.model_dump(exclude_none=True))
        if not msg.tool_calls:                      # replied with text instead of a tool call
            break
        for call in msg.tool_calls:                 # a reply can contain several calls
            args = json.loads(call.function.arguments or "{}")
            if call.function.name == "finish":
                log("agent", f"Finished: {args.get('reason', '')}")
                return {"results": results, "trace": trace}
            name = args.get("check")
            if name not in CHECKS:
                output = {"error": f"unknown check, choose from {list(CHECKS)}"}
            elif name in results:
                output = {"note": "already run", "result": results[name]}
            else:
                log("agent", f"Step {step + 1}: {name}: {args.get('reason', '')}")
                output = run_check(sandbox, name, config)   # Dev B's runner; config holds the passwords
                results[name] = output
                trace.append({"step": step + 1, "check": name, "reason": args.get("reason", "")})
            messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(output)[:4000]})
    return {"results": results, "trace": trace}
```

**System prompt, in outline:** "You are a security engineer auditing a website its owner has
authorized you to test. You can only run the predefined checks offered as tools. Run each relevant
check once, look at each result before choosing the next, and give a one-sentence reason every time.
Call `finish` when no remaining check is relevant."

**Safety rails (keep all of them):**
- **Only catalog checks.** The `enum` restricts the names, and the code checks them again.
- **At most 6 steps.** The loop stops even if Qwen never calls `finish`.
- **The config never goes into a message.** The code adds it when running the check, so passwords
  never reach Qwen. Only results go back to the model, and those contain no secrets (section 7).
- **Results are trimmed to 4,000 characters** so a large response can't flood the prompt.
- **Fallback:** if the loop raises an error or runs no checks, run all checks through the old
  `run_checks` path. The demo must not depend on the model behaving perfectly.

**In the UI,** show the trace as the "agent's reasoning" timeline, one line per step, in place of
the planning list. Add `"trace"` to the report JSON.

**Test it at least 3 times before T+100.** If the agent ever skips `access_control` against our
site, improve the recon data or the system prompt. Don't hard-code the check into the loop: the
honest pitch is that the agent chooses it.

---

## 9. Person 4: Nosana, then the pitch

1. **T+0 to 45:** in the Nosana dashboard, find or deploy an instruct model (something in the
   7–8B range is plenty for a reviewer). Put its name in `.env` as `NOSANA_MODEL`. Check it works
   with `python hacksprint-starter/03_nosana_chat.py "hello"` from the repo root. Send the model
   name and base URL to Dev C. If it isn't working by T+45, tell the team, and Dev C drops it.
2. **T+45 to 100:** write `PITCH.md`, covering the problem, who it's for, how it works (name each
   sponsor and its role), and the demo script (section 10).
3. **T+100 to 130:** with Dev A, **record a screen video of one full demo run**. Live demos fail;
   the video is the backup.

---

## 10. Demo script (about 3 minutes)

1. Show the document site and log in as Alice. It looks fine.
2. Open the auditor, paste the URL, tick the authorization box and click **Run audit**.
3. Point out the **AI plan**: which checks the agent chose and why. With the agent loop (8.5),
   walk through its reasoning step by step as each result comes back.
4. Point out **Daytona**: an isolated sandbox is created, the checks run inside it, and it's
   deleted afterwards.
5. The report: the header and cookie problems, then the headline, **Alice can read Bob's private
   document**, Confirmed, with evidence and the fix.
6. Point out the Nosana second-opinion badge, and that AI hypotheses are kept separate from verified
   findings.
7. If there's time: restart the site with `FIXED=1`, run again, and show the access-control check
   now passes.

---

## 11. Rules that apply to everyone

- Only test our own site. The allowlist enforces this, so don't remove it for the demo.
- No passwords, cookie values or document contents in logs, LLM prompts or reports.
- At most 25 requests per check, a 10-second timeout per request, and nothing destructive.
- Always delete the sandbox in `finally`. Check the Daytona dashboard at the end for leftovers.
- Commit small and often. A working build on `main` at each checkpoint matters more than
  features.
