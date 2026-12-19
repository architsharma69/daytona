# Second Opinion

**An AI security auditor that proves what it finds.**

> **Evaluating this project?** Jump to [How to test it](#how-to-test-it). Every claim below
> comes with a command to reproduce it and the output to expect. The first level needs no API keys.

---

## The problem

Small teams ship web apps without a security review. Scanners exist, but they bury people in
jargon and false alarms, and AI tools that "review" code can confidently invent problems that
aren't there. The most damaging bugs, like one user reading another user's private data, don't
show up in a header scan at all. You only find them by logging in as two different people and
trying.

## Who it's for

Student teams, startups and small dev teams who don't have a security engineer, and who want an
answer they can act on: what's broken, how we know, and how to fix it.

## What it does

**We deploy your app into an isolated sandbox and attack the copy, so nothing touches
production.**

1. **Deploy:** a fresh copy of the site is started inside a **Daytona** sandbox.
2. **Plan:** **Qwen** looks at the site and chooses which security checks to run, and explains why.
3. **Test:** the checks run inside the same sandbox, against the copy. They log in with test
   accounts, inspect headers and cookies, and try to read other users' documents.
4. **Report:** Qwen turns the raw results into a plain-language report: what's wrong, the impact,
   and the fix.
5. **Second opinion:** a model on **Nosana** independently reviews each finding against its evidence.
6. **Clean up:** the sandbox is deleted. Nothing is left running.

## Why you can trust the report

- **Findings come from code, not the AI.** A finding is only marked **Confirmed** when a check
  actually reproduced it. Severity and evidence are set by the check, and the AI only writes the
  explanation, so it can't upgrade a finding or invent evidence.
- **AI guesses are labelled.** Anything the AI suspects but didn't test is shown separately, as
  **Potential (AI hypothesis, not tested)**.
- **Control tests.** Before calling a bug, the access-control check proves the test setup works:
  a user can read their own document, and an anonymous visitor is blocked. If a control fails,
  the result is **Inconclusive**, not a false alarm.
- **Safe by design.** It only audits an allowlisted target, makes at most 25 requests per check,
  does nothing destructive, and never puts passwords, cookie values or document contents into
  logs, prompts or reports.

## Sponsors and their roles

| Sponsor | Role in Second Opinion |
|---|---|
| **Daytona** | Hosts the copy of the site and runs every check in an isolated, disposable sandbox |
| **Qwen** (Alibaba Cloud) | Plans the audit, choosing and sequencing the checks, and writes the report |
| **Nosana** | Independent reviewer, the literal second opinion on each confirmed finding |

## The demo target

**DocVault**, a small document app we built on purpose with real-world mistakes in it:

- **Broken access control (IDOR):** any logged-in user can read anyone's document by changing the
  id in the URL. This is the headline finding, and it's in the OWASP Top 10.
- **Insecure cookies:** session cookie readable by JavaScript, and no SameSite protection.
- **Missing security headers:** no CSP, no clickjacking protection, no nosniff, no Referrer-Policy.
- **Version disclosure:** the `Server` header reveals the Werkzeug and Python versions.
- **Fixed mode** (`FIXED=1`): the same app with every issue fixed, for a before/after comparison.

All accounts and documents are fake demo data.

---

## Demo script (about 3 minutes)

| Time | What to show | What to say |
|---|---|---|
| 0:00 | Title | "Would you trust an AI that just *says* your site is safe? We built one that proves it." |
| 0:15 | DocVault on the laptop, log in as Alice | "This is a normal document app. Alice sees only her own documents. Looks fine." |
| 0:35 | Open the auditor, choose **Vulnerable**, click **Run audit** | "Second Opinion deploys a fresh copy of this app into an isolated Daytona sandbox. We never touch the real one." |
| 0:55 | The AI plan | "Qwen looks at the site and decides which checks to run, and tells us why." |
| 1:15 | Checks running, sandbox id | "Every check runs inside the sandbox, with test accounts, against the copy." |
| 1:35 | The report | "Header and cookie problems first. Then the headline: **Alice can read Bob's private surprise-party plan.** Confirmed, with the exact request as evidence, and the fix." |
| 2:05 | Verification badges and the Nosana badge | "Confirmed means our code reproduced it. AI guesses are labelled separately. And Nosana gives an independent second opinion on each finding." |
| 2:25 | Switch to **Fixed**, run again | "Here's the same app after the fixes. The access-control check now passes." |
| 2:50 | Close | "Second Opinion: find it, prove it, fix it, and nothing touches production." |

**Backup:** if the live demo fails, play the recorded video of a full run.

## What's next

- Point it at a team's own app straight from a GitHub repo.
- More checks: CSRF, rate limiting, injection, with the same proof-first approach.
- Run it in CI on every pull request, so security regressions are caught before they ship.

---

## How to test it

There are three levels. Each one needs more API keys than the one before, and each proves more.
All commands run from the repo root. Python 3.10 or newer (we tested on 3.14, macOS).

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### Level 1: no API keys (about 2 minutes)

**a. Unit tests.** These include "hostile model" tests: a fake Qwen or Nosana tries to upgrade
severities, invent findings, pick checks that don't exist and leak passwords, and the code must
stop all of it.

```bash
python -m unittest discover -s tests -t .
```

Expected: `Ran 34 tests ... OK`.

**b. Reproduce the headline bug by hand.** Start DocVault locally (port 5050; `127.0.0.1` only):

```bash
SECURE_COOKIES=0 python target_site/app.py
```

In a second terminal, log in as Alice and ask for document 2, which belongs to Bob:

```bash
curl -s -c jar -H 'Content-Type: application/json' \
     -d '{"username":"alice","password":"alice-demo-pass"}' http://127.0.0.1:5050/api/login
curl -s -b jar -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5050/api/documents/2
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5050/api/documents/2   # no login
```

| | Alice reads doc 2 | Anonymous reads doc 2 |
|---|---|---|
| Vulnerable (as started above) | `200`, and the JSON has `"owner": "bob"` | `401` |
| Fixed: restart with `FIXED=1 SECURE_COOKIES=0 python target_site/app.py` | `404` | `401` |

`SECURE_COOKIES=0` is needed because this local server is plain HTTP, and fixed mode otherwise
marks the session cookie `Secure`, which curl won't send over HTTP. Accounts and passwords are
synthetic demo data.

**c. The UI with sample data.** `streamlit run app.py`, then turn on **Sample data preview** in the
sidebar and click **Run audit**. This builds a report from `auditor/fixtures/sample_results.json`,
with no sandbox and no AI, so you can inspect the report layout, badges and downloads.

### Level 2: a Daytona key (about 1 minute per run)

Put `DAYTONA_API_KEY=...` in a `.env` file in the repo root. These commands create a real Daytona
sandbox, deploy DocVault inside it, run the checks inside the same sandbox against
`http://localhost:5050`, and delete the sandbox at the end.

```bash
python target_site/sandbox_host.py            # headline check only
python target_site/sandbox_host.py --fixed
```

Expected: `>>> idor_document_read: FAIL  (severity high)` with evidence
`"request": "GET /api/documents/2", "status_code": 200, "returned_owner": "bob"` and controls
`own_document: 200, anonymous: 401`. With `--fixed`: `PASS`, and both of Bob's documents return
`404`. The evidence never contains document text, only `content_length`.

```bash
python -m auditor.sandbox_runner              # recon + all three checks, JSON output
python -m auditor.sandbox_runner --fixed
```

Expected results (from our own runs):

| Check | Result id | Severity | Vulnerable | Fixed |
|---|---|---|---|---|
| access_control | `idor_document_read` | high | fail | pass |
| security_headers | `missing_csp` | medium | fail | pass |
| security_headers | `missing_clickjacking_protection` | medium | fail | pass |
| security_headers | `missing_nosniff` | low | fail | pass |
| security_headers | `missing_referrer_policy` | low | fail | pass |
| security_headers | `server_version_disclosure` | informational | fail | not reported |
| cookie_security | `cookie_session_httponly` | medium | fail | pass |
| cookie_security | `cookie_session_samesite` | low | fail | pass |
| cookie_security | `cookie_remember_user_httponly` | low | fail | pass |
| cookie_security | `cookie_remember_user_samesite` | informational | fail | pass |

HSTS and the `Secure` cookie flag are listed under `skipped`, because the site inside the sandbox is
plain HTTP and those checks only apply to HTTPS.

### Level 3: the full product (Daytona + Qwen, Nosana optional)

> **Why we have no Qwen key.** The competition didn't provide enough Qwen keys for every team, and
> we weren't able to get one. So we haven't run Level 3 against the real Qwen. The Qwen code is
> finished, not a stub: the planner, the report writer and the pipeline are complete in
> `auditor/agent.py` and `auditor/pipeline.py`. The unit tests cover them with a fake Qwen client
> (Level 1a), and everything Qwen works on is the real Daytona output from Level 2. Adding a Qwen
> key to `.env`, as below, is the only missing step. If Qwen is unreachable, the report is still
> built from the check results, with a fallback summary in place of Qwen's text.

Add these to `.env`:

```env
DAYTONA_API_KEY=...
QWEN_API_KEY=...
QWEN_MODEL=qwen-plus
QWEN_BASE_URL=https://dashscope-intl.aliyuncs.com/compatible-mode/v1
# Optional: the second-opinion reviewer is skipped silently if these are missing
NOSANA_API_KEY=...
NOSANA_BASE_URL=https://inference.nosana.com/v1
NOSANA_MODEL=<model name from your Nosana deployment>
```

Then either open the UI with `streamlit run app.py` (leave the sample preview off, pick
**Vulnerable** or **Fixed**, click **Run audit**), or run it headless:

```bash
python -m auditor.pipeline            # progress lines, then the report as JSON
python -m auditor.pipeline --fixed
```

What to look for:
- A Daytona sandbox id in the progress log, and the sandbox deleted at the end.
- Qwen's plan, which names the checks it chose and a reason for each.
- In the vulnerable report, a **High, Confirmed** finding for broken document authorization, with
  the evidence from the table above. In the fixed report, there is no access-control finding.
- Any extra risks Qwen suggests appear separately, labelled **Potential (AI hypothesis, not tested)**.
- With Nosana configured, a "Second opinion (Nosana)" badge on Confirmed findings.

### Where each trust claim lives in the code

| Claim | Code | Test |
|---|---|---|
| Findings, severity and evidence come from the checks, not the AI | `auditor/agent.py`: `build_findings` | `tests/test_agent.py`: `test_qwen_cannot_change_or_add_findings` |
| The AI can only choose checks from the catalog, and a bad reply runs all checks | `auditor/agent.py`: `plan`; `auditor/catalog.py`: `CHECKS` | `test_only_catalog_checks_survive`, `test_bad_or_empty_reply_runs_every_check` |
| No passwords or document contents reach Qwen, logs or the report | `auditor/agent.py`, `auditor/pipeline.py` | `test_no_secrets_reach_qwen_or_the_report`, `test_end_to_end_with_fakes_never_logs_or_reports_secrets` |
| Site data is wrapped as untrusted, so text in it can't instruct the model | `auditor/prompts.py`: `wrap_untrusted` | `tests/test_prompts.py` |
| Control tests before any IDOR verdict | `auditor/checks/access_control.py` | Level 2 output: `controls` |
| Only allowlisted targets are tested | `auditor/sandbox_runner.py`: `check_allowed` | `test_refuses_targets_outside_the_allowlist` |
| The sandbox is always deleted | `auditor/sandbox_runner.py`: `open_sandbox` (`try/finally`) | Level 2 output: `Sandbox deleted.` |
| The report still builds if Qwen is down; Nosana is optional | `auditor/agent.py`: `_fallback_summary`; `auditor/reviewer.py` | `test_report_is_built_when_qwen_is_down`, `test_skipped_when_not_configured` |

---

*Team Second Opinion · built at Daytona HackSprint Singapore 2026*
