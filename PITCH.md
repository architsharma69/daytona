# Second Opinion

**An AI security auditor that proves what it finds.**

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

*Team Second Opinion · built at Daytona HackSprint Singapore 2026*
