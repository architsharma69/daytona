"""Dev C: the two Qwen steps. plan() picks checks; report() writes the prose for the findings.

The limits live here in code, not in the prompts:
- The planner sees typed recon facts only (booleans, counts, which known headers are present),
  never page text, titles, link text or URLs, and its answer is filtered to the catalog. A bad or
  empty answer means every check runs.
- The reporter sees check results only (never the config or passwords). Each finding is rebuilt
  here from the check result: name, severity, component, evidence and verification come from the
  check, and only the description, impact and remediation text come from Qwen, length-capped.
- Nothing Qwen returns chooses a tool, URL, file or record.
"""
import json
import re
from datetime import datetime, timezone

from auditor import config
from auditor.catalog import CHECKS
from auditor.prompts import PROMPT_VERSION, REPORTER_SYSTEM, planner_system, wrap_untrusted

SEVERITIES = ("critical", "high", "medium", "low", "informational")
VERIFICATION = {"fail": "Confirmed", "inconclusive": "Inconclusive"}
KNOWN_HEADERS = (
    "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
    "Strict-Transport-Security", "Referrer-Policy", "Server", "X-Powered-By",
)
MISSING_TEXT = "Not available: the AI did not explain this finding. The evidence below is from the check."
_ID_PATH_RE = re.compile(r"/\d+(/|$)")


def _no_log(stage, message, data=None):
    pass


# ---------------------------------------------------------------- talking to Qwen

def _ask_json(client, model: str, system: str, user: str) -> dict:
    """One chat call that must return a JSON object. Raises ValueError if the reply isn't one."""
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    try:
        reply = client.chat.completions.create(model=model, messages=messages, temperature=0.2,
                                               response_format={"type": "json_object"})
    except Exception as e:
        if type(e).__name__ != "BadRequestError":  # only retry when the JSON mode option was refused
            raise
        reply = client.chat.completions.create(model=model, messages=messages, temperature=0.2)
    text = (reply.choices[0].message.content or "").strip()
    try:
        data = json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("reply contained no JSON object")
        data = json.loads(text[start:end + 1])
    if not isinstance(data, dict):
        raise ValueError("reply was not a JSON object")
    return data


def _text(value, limit: int) -> str:
    """A model-written string, or "" for anything else. Display code escapes it later."""
    if not isinstance(value, str):
        return ""
    value = " ".join(value.split())
    return value if len(value) <= limit else value[:limit].rstrip() + " …"


# ---------------------------------------------------------------- planning

def recon_facts(recon: dict) -> dict:
    """Typed facts from the recon result. No page text, titles, link text, paths or header values."""
    data = recon.get("data") if isinstance(recon, dict) and recon.get("status") == "completed" else None
    if not isinstance(data, dict):
        return {"recon_completed": False}
    names = {str(n).lower() for n in data.get("header_names") or []}
    login = data.get("test_login") if isinstance(data.get("test_login"), dict) else {}
    links = [l for l in (data.get("links") or []) + (login.get("links") or []) if isinstance(l, str)]
    forms = data.get("forms") if isinstance(data.get("forms"), list) else []
    status = data.get("status_code")
    return {
        "recon_completed": True,
        "status_code": status if isinstance(status, int) else None,
        "https": data.get("https") is True,
        "has_password_field": data.get("has_password_field") is True,
        "form_count": len(forms),
        "same_site_link_count": len(links),
        "test_login_succeeded": login.get("succeeded") is True,
        "links_with_numeric_ids": sum(1 for l in links if _ID_PATH_RE.search(l)),
        "security_headers_present": [h for h in KNOWN_HEADERS if h.lower() in names],
    }


def _all_checks(reason: str) -> list[dict]:
    return [{"check": name, "reason": reason} for name in CHECKS]


def plan(target: str, recon: dict, log=_no_log, client=None) -> list[dict]:
    """[{"check", "reason"}] with names from the catalog only. Falls back to every check."""
    facts = recon_facts(recon)
    try:
        client = client or config.qwen_client()
        reply = _ask_json(client, config.QWEN_MODEL, planner_system(CHECKS), wrap_untrusted("recon_facts", facts))
        chosen, seen = [], set()
        for item in reply.get("checks") or []:
            name = item.get("check") if isinstance(item, dict) else None
            if isinstance(name, str) and name in CHECKS and name not in seen:
                seen.add(name)
                chosen.append({"check": name, "reason": _text(item.get("reason"), 200) or "No reason given."})
        if chosen:
            return chosen
        log("plan", "The AI chose no valid checks, so every check runs")
    except Exception as e:
        log("plan", f"The AI plan failed ({type(e).__name__}), so every check runs")
    return _all_checks("Fallback: the AI plan was unavailable, so every check runs.")


# ---------------------------------------------------------------- reporting

def build_findings(results: list[dict]) -> list[dict]:
    """Findings from check results, in code. Each gets a private key ("f1", "f2", ...) for Qwen."""
    findings = []
    for check in results:
        if not isinstance(check, dict) or check.get("status") != "completed":
            continue
        for r in check.get("results") or []:
            if not isinstance(r, dict) or r.get("outcome") not in VERIFICATION:
                continue
            severity = str(r.get("severity", "")).lower()
            findings.append({
                "check": check.get("check"),
                "id": r.get("id"),
                "name": r.get("title") or r.get("id") or "Unnamed finding",
                "severity": severity if severity in SEVERITIES else "informational",
                "component": r.get("component"),
                "outcome": r.get("outcome"),
                "evidence": r.get("evidence") if isinstance(r.get("evidence"), dict) else {},
                "verification": VERIFICATION[r["outcome"]],
                "description": MISSING_TEXT, "impact": MISSING_TEXT, "remediation": MISSING_TEXT,
                "review": None,
            })
    findings.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    for i, f in enumerate(findings, 1):
        f["key"] = f"f{i}"  # what Qwen sees instead of ids the site could influence
    return findings


def _fallback_summary(findings: list[dict]) -> str:
    confirmed = sum(1 for f in findings if f["verification"] == "Confirmed")
    high = sum(1 for f in findings if f["verification"] == "Confirmed" and f["severity"] in ("critical", "high"))
    if not findings:
        return "The checks that ran found no problems. (Written by code: the AI summary was unavailable.)"
    return (f"The checks confirmed {confirmed} problem(s), {high} of them high or critical. "
            "(Written by code: the AI summary was unavailable.)")


def report(target: str, results: list[dict], sandbox_id: str | None = None, steps: list | None = None,
           log=_no_log, client=None) -> dict:
    """The final report (PLAN 8.1). Qwen text is optional: the report is always built."""
    findings = build_findings(results)
    summary, risks, notices = "", [], []
    try:
        client = client or config.qwen_client()
        to_explain = [{"id": f["key"], "title": f["name"], "outcome": f["outcome"], "severity": f["severity"],
                       "component": f["component"], "evidence": f["evidence"]} for f in findings]
        reply = _ask_json(client, config.QWEN_MODEL, REPORTER_SYSTEM, wrap_untrusted("check_results", to_explain))
        by_key = {f["key"]: f for f in findings}
        for item in reply.get("findings") or []:
            f = by_key.get(item.get("id")) if isinstance(item, dict) else None
            if f is None:
                continue  # Qwen can't add findings
            for field, limit in (("description", 600), ("impact", 400), ("remediation", 800)):
                f[field] = _text(item.get(field), limit) or MISSING_TEXT
        summary = _text(reply.get("summary"), 600)
        for r in (reply.get("potential_risks") or [])[:3]:
            if isinstance(r, dict) and _text(r.get("name"), 80):
                risks.append({"name": _text(r.get("name"), 80), "reasoning": _text(r.get("reasoning"), 300),
                              "verification": "Potential"})
        notices = [n for n in (_text(x, 200) for x in (reply.get("notices") or [])[:2]) if n]
    except Exception as e:
        log("report", f"The AI write-up failed ({type(e).__name__}); the report uses the check results only")

    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    for f in findings:
        del f["key"], f["outcome"]
    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sandbox_id": sandbox_id,
        "summary": summary or _fallback_summary(findings),
        "counts": counts,
        "findings": findings,
        "potential_risks": risks,
        "notices": notices,
        "plan": steps or [],
        "checks_run": [r.get("check") for r in results if isinstance(r, dict)],
        "check_errors": [{"check": r.get("check"), "error": _text(r.get("error"), 300)}
                         for r in results if isinstance(r, dict) and r.get("status") != "completed"],
        "meta": {"qwen_model": config.QWEN_MODEL, "nosana_model": config.NOSANA_MODEL or None,
                 "prompt_version": PROMPT_VERSION},
    }
