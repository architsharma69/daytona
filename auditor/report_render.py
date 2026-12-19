"""Dev C: turn a report dict into safe text for the Streamlit UI and the Markdown download.

Every string in a report is untrusted: Qwen and Nosana write the prose, and the check results carry
values that the target site chose (cookie names, header values). So nothing from a report is ever
rendered as Markdown or HTML. safe_text() strips links and images, defangs URLs, removes invisible
control characters, escapes Markdown syntax and caps the length. Labels, colours and section
headings come from the fixed tables below, never from the report.

sample_report() builds a report from auditor/fixtures/sample_results.json in code, with no sandbox
and no AI, so the UI can be built and demoed before the pipeline exists.
"""
import json
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "informational")
SEVERITY_STYLE = {  # severity -> (label, Streamlit colour)
    "critical": ("CRITICAL", "red"),
    "high": ("HIGH", "orange"),
    "medium": ("MEDIUM", "violet"),
    "low": ("LOW", "blue"),
    "informational": ("INFO", "gray"),
}
VERIFICATION_STYLE = {  # verification -> (label, Streamlit colour)
    "Confirmed": ("Confirmed", "green"),
    "Inconclusive": ("Inconclusive", "orange"),
}
POTENTIAL_LABEL = "Potential (AI hypothesis, not tested)"

TEXT_LIMIT = 2000
LABEL_LIMIT = 200
EVIDENCE_LIMIT = 4000

FIXTURE = Path(__file__).parent / "fixtures" / "sample_results.json"

_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\s*(\([^)]*\)|\[[^\]]*\])")
_LINK_RE = re.compile(r"\[([^\]]*)\]\s*(\([^)]*\)|\[[^\]]*\])")
_REF_DEF_RE = re.compile(r"^[ \t]*\[[^\]]+\]:.*$", re.MULTILINE)
_ANGLE_LINK_RE = re.compile(r"<([a-z][a-z0-9+.\-]*:[^>\s]*|www\.[^>\s]*|[^>\s@]+@[^>\s]+)>", re.IGNORECASE)
_SCHEME_RE = re.compile(r"\b(https?|ftp|file|javascript|data|vbscript|mailto)\s*:\s*(//)?", re.IGNORECASE)
_WWW_RE = re.compile(r"\bwww\.", re.IGNORECASE)
# Characters that start Markdown, HTML, LaTeX ($), Streamlit directives (:red[...], :emoji:) or
# email autolinks (@), escaped wherever they appear.
_INLINE_SPECIAL_RE = re.compile(r"([\\`*_\[\]{}<>!$:~|&@])")
# Characters that only matter at the start of a line: headings, quotes, lists, setext underlines.
_LINE_START_RE = re.compile(r"^([ \t]*)([#>+\-=])", re.MULTILINE)


def _clean_chars(text: str) -> str:
    """NFKC-normalise and drop control and format characters (bidi overrides, zero-width), keeping \\n."""
    text = unicodedata.normalize("NFKC", text).replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    return "".join(c for c in text if c == "\n" or unicodedata.category(c) not in ("Cc", "Cf", "Co", "Cs"))


def safe_text(value, limit: int = TEXT_LIMIT) -> str:
    """Untrusted value -> Markdown that renders as plain text: no links, images, HTML or formatting."""
    if value is None:
        return ""
    text = _clean_chars(value if isinstance(value, str) else str(value))
    if len(text) > limit:
        text = text[:limit].rstrip() + " …"
    text = re.sub(r"\n{3,}", "\n\n", text)
    text = _IMAGE_RE.sub(lambda m: f"(image removed: {m.group(1)})" if m.group(1) else "(image removed)", text)
    text = _LINK_RE.sub(r"\1", text)
    text = _REF_DEF_RE.sub("", text)
    text = _ANGLE_LINK_RE.sub(r"\1", text)
    text = _SCHEME_RE.sub(lambda m: m.group(1).lower().replace("http", "hxxp") + "[:]" + ("//" if m.group(2) else ""), text)
    text = _WWW_RE.sub("www[.]", text)
    text = _INLINE_SPECIAL_RE.sub(r"\\\1", text)
    text = _LINE_START_RE.sub(r"\1\\\2", text)
    return text.strip()


def safe_label(value) -> str:
    """safe_text on one line, for expander labels and headings."""
    return safe_text(" ".join(str(value or "").split()), LABEL_LIMIT)


def safe_json(data, limit: int = EVIDENCE_LIMIT) -> str:
    """JSON for a Markdown code fence. Backticks become \\u0060, so the data can never close the fence."""
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    text = _clean_chars(text).replace("`", "\\u0060")
    if len(text) > limit:
        text = text[:limit] + "\n... (truncated)"
    return text


def severity_of(finding: dict) -> str:
    sev = str(finding.get("severity", "")).lower()
    return sev if sev in SEVERITY_STYLE else "informational"


def severity_badge(severity: str) -> str:
    label, colour = SEVERITY_STYLE.get(severity, SEVERITY_STYLE["informational"])
    return f":{colour}-badge[{label}]"


def verification_badge(verification) -> str:
    label, colour = VERIFICATION_STYLE.get(verification, ("Unverified", "gray"))
    return f":{colour}-badge[{label}]"


def count_by_severity(findings: list) -> dict:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[severity_of(f)] += 1
    return counts


def sorted_findings(report: dict) -> list:
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]
    return sorted(findings, key=lambda f: SEVERITIES.index(severity_of(f)))


def potential_risks(report: dict) -> list:
    """At most 3, and always labelled Potential, whatever the report says."""
    risks = [r for r in report.get("potential_risks") or [] if isinstance(r, dict)]
    return [{**r, "verification": "Potential"} for r in risks[:3]]


def reasoning_steps(report: dict) -> list:
    """The agent's trace (8.5) if there is one, else the plan: [{"check", "reason"}]."""
    steps = report.get("trace") or report.get("plan") or []
    return [s for s in steps if isinstance(s, dict)]


# ---------------------------------------------------------------- Markdown download

def report_to_markdown(report: dict) -> str:
    findings = sorted_findings(report)
    counts = count_by_severity(findings)
    out = [
        "# Security audit report",
        "",
        f"- Target: {safe_label(report.get('target'))}",
        f"- Generated: {safe_label(report.get('generated_at'))}",
        f"- Daytona sandbox: {safe_label(report.get('sandbox_id'))}",
        "",
        "## Summary",
        "",
        safe_text(report.get("summary")) or "No summary.",
        "",
        *[f"> Check {safe_label(e.get('check'))} could not run: {safe_text(e.get('error'), 300)}\n"
          for e in report.get("check_errors") or [] if isinstance(e, dict)],
        *[f"> Qwen reported text in the data that tried to instruct it (not followed): {safe_text(n, 200)}\n"
          for n in (report.get("notices") or [])[:2] if n],
        "## Findings by severity",
        "",
        "| " + " | ".join(SEVERITY_STYLE[s][0] for s in SEVERITIES) + " |",
        "|" + "---|" * len(SEVERITIES),
        "| " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |",
        "",
    ]
    steps = reasoning_steps(report)
    if steps:
        out += ["## Checks the agent chose", ""]
        out += [f"{i}. {safe_label(s.get('check'))}: {safe_text(s.get('reason'), 500)}" for i, s in enumerate(steps, 1)]
        out.append("")
    out += ["## Findings", ""]
    if not findings:
        out += ["No problems found by the checks that ran.", ""]
    for i, f in enumerate(findings, 1):
        sev = SEVERITY_STYLE[severity_of(f)][0]
        ver = VERIFICATION_STYLE.get(f.get("verification"), ("Unverified",))[0]
        out += [
            f"### {i}. {sev}: {safe_label(f.get('name'))} ({ver})",
            "",
            f"- Component: {safe_label(f.get('component'))}",
            "",
            "**Description**", "", safe_text(f.get("description")) or "None given.", "",
            "**Impact**", "", safe_text(f.get("impact")) or "None given.", "",
            "**Remediation**", "", safe_text(f.get("remediation")) or "None given.", "",
            "**Evidence**", "", "```json", safe_json(f.get("evidence") or {}), "```", "",
        ]
        review = f.get("review")
        if isinstance(review, dict):
            verdict = "supports this finding" if review.get("supported") is True else "does not support this finding"
            out += [f"**Second opinion (Nosana):** {verdict}. {safe_text(review.get('comment'), 300)}", ""]
    risks = potential_risks(report)
    if risks:
        out += ["## Potential risks (AI hypotheses, not tested)", ""]
        for r in risks:
            out += [f"- **{safe_label(r.get('name'))}** ({POTENTIAL_LABEL}): {safe_text(r.get('reasoning'), 800)}"]
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- sample data (no sandbox, no AI)

_SAMPLE_TEXT = "Sample data: in a real run, Qwen writes this text."
_SAMPLE_REASONS = {
    "security_headers": "The site serves HTML pages, so missing browser protections matter.",
    "cookie_security": "There is a login form, so the session cookie's flags matter.",
    "access_control": "Users log in and own documents, so test whether one user can read another's.",
}
_VERIFICATION = {"fail": "Confirmed", "inconclusive": "Inconclusive"}


def sample_results() -> list:
    return json.loads(FIXTURE.read_text())


def sample_report(mode: str = "vulnerable") -> dict:
    """Build a report from the fixture the way agent.report() will: findings come from check results in code."""
    results = sample_results()
    findings = []
    for check in results:
        for r in check.get("results", []):
            outcome = "pass" if mode == "fixed" else r.get("outcome")
            if outcome not in _VERIFICATION:
                continue
            findings.append({
                "name": r.get("title"), "severity": r.get("severity"), "component": r.get("component"),
                "description": _SAMPLE_TEXT, "evidence": r.get("evidence"), "impact": _SAMPLE_TEXT,
                "remediation": _SAMPLE_TEXT, "verification": _VERIFICATION[outcome], "review": None,
            })
    return {
        "target": "DocVault (sample data, no sandbox)",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sandbox_id": "sample-preview",
        "summary": ("Sample data: the fixed site passes every check." if mode == "fixed" else
                    "Sample data: one user can read another user's private documents, and the site is missing "
                    "several browser protections. In a real run, Qwen writes this summary."),
        "counts": count_by_severity(findings),
        "findings": findings,
        "potential_risks": [] if mode == "fixed" else [{
            "name": "Sample: other document routes may share the same flaw",
            "reasoning": "Sample data: the HTML page GET /doc/<id> may skip the same ownership check.",
            "verification": "Potential",
        }],
        "plan": [{"check": c["check"], "reason": _SAMPLE_REASONS.get(c["check"], "")} for c in results],
    }
