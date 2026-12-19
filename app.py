"""Dev C: Streamlit UI for the AI Website Security Auditor (PLAN.md section 8.4).

Run from the repo root:   streamlit run app.py
.streamlit/config.toml binds it to localhost only.

There's no URL field: the auditor deploys its own copy of DocVault into a Daytona sandbox through
auditor/pipeline.py. The sidebar's "sample data preview" builds the report from
auditor/fixtures/sample_results.json instead, with no sandbox and no AI (for UI work and rehearsals).

Everything in a report is untrusted (AI text, values chosen by the target site), so it is shown
only through report_render.safe_text / safe_label / safe_json, never as raw Markdown or HTML.
"""
import importlib.util
import json
import time

import streamlit as st

from auditor.catalog import CHECKS
from auditor.report_render import (
    POTENTIAL_LABEL,
    SEVERITIES,
    SEVERITY_STYLE,
    count_by_severity,
    potential_risks,
    reasoning_steps,
    report_to_markdown,
    safe_json,
    safe_label,
    safe_text,
    sample_report,
    sample_results,
    severity_badge,
    severity_of,
    sorted_findings,
    verification_badge,
)

PIPELINE_READY = importlib.util.find_spec("auditor.pipeline") is not None

STAGE_LABELS = {
    "sandbox": "Daytona", "deploy": "Deploy", "recon": "Recon", "plan": "AI plan", "agent": "Agent",
    "check": "Check", "report": "Report", "review": "Review", "pipeline": "Pipeline",
}

st.set_page_config(page_title="AI Website Security Auditor", page_icon="🛡️")
state = st.session_state
state.setdefault("running", False)
state.setdefault("report", None)
state.setdefault("log_lines", [])
state.setdefault("error", None)


# ---------------------------------------------------------------- running an audit

def make_logger(status):
    """The log(stage, message, data=None) callback the pipeline calls. Writes safe text only."""

    def log(stage, message, data=None):
        label = STAGE_LABELS.get(stage) or safe_label(stage) or "Step"
        lines = [f"**{label}:** {safe_text(message, 500)}"]
        if stage == "plan" and isinstance(data, list):  # the "agent chooses the checks" moment
            lines += [f"- **{safe_label(s.get('check'))}**: {safe_text(s.get('reason'), 500)}"
                      for s in data if isinstance(s, dict)]
        for line in lines:
            status.markdown(line)
            state.log_lines.append(line)
        if stage == "sandbox" and isinstance(data, dict) and data.get("sandbox_id"):
            status.update(label=f"Auditing in Daytona sandbox {safe_label(data['sandbox_id'])}")

    return log


def run_sample(mode: str, log) -> dict:
    """Replay the fixture through the same log stages as a real run. No sandbox, no AI, no network."""
    report = sample_report(mode)
    steps = [
        ("sandbox", "Sample preview: no Daytona sandbox is created", None),
        ("deploy", f"Sample preview: DocVault would be deployed in {mode} mode", None),
        ("recon", "Site facts collected (sample)", None),
        ("plan", "The AI chose these checks (sample reasons)", report["plan"]),
        *[("check", f"{c['check']}: finished (sample results)", None) for c in sample_results()],
        ("report", "Report built from the sample results", None),
    ]
    for stage, message, data in steps:
        log(stage, message, data)
        time.sleep(0.3)
    return report


def start_audit():
    state.running = True
    state.report = None
    state.error = None
    state.log_lines = []


# ---------------------------------------------------------------- showing the report

def show_report(report: dict) -> None:
    st.divider()
    st.header("Report")
    st.caption(f"Target: {safe_label(report.get('target'))} · Daytona sandbox: "
               f"{safe_label(report.get('sandbox_id'))} · Generated: {safe_label(report.get('generated_at'))}")

    findings = sorted_findings(report)
    counts = count_by_severity(findings)
    for col, sev in zip(st.columns(len(SEVERITIES)), SEVERITIES):
        col.metric(SEVERITY_STYLE[sev][0].title(), counts[sev])

    st.subheader("Summary")
    st.markdown(safe_text(report.get("summary")) or "No summary.")
    st.caption("Written by Qwen from the check results.")

    for err in report.get("check_errors") or []:
        if isinstance(err, dict):
            st.warning(f"Check **{safe_label(err.get('check'))}** could not run: {safe_text(err.get('error'), 300)}")
    notices = [n for n in report.get("notices") or [] if n]
    if notices:
        st.warning("Qwen reported text in the site's data that tried to instruct it. It was not followed:\n\n"
                   + "\n\n".join(f"- {safe_text(n, 200)}" for n in notices[:2]))

    steps = reasoning_steps(report)
    if steps:
        st.subheader("Agent's reasoning" if report.get("trace") else "AI plan")
        for i, s in enumerate(steps, 1):
            st.markdown(f"{i}\\. **{safe_label(s.get('check'))}**: {safe_text(s.get('reason'), 500)}")
        not_run = [name for name in CHECKS if name not in {s.get("check") for s in steps}]
        if not_run:
            st.caption("Not run: " + ", ".join(safe_label(n) for n in not_run))

    st.subheader(f"Findings ({len(findings)})")
    if not findings:
        st.success("The checks that ran found no problems.")
    for f in findings:
        sev = severity_of(f)
        label, colour = SEVERITY_STYLE[sev]
        with st.expander(f":{colour}[**{label}**] {safe_label(f.get('name'))}", expanded=sev in ("critical", "high")):
            st.markdown(f"{severity_badge(sev)} {verification_badge(f.get('verification'))} "
                        f"Component: {safe_label(f.get('component'))}")
            for title, key in (("Description", "description"), ("Impact", "impact"), ("Remediation", "remediation")):
                st.markdown(f"**{title}**")
                st.markdown(safe_text(f.get(key)) or "None given.")
            st.markdown("**Evidence** (from the check, not the AI)")
            st.code(safe_json(f.get("evidence") or {}), language="json")
            review = f.get("review")
            if isinstance(review, dict):
                supported = review.get("supported") is True
                badge = ":green-badge[Supports]" if supported else ":orange-badge[Disputes]"
                st.markdown(f"**Second opinion (Nosana):** {badge} {safe_text(review.get('comment'), 300)}")

    risks = potential_risks(report)
    if risks:
        st.subheader("Potential risks")
        st.info("These are AI hypotheses. No check has tested them.")
        for r in risks:
            with st.container(border=True):
                st.markdown(f":gray-badge[{POTENTIAL_LABEL}] **{safe_label(r.get('name'))}**")
                st.markdown(safe_text(r.get("reasoning"), 800))

    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    if meta:
        st.caption(f"Models: Qwen {safe_label(meta.get('qwen_model'))}, Nosana "
                   f"{safe_label(meta.get('nosana_model') or 'not configured')} · Prompt version "
                   f"{safe_label(meta.get('prompt_version'))}")

    st.divider()
    left, right = st.columns(2)
    left.download_button("Download JSON", json.dumps(report, indent=2, ensure_ascii=False, default=str),
                         file_name="audit-report.json", mime="application/json", on_click="ignore")
    right.download_button("Download Markdown", report_to_markdown(report), file_name="audit-report.md",
                          mime="text/markdown", on_click="ignore")


# ---------------------------------------------------------------- page

st.title("AI Website Security Auditor")
st.markdown("Target: **DocVault**, deployed into an isolated Daytona sandbox")

with st.sidebar:
    st.header("Options")
    preview = st.toggle("Sample data preview", value=not PIPELINE_READY,
                        disabled=state.running or not PIPELINE_READY,
                        help="Builds the report from auditor/fixtures/sample_results.json. "
                             "Creates no sandbox and calls no AI.")
    if not PIPELINE_READY:
        st.caption("auditor/pipeline.py isn't written yet, so only the sample preview is available.")

mode = st.radio("Site version", ["Vulnerable", "Fixed"], horizontal=True, disabled=state.running).lower()
st.button("Run audit", type="primary", on_click=start_audit, disabled=state.running)

if state.running:
    finished = False
    with st.status("Starting audit", expanded=True) as status:
        log = make_logger(status)
        try:
            if preview:
                report = run_sample(mode, log)
            else:
                from auditor.pipeline import run_audit

                report = run_audit(mode, log)
            if not isinstance(report, dict):
                raise TypeError("run_audit did not return a report")
            state.report = report
            status.update(label="Audit complete", state="complete", expanded=False)
        except Exception as e:  # show a short, safe message; never the config
            state.error = f"{type(e).__name__}: {safe_text(str(e), 300)}"
            status.update(label="Audit failed", state="error", expanded=True)
        finally:
            state.running = False
            finished = True
    if finished:
        st.rerun()  # re-enable the controls and show the report

if state.error:
    st.error(f"The audit failed. {state.error}")
if state.log_lines and not state.running:
    with st.expander("Audit progress log"):
        for line in state.log_lines:
            st.markdown(line)
if state.report:
    show_report(state.report)
