"""Dev C: run one audit end to end (PLAN 8.2).

    with open_sandbox(mode) as sandbox:   # Daytona deploys DocVault into a fresh sandbox
        recon -> Qwen plan -> checks       # all inside the same sandbox
    Qwen report -> Nosana review          # after the sandbox is deleted

log(stage, message, data=None) is the UI's progress callback. The config holds the test passwords:
it goes to the sandbox only, never to a log, a prompt or the report.

Try it from the repo root:   python -m auditor.pipeline [--fixed]
"""
import os

from auditor import agent, reviewer
from auditor.catalog import TARGET_URL, build_config
from auditor.sandbox_runner import MODES, check_allowed, open_sandbox, run_check, run_checks


def _no_log(stage, message, data=None):
    pass


def run_audit(mode: str = "vulnerable", log=_no_log) -> dict:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    target = os.getenv("TARGET_URL", TARGET_URL).strip() or TARGET_URL
    check_allowed(target)  # localhost inside the audit sandbox only
    config = build_config(target)

    with open_sandbox(mode, log) as sandbox:
        sandbox_id = sandbox.id
        log("recon", "Collecting facts about the site")
        recon = run_check(sandbox, "recon", config)
        if recon.get("status") != "completed":
            log("recon", f"Recon failed ({agent._text(recon.get('error'), 200)}); the plan uses defaults")
        else:
            log("recon", "Site facts collected")
        log("plan", "Qwen is choosing the checks")
        steps = agent.plan(target, recon, log)
        log("plan", "The AI chose these checks", steps)
        results = run_checks([s["check"] for s in steps], config, log, sandbox=sandbox)

    log("report", "Qwen is writing the report")
    report = agent.report(target, results, sandbox_id, steps, log)
    reviewer.review(report["findings"], log)
    log("report", "Report ready")
    return report


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run a full audit of DocVault in a Daytona sandbox.")
    parser.add_argument("--fixed", action="store_true", help="deploy the site with FIXED=1")
    args = parser.parse_args()
    printer = lambda stage, message, data=None: print(f"[{stage}] {message}", flush=True)  # noqa: E731
    print(json.dumps(run_audit("fixed" if args.fixed else "vulnerable", printer), indent=2))
