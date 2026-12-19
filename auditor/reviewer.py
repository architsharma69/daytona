"""Dev C: Nosana second opinion on each Confirmed finding (optional, PLAN 8.3).

The reviewer only adds a badge: {"supported": bool, "comment": str}. It never changes a finding's
severity or verification. If Nosana isn't configured or a call fails, the finding keeps review=None
and the report goes ahead.
"""
from concurrent.futures import ThreadPoolExecutor

from auditor import config
from auditor.agent import _ask_json, _text
from auditor.prompts import REVIEWER_SYSTEM, wrap_untrusted

MAX_REVIEWS = 10
WORKERS = 4


def _no_log(stage, message, data=None):
    pass


def review_one(client, finding: dict) -> dict | None:
    data = {k: finding.get(k) for k in ("name", "severity", "component", "evidence")}
    reply = _ask_json(client, config.NOSANA_MODEL, REVIEWER_SYSTEM, wrap_untrusted("finding", data))
    if not isinstance(reply.get("supported"), bool):
        return None
    return {"supported": reply["supported"], "comment": _text(reply.get("comment"), 300)}


def review(findings: list[dict], log=_no_log, client=None) -> None:
    """Set finding["review"] in place for up to MAX_REVIEWS Confirmed findings."""
    client = client or config.nosana_client()
    if client is None:
        log("review", "Nosana is not configured, so the second opinion is skipped")
        return
    todo = [f for f in findings if f.get("verification") == "Confirmed"][:MAX_REVIEWS]
    if not todo:
        return
    log("review", f"Nosana is reviewing {len(todo)} confirmed finding(s)")

    def safe_review(finding):
        try:
            return review_one(client, finding)
        except Exception as e:
            return e

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        outcomes = list(pool.map(safe_review, todo))
    failed = 0
    for finding, outcome in zip(todo, outcomes):
        if isinstance(outcome, dict):
            finding["review"] = outcome
        else:
            failed += 1
    done = len(todo) - failed
    log("review", f"Nosana reviewed {done} finding(s)" + (f"; {failed} could not be reviewed" if failed else ""))
