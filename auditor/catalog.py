"""Dev B: the list of checks the agent may run, plus the synthetic test accounts.

The AI may only choose check names from CHECKS. Anything else is thrown away.
"""
from pathlib import Path

CHECKS_DIR = Path(__file__).parent / "checks"

# Where the site runs: inside the audit sandbox (plan B), never on the internet.
TARGET_URL = "http://localhost:5050"

# Synthetic demo accounts on our own target site. Never sent to an LLM or written to a log.
ACCOUNTS = {"alice": "alice-demo-pass", "bob": "bob-demo-pass"}

# Recon always runs first and is not chosen by the AI.
RECON = {"file": "recon.py"}

CHECKS = {
    "security_headers": {
        "file": "headers.py",
        "needs_login": False,
        "description": "Inspects HTTP response headers for missing security protections.",
    },
    "cookie_security": {
        "file": "cookies.py",
        "needs_login": True,
        "description": "Logs in with a test account and inspects cookie flags.",
    },
    "access_control": {
        "file": "access_control.py",
        "needs_login": True,
        "description": "Uses two test accounts to check that users cannot read each other's documents.",
    },
}


def build_config(target: str = TARGET_URL) -> dict:
    """The CONFIG every check script receives. Contains passwords: never log it."""
    return {"target": target, "accounts": dict(ACCOUNTS), "timeout": 10, "max_requests": 25}


def script_path(name: str) -> Path:
    """Path of the script for a check name, or for "recon"."""
    entry = RECON if name == "recon" else CHECKS[name]
    return CHECKS_DIR / entry["file"]
