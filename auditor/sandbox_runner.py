"""Dev B: deploy the target site into a Daytona sandbox and run check scripts inside it.

Plan B: every audit gets a fresh sandbox. The runner uploads target_site/app.py, starts it on
port 5050 (FIXED=1 for a fixed-mode run), and the checks test http://localhost:5050 inside that
same sandbox. The sandbox has no internet access, so nothing ever leaves it.

Use from code:
    with open_sandbox("vulnerable", log) as sandbox:
        result = run_check(sandbox, "access_control", build_config())

Try it from the repo root:
    python -m auditor.sandbox_runner                      # all checks, vulnerable mode
    python -m auditor.sandbox_runner --fixed access_control
"""
import json
import os
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

from auditor.catalog import CHECKS, script_path

load_dotenv()

# Python from python.org on macOS ships without trusted certificates, so every HTTPS call to
# Daytona fails with CERTIFICATE_VERIFY_FAILED. Fall back to certifi's bundle if none is set.
if not os.environ.get("SSL_CERT_FILE"):
    try:
        import certifi

        os.environ["SSL_CERT_FILE"] = certifi.where()
    except ImportError:
        pass

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_APP = REPO_ROOT / "target_site" / "app.py"
REMOTE_APP = "docvault.py"          # in the sandbox's home directory
REMOTE_LOG = "docvault.log"
PORT = 5050
MODES = ("vulnerable", "fixed")
RESULT_PREFIX = "AUDIT_RESULT "


def _no_log(stage, message, data=None):
    pass


def _daytona():
    from daytona import Daytona, DaytonaConfig

    key = os.getenv("DAYTONA_API_KEY", "").strip()
    if not key or key.startswith("paste-"):
        raise RuntimeError("DAYTONA_API_KEY is not set in .env")
    return Daytona(DaytonaConfig(api_key=key))


def allowed_hosts() -> set[str]:
    return {h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "localhost").split(",") if h.strip()}


def check_allowed(target: str) -> None:
    host = (urlparse(target).hostname or "").lower()
    if host not in allowed_hosts():
        raise PermissionError(f"Refusing to test {host or target!r}: not in ALLOWED_HOSTS")


# ---------------------------------------------------------------- deploying the target

_WAIT_FOR_SITE = """
import time, urllib.request
for attempt in range(40):
    try:
        body = urllib.request.urlopen("http://localhost:{port}/", timeout=2).read().decode("utf-8", "ignore")
        print("UP", "FIXED" if "(FIXED)" in body else "VULNERABLE")
        break
    except Exception as e:
        last = repr(e)[:200]
        time.sleep(0.5)
else:
    print("DOWN", last)
"""


def _deploy(sandbox, mode: str, log) -> None:
    r = sandbox.process.exec("python3 -c 'import flask'", timeout=30)
    if r.exit_code != 0:
        raise RuntimeError("Flask is not installed in the sandbox image (and the sandbox has no internet)")

    sandbox.fs.upload_file(TARGET_APP.read_bytes(), REMOTE_APP)
    env = "FIXED=1 " if mode == "fixed" else ""
    sandbox.process.exec(f"{env}nohup python3 {REMOTE_APP} > {REMOTE_LOG} 2>&1 &", timeout=30)

    r = sandbox.process.code_run(_WAIT_FOR_SITE.format(port=PORT), timeout=40)
    status = (r.result or "").strip()
    if not status.startswith("UP"):
        tail = sandbox.process.exec(f"tail -20 {REMOTE_LOG}", timeout=15).result
        raise RuntimeError(f"Target site did not start: {status}\n{tail}")
    running = status.split()[1].lower()
    if running != mode:
        raise RuntimeError(f"Target site started in {running} mode, expected {mode}")
    log("deploy", f"DocVault running in {mode} mode inside the sandbox on port {PORT}")


@contextmanager
def open_sandbox(mode: str = "vulnerable", log=_no_log):
    """Create a sandbox, deploy the target site in `mode`, yield the sandbox, always delete it."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    daytona = _daytona()
    log("sandbox", "Creating an isolated Daytona sandbox")
    sandbox = daytona.v0.create()
    try:
        log("sandbox", f"Sandbox {sandbox.id} created", {"sandbox_id": sandbox.id})
        _deploy(sandbox, mode, log)
        yield sandbox
    finally:
        try:
            daytona.v0.delete(sandbox)
            log("sandbox", f"Sandbox {sandbox.id} deleted")
        except Exception as e:  # never hide the real error behind a cleanup error
            log("sandbox", f"Could not delete sandbox {sandbox.id}: {e}. Delete it in the Daytona dashboard.")


# ---------------------------------------------------------------- running checks

def _error(name: str, message: str, output: str = "") -> dict:
    result = {"check": name, "status": "error", "error": message, "requests_made": 0, "results": []}
    if output:
        result["output_tail"] = output[-500:]
    return result


def run_check(sandbox, check_name: str, config: dict) -> dict:
    """Run ONE check (or "recon") in an open sandbox. Never raises: problems come back as status "error"."""
    if check_name != "recon" and check_name not in CHECKS:
        return _error(check_name, f"unknown check; choose from {list(CHECKS)}")
    try:
        check_allowed(config["target"])
    except PermissionError as e:
        return _error(check_name, str(e))
    path = script_path(check_name)
    if not path.exists():  # report only the file name: results are sent to the LLM
        return _error(check_name, f"check script {path.name} has not been written yet")
    script = path.read_text()

    # The config (with the test passwords) goes into the sandbox only. Never log it.
    code = f"import json\nCONFIG = json.loads({json.dumps(config)!r})\n" + script
    try:
        r = sandbox.process.code_run(code, timeout=90)
    except Exception as e:
        return _error(check_name, f"sandbox error: {type(e).__name__}: {str(e)[:200]}")

    output = r.result or ""
    lines = [l for l in output.splitlines() if l.startswith(RESULT_PREFIX)]
    if not lines:
        return _error(check_name, f"no {RESULT_PREFIX.strip()} line (exit code {r.exit_code})", output)
    try:
        return json.loads(lines[-1][len(RESULT_PREFIX):])
    except ValueError:
        return _error(check_name, "invalid result JSON", output)


def summarize(result: dict) -> str:
    if result.get("status") != "completed":
        return f"error: {result.get('error')}"
    outcomes = [r.get("outcome") for r in result.get("results", [])]
    return (f"{outcomes.count('fail')} problem(s) found, {outcomes.count('pass')} passed, "
            f"{outcomes.count('inconclusive')} inconclusive")


def run_checks(check_names, config: dict, log=_no_log, mode: str = "vulnerable", sandbox=None) -> list[dict]:
    """Run several checks in the given sandbox, or in a new one that is deleted afterwards."""
    if sandbox is None:
        with open_sandbox(mode, log) as sb:
            return run_checks(check_names, config, log, sandbox=sb)
    results = []
    for name in check_names:
        log("check", f"Running {name}")
        result = run_check(sandbox, name, config)
        log("check", f"{name}: {summarize(result)}", result)
        results.append(result)
    return results


if __name__ == "__main__":
    import argparse

    from auditor.catalog import build_config

    parser = argparse.ArgumentParser(description="Run checks against DocVault inside a Daytona sandbox.")
    parser.add_argument("checks", nargs="*", help=f"default: recon + {', '.join(CHECKS)}")
    parser.add_argument("--fixed", action="store_true", help="deploy the site with FIXED=1")
    args = parser.parse_args()

    names = args.checks or ["recon", *CHECKS]
    printer = lambda stage, message, data=None: print(f"[{stage}] {message}", flush=True)  # noqa: E731
    for res in run_checks(names, build_config(), printer, mode="fixed" if args.fixed else "vulnerable"):
        print(json.dumps(res, indent=2))
