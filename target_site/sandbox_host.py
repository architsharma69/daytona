"""
Dev A, plan B: run the target site INSIDE the Daytona sandbox.

Use this when the sandbox can't reach a tunnel on Dev A's laptop. The site and the checks
then live in the same sandbox, so the checks use http://localhost:5050.

For Dev B (in sandbox_runner.py, right after creating the sandbox):
    from target_site.sandbox_host import start_target
    target_url = start_target(sandbox)              # vulnerable mode
    target_url = start_target(sandbox, fixed=True)  # fixed mode
    # then pass target_url as CONFIG["target"]; ALLOWED_HOSTS must include localhost

To test it yourself, from the repo root:
    python target_site/sandbox_host.py          # expect the IDOR check to FAIL
    python target_site/sandbox_host.py --fixed  # expect it to PASS
"""
import time
from pathlib import Path

PORT = 5050
APP_FILE = Path(__file__).with_name("app.py")


def start_target(sandbox, fixed=False, log=print):
    """Upload app.py, install Flask, start the site in the background. Returns its URL."""
    home = sandbox.process.exec("pwd").result.strip() or "/home/daytona"
    dst = f"{home}/target_app.py"
    sandbox.fs.upload_file(APP_FILE.read_bytes(), dst)
    log(f"[target] uploaded app.py to {dst}")

    r = sandbox.process.exec("python3 -c 'import flask' 2>/dev/null || pip install -q flask",
                             timeout=180)
    if r.exit_code != 0:
        raise RuntimeError(f"could not install Flask in the sandbox: {r.result[-300:]}")
    log("[target] Flask ready")

    from daytona.v0 import SessionExecuteRequest
    session = "target-site"
    try:
        sandbox.process.create_session(session)
    except Exception:
        pass  # session already exists
    env = f"FIXED={'1' if fixed else '0'} SECURE_COOKIES=0"
    sandbox.process.execute_session_command(
        session,
        SessionExecuteRequest(command=f"cd {home} && {env} python3 target_app.py > target.log 2>&1",
                              run_async=True))
    log(f"[target] starting site in {'FIXED' if fixed else 'VULNERABLE'} mode...")

    probe = ("python3 -c \"import urllib.request as u; "
             f"print(u.urlopen('http://localhost:{PORT}/', timeout=3).status)\"")
    for _ in range(20):
        time.sleep(1)
        if sandbox.process.exec(probe).result.strip().endswith("200"):
            url = f"http://localhost:{PORT}"
            log(f"[target] site is up at {url} (inside the sandbox)")
            return url
    logs = sandbox.process.exec(f"tail -20 {home}/target.log").result
    raise RuntimeError(f"target site did not start. Last log lines:\n{logs}")


if __name__ == "__main__":
    # End-to-end test: sandbox -> start site -> run access_control.py -> delete sandbox
    import json
    import os
    import sys
    from dotenv import load_dotenv
    from daytona import Daytona, DaytonaConfig

    load_dotenv()
    fixed = "--fixed" in sys.argv
    daytona = Daytona(DaytonaConfig(api_key=os.environ["DAYTONA_API_KEY"]))
    print("Creating sandbox (a few seconds)...")
    sandbox = daytona.v0.create()
    try:
        print(f"Sandbox id: {sandbox.id}")
        url = start_target(sandbox, fixed=fixed)
        config = {"target": url,
                  "accounts": {"alice": "alice-demo-pass", "bob": "bob-demo-pass"},
                  "timeout": 10, "max_requests": 25}
        check = (Path(__file__).parent.parent / "auditor" / "checks" / "access_control.py").read_text()
        script = f"import json\nCONFIG = json.loads({json.dumps(json.dumps(config))})\n" + check
        out = sandbox.process.code_run(script).result
        line = next((l for l in out.splitlines() if l.startswith("AUDIT_RESULT ")), None)
        if not line:
            print("No AUDIT_RESULT line. Output was:\n", out[-500:])
        else:
            res = json.loads(line[len("AUDIT_RESULT "):])
            for r in res["results"]:
                print(f"\n>>> {r['id']}: {r['outcome'].upper()}  (severity {r['severity']})")
                print(json.dumps(r["evidence"], indent=2))
    finally:
        daytona.v0.delete(sandbox)
        print("\nSandbox deleted.")
