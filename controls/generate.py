"""Build an evidence report from the CI results of one commit."""
import json
import os
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def latest_by_name(runs: list[dict]) -> dict[str, dict]:
    out = {}
    for run in sorted(runs, key=lambda r: r.get("started_at") or ""):
        out[run["name"]] = run
    return out


def evaluate(control: dict, checks: dict[str, dict], root: Path) -> dict:
    results = []
    for name in control["checks"]:
        run = checks.get(name)
        results.append({"check": name,
                        "result": (run.get("conclusion") or "pending") if run else "not found",
                        "url": run.get("html_url", "") if run else ""})
    files = [{"path": p, "exists": (root / p).is_file()} for p in control["files"]]
    if any(r["result"] in ("not found", "pending") for r in results) or not all(f["exists"] for f in files):
        status = "missing"
    elif any(r["result"] != "success" for r in results):
        status = "failed"
    else:
        status = "evidenced"
    return {**control, "status": status, "check_results": results, "file_results": files}


def wait_for(required: set[str], fetch, timeout: float = 900, interval: float = 20,
             sleep=time.sleep, clock=time.monotonic) -> dict[str, dict]:
    end = clock() + timeout
    while True:
        checks = latest_by_name(fetch())
        done = all(n in checks and checks[n].get("status") == "completed" for n in required)
        if done or clock() >= end:
            return checks
        sleep(interval)


def github_checks(repo: str, sha: str, token: str) -> list[dict]:
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/commits/{sha}/check-runs?per_page=100",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)["check_runs"]


def render_md(report: dict) -> str:
    lines = ["# Evidence report", "", f"Commit `{report['commit']}`, generated {report['generated_at']}.", "",
             "This shows which checks ran and passed. It is not a statement of compliance.", "",
             "| Control | Title | Status | Checks | Limits |", "|---|---|---|---|---|"]
    for c in report["controls"]:
        checks = ", ".join(f"[{r['check']}]({r['url']}) {r['result']}" if r["url"] else f"{r['check']} {r['result']}"
                           for r in c["check_results"])
        lines.append(f"| {c['id']} | {c['title']} | **{c['status']}** | {checks} | {c['limits']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    mapping = yaml.safe_load((ROOT / "controls" / "mapping.yaml").read_text(encoding="utf-8"))["controls"]
    repo, sha, token = os.environ["GITHUB_REPOSITORY"], os.environ["EVIDENCE_SHA"], os.environ["GITHUB_TOKEN"]
    required = {name for c in mapping for name in c["checks"]}
    checks = wait_for(required, lambda: github_checks(repo, sha, token))
    report = {"commit": sha, "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
              "controls": [evaluate(c, checks, ROOT) for c in mapping]}
    Path("evidence-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path("evidence-report.md").write_text(render_md(report), encoding="utf-8")
    print(render_md(report))
    return 0 if all(c["status"] == "evidenced" for c in report["controls"]) else 1


if __name__ == "__main__":
    sys.exit(main())