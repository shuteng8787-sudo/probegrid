"""ProbeGrid (05 · #14–#17) Nightly Pipeline Orchestrator (01:00-03:15 hard-stop)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

OPS_DIR = Path(__file__).resolve().parent
ROOT_DIR = OPS_DIR.parent
CONFIG_FILE = OPS_DIR / "config.json"
ENV_FILE = ROOT_DIR / ".env"
REPORTS_DIR = ROOT_DIR / "reports"
NIGHTLY_DIR = REPORTS_DIR / "nightly"
METRICS_FILE = REPORTS_DIR / "metrics.jsonl"


def _load_proxy_env() -> dict[str, str]:
    env = dict(os.environ)
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            if key in ("HTTP_PROXY", "HTTPS_PROXY") and key not in env:
                env[key] = v.strip().strip('"').strip("'")
    return env


def _hm(s: str) -> int:
    h, m = s.split(":", 1)
    return int(h) * 60 + int(m)


def check_deadline(start_mono: float, cfg: dict[str, Any], enforce_window: bool) -> str | None:
    sched = cfg.get("schedule", {})
    if (time.monotonic() - start_mono) >= int(sched.get("max_total_runtime_seconds", 1200)):
        return "STOPPED_BY_MAX_RUNTIME"
    if enforce_window:
        now = datetime.now()
        cur = now.hour * 60 + now.minute
        win = sched.get("enforce_window_range", ["00:45", "03:30"])
        if _hm(win[0]) <= cur <= _hm(win[1]) and cur >= _hm(sched.get("hard_stop_time", "03:15")):
            return "STOPPED_BY_0315_DEADLINE"
    return None


def run_step(name: str, cmd: list[str], timeout_sec: int, max_retries: int, cwd: Path, env: dict[str, str]) -> dict[str, Any]:
    t0 = time.monotonic()
    last = None
    attempts = 0
    for attempt in range(max_retries + 1):
        attempts = attempt + 1
        try:
            proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_sec)
            last = proc
            if proc.returncode == 0:
                return {"name": name, "ok": True, "attempts": attempts, "duration_sec": round(time.monotonic() - t0, 2), "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}
        except subprocess.TimeoutExpired:
            return {"name": name, "ok": False, "attempts": attempts, "duration_sec": round(time.monotonic() - t0, 2), "stdout": "", "stderr": f"Timeout after {timeout_sec}s"}
        if attempt < max_retries:
            time.sleep(2)
    return {"name": name, "ok": False, "attempts": attempts, "duration_sec": round(time.monotonic() - t0, 2), "stdout": (last.stdout or "").strip() if last else "", "stderr": (last.stderr or "").strip() if last else ""}


def _parse_json(text: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--enforce-window", action="store_true")
    args = parser.parse_args()

    NIGHTLY_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    limits = cfg.get("limits", {})
    timeouts = limits.get("step_timeouts_seconds", {})
    max_retries = int(limits.get("max_retries", 2))
    py = sys.executable
    step_env = _load_proxy_env()

    plan = [
        ("e1_collect", [py, str(ROOT_DIR / "e1-mcp-liveprobe" / "collector.py")], ROOT_DIR / "e1-mcp-liveprobe", max_retries),
        ("e1_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "e1-mcp-liveprobe" / "tests"), "-q"], ROOT_DIR, 0),
        ("e2_collect", [py, str(ROOT_DIR / "e2-slopshield" / "collector.py")], ROOT_DIR / "e2-slopshield", max_retries),
        ("e2_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "e2-slopshield" / "tests"), "-q"], ROOT_DIR, 0),
        ("e3_collect", [py, str(ROOT_DIR / "e3-agentspec-check" / "collector.py")], ROOT_DIR / "e3-agentspec-check", max_retries),
        ("e3_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "e3-agentspec-check" / "tests"), "-q"], ROOT_DIR, 0),
        ("e4_collect", [py, str(ROOT_DIR / "e4-techoracle-brier" / "collector.py")], ROOT_DIR / "e4-techoracle-brier", max_retries),
        ("e4_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "e4-techoracle-brier" / "tests"), "-q"], ROOT_DIR, 0),
        ("build_site", [py, str(ROOT_DIR / "ops" / "build_site.py")], ROOT_DIR, 0),
        ("publish_if_enabled", [py, str(ROOT_DIR / "ops" / "publish.py")], ROOT_DIR, 0),
    ]

    t_start = time.monotonic()
    started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    date_str = datetime.now().strftime("%Y-%m-%d")

    results: list[dict[str, Any]] = []
    stop_reason: str | None = None
    for name, cmd, cwd, retries in plan:
        reason = check_deadline(t_start, cfg, args.enforce_window)
        if reason:
            stop_reason = reason
            results.append({"name": name, "ok": False, "skipped": True, "reason": reason, "attempts": 0, "duration_sec": 0.0})
            continue
        results.append(run_step(name, cmd, int(timeouts.get(name, 180)), retries, cwd, step_env))

    finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_sec = round(time.monotonic() - t_start, 2)
    e1 = _parse_json(next((r["stdout"] for r in results if r["name"] == "e1_collect" and r.get("ok")), ""))
    e2 = _parse_json(next((r["stdout"] for r in results if r["name"] == "e2_collect" and r.get("ok")), ""))
    e3 = _parse_json(next((r["stdout"] for r in results if r["name"] == "e3_collect" and r.get("ok")), ""))
    e4 = _parse_json(next((r["stdout"] for r in results if r["name"] == "e4_collect" and r.get("ok")), ""))

    all_ok = (stop_reason is None) and all(r.get("ok") for r in results)
    status = stop_reason if stop_reason else ("OK" if all_ok else "PARTIAL_OR_FAILED")
    row = {
        "date": date_str,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_sec": total_sec,
        "status": status,
        "steps_ok": sum(1 for r in results if r.get("ok")),
        "steps_total": len(results),
        "e1_probed": e1.get("probed_count", 0),
        "e1_live_ok": e1.get("live_handshake_ok", 0),
        "e1_auth_gated": e1.get("auth_gated_live", 0),
        "e2_packages": e2.get("packages_watched", 0),
        "e2_alerts": e2.get("suddenly_claimed_alert", 0),
        "e2_vacant": e2.get("unclaimed_vacant", 0),
        "e3_domains": e3.get("domains_scanned", 0),
        "e3_llms_pass": e3.get("llms_pass", 0),
        "e3_a2a_pass": e3.get("a2a_pass", 0),
        "e4_commits": e4.get("ledger_total", 0),
        "e4_resolved": e4.get("resolved_count", 0),
    }
    with METRICS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")

    lines = [
        f"# ProbeGrid（05 · #14–#17）夜间运行日报（{date_str}）",
        "",
        f"- **运行状态**：`{status}`（耗时 `{total_sec}s`，`{row['steps_ok']} / {row['steps_total']}` PASS）",
        "",
        "## 四路径核心指标（四大正交信任维度）",
        "",
        f"- **E1（LiveProbe 活体实测）**：探测 **{row['e1_probed']}** 个远程 MCP｜握手成功 `{row['e1_live_ok']}`｜需鉴权存活 `{row['e1_auth_gated']}`",
        f"- **E2（SlopShield 反垃圾排雷）**：监控 **{row['e2_packages']}** 个易幻觉包｜抢注翻红警报 `{row['e2_alerts']}`｜未占用空名 `{row['e2_vacant']}`",
        f"- **E3（AgentSpec 协议守门）**：检测 **{row['e3_domains']}** 域｜`llms.txt` 合规 `{row['e3_llms_pass']}`｜A2A 合规 `{row['e3_a2a_pass']}`",
        f"- **E4（TechOracle 前瞻校准）**：不可篡改承诺 **{row['e4_commits']}** 条｜已自动结算 `{row['e4_resolved']}`",
        "",
        "| 步骤 | 结果 | 重试 | 耗时(s) | 备注 |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for r in results:
        if r.get("skipped"):
            lines.append(f"| `{r['name']}` | SKIPPED | 0 | 0 | `{r.get('reason')}` |")
        else:
            note = (r.get("stderr") or "").splitlines()[-1][:80] if not r.get("ok") else "ok"
            lines.append(f"| `{r['name']}` | {'PASS' if r.get('ok') else 'FAIL'} | {r.get('attempts')} | {r.get('duration_sec')} | {note} |")

    report_path = NIGHTLY_DIR / f"{date_str}.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({**row, "report_path": str(report_path)}, ensure_ascii=False, indent=2))
    return 0 if (all_ok or stop_reason is not None) else 1


if __name__ == "__main__":
    raise SystemExit(main())
