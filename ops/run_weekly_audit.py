"""ProbeGrid (05 · #14–#17) Weekly Audit summary."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SHANGHAI_TZ = timezone(timedelta(hours=8), name="Asia/Shanghai")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT_DIR = Path(__file__).resolve().parent.parent
METRICS_FILE = ROOT_DIR / "reports" / "metrics.jsonl"
WEEKLY_DIR = ROOT_DIR / "reports" / "weekly"


def main() -> int:
    WEEKLY_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    if METRICS_FILE.exists():
        for ln in METRICS_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.strip():
                try:
                    rows.append(json.loads(ln))
                except Exception:
                    continue
    recent = rows[-7:]
    today_str = datetime.now(SHANGHAI_TZ).strftime("%Y-%m-%d")
    ok_cnt = sum(1 for r in recent if r.get("status") == "OK")
    out = [
        f"# ProbeGrid（05 · #14–#17）周度复盘（{today_str}）",
        "",
        f"- 近 7 次运行成功：`{ok_cnt} / {len(recent)}`",
    ]
    if recent:
        last = recent[-1]
        out.append(f"- 最新快照：E1 探测 `{last.get('e1_probed', 0)}`｜E2 监控 `{last.get('e2_packages', 0)}`｜E3 检测 `{last.get('e3_domains', 0)}`｜E4 承诺 `{last.get('e4_commits', 0)}`（结算 `{last.get('e4_resolved', 0)}`）")
    fp = WEEKLY_DIR / f"{today_str}.md"
    fp.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "report_path": str(fp), "runs": len(recent), "ok_runs": ok_cnt}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
