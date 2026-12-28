"""Unified auto-publish helper (explicit publish_state & fail-closed remote check)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SHANGHAI_TZ = timezone(timedelta(hours=8), name="Asia/Shanghai")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

OPS_DIR = Path(__file__).resolve().parent
ROOT_DIR = OPS_DIR.parent
ENV_FILE = ROOT_DIR / ".env"

sys.path.insert(0, str(OPS_DIR))
import build_site  # noqa: E402


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def resolve_git() -> str | None:
    return shutil.which("git") or (
        r"C:\Program Files\Git\cmd\git.exe" if Path(r"C:\Program Files\Git\cmd\git.exe").exists() else None
    )


def main() -> int:
    site_info = build_site.build_all()
    env = load_env(ENV_FILE)
    batch_id = os.environ.get("BATCH_ID")
    if batch_id:
        sys.path.insert(0, str(ROOT_DIR.parent / "ops"))
        import pipeline_guard as pg  # noqa: E402
        pg.write_build_meta(ROOT_DIR / "dist-site", batch_id, datetime.now(pg.SHANGHAI_TZ).strftime("%Y-%m-%d"), ROOT_DIR.name)

    if env.get("PUBLISH_ENABLED", "false").lower() != "true":
        print(json.dumps({
            "ok": True,
            "published": False,
            "publish_state": "build_only_publish_disabled",
            "reason": "PUBLISH_ENABLED is false",
            "batch_id": batch_id,
            "site": site_info,
        }, ensure_ascii=False, indent=2))
        return 0
    git_bin = resolve_git()
    if not git_bin:
        print(json.dumps({
            "ok": False,
            "published": False,
            "publish_state": "failed_push",
            "reason": "git not found",
            "batch_id": batch_id,
        }, ensure_ascii=False, indent=2))
        return 1
    rem = subprocess.run([git_bin, "remote", "get-url", "origin"], cwd=str(ROOT_DIR), capture_output=True, text=True, timeout=15)
    if rem.returncode != 0:
        print(json.dumps({
            "ok": False,
            "published": False,
            "publish_state": "blocked_remote_missing",
            "reason": "PUBLISH_ENABLED is true but remote origin is missing",
            "batch_id": batch_id,
            "site": site_info,
        }, ensure_ascii=False, indent=2))
        return 1
    subprocess.run([git_bin, "add", "-A"], cwd=str(ROOT_DIR), check=True, timeout=30)
    st = subprocess.run([git_bin, "status", "--porcelain"], cwd=str(ROOT_DIR), capture_output=True, text=True, timeout=15)
    if not st.stdout.strip():
        print(json.dumps({
            "ok": True,
            "published": False,
            "publish_state": "build_only_no_changes",
            "reason": "no changes",
            "batch_id": batch_id,
            "site": site_info,
        }, ensure_ascii=False, indent=2))
        return 0
    msg = f"chore(auto): nightly update {datetime.now(SHANGHAI_TZ).strftime('%Y-%m-%d %H:%M')}"
    subprocess.run([git_bin, "commit", "-m", msg], cwd=str(ROOT_DIR), check=True, timeout=30)
    push_env = dict(os.environ)
    if env.get("HTTP_PROXY"):
        push_env.setdefault("HTTP_PROXY", env["HTTP_PROXY"])
    if env.get("HTTPS_PROXY"):
        push_env.setdefault("HTTPS_PROXY", env["HTTPS_PROXY"])
    push = subprocess.run([git_bin, "push", "origin", "main"], cwd=str(ROOT_DIR), env=push_env, capture_output=True, text=True, timeout=60)
    if push.returncode != 0:
        print(json.dumps({
            "ok": False,
            "published": False,
            "publish_state": "failed_push",
            "reason": push.stderr.strip() or push.stdout.strip(),
            "batch_id": batch_id,
        }, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps({
        "ok": True,
        "published": True,
        "publish_state": "published_pushed",
        "commit": msg,
        "batch_id": batch_id,
        "site": site_info,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
