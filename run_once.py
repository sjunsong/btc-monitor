#!/usr/bin/env python3
"""Run every BTC monitor once (in parallel) for a GitHub Actions job.

  price   scripts/watcher.py --once --loop-sec N    polls Coinbase every 60s for ~N s
  addr    scripts/addr_watcher.py --once            one sweep over data/addresses.json
  signal  scripts/signal_scanner.py --once          one news/price scan cycle
  flow    scripts/exchange_flow.py --once           one CoinGlass exchange-balance poll

State files are read/written in ./state (a checkout of the `state` branch).
Exit code is 0 unless STRICT=1 (manual runs) and a monitor failed. Webhook URLs and the
HMAC key come from the environment (Actions secrets); DRY_RUN=1 posts nothing.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE = Path(os.environ.get("BTC_STATE_DIR", ROOT / "state"))
PRICE_LOOP_SEC = int(os.environ.get("PRICE_LOOP_SEC", "225"))
TIMEOUT = int(os.environ.get("MONITOR_TIMEOUT_SEC", "285"))
STRICT = os.environ.get("STRICT", "") == "1"
KEY = ("sweep_once done", "poll ok", "cycle:", "baseline", "run_once done", "HIT ", "webhook posted",
       "DRY_RUN", "DRY-RUN", "failed", "Traceback", "Error", "error", "rate-limited", "alert posted", "trigger=True")

JOBS = {
    "price": ["scripts/watcher.py", "--once", "--loop-sec", str(PRICE_LOOP_SEC)],
    "addr": ["scripts/addr_watcher.py", "--once"],
    "signal": ["scripts/signal_scanner.py", "--once"],
    "flow": ["scripts/exchange_flow.py", "--once"],
}


def run(name: str, args: list[str], out: dict) -> None:
    t0 = time.time()
    lines: list[str] = []
    try:
        p = subprocess.Popen([sys.executable, "-u", *args], cwd=ROOT, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")
        timer = threading.Timer(TIMEOUT, p.kill)
        timer.start()
        for line in p.stdout:  # type: ignore[union-attr]
            line = line.rstrip("\n")
            lines.append(line)
            print(f"[{name}] {line}", flush=True)
        rc = p.wait()
        timer.cancel()
    except Exception as e:  # pragma: no cover
        rc = 99
        lines.append(f"runner exception: {type(e).__name__}: {e}")
    out[name] = {
        "rc": rc,
        "seconds": round(time.time() - t0, 1),
        "highlights": [l for l in lines if any(k in l for k in KEY)][-12:],
    }


def main() -> int:
    STATE.mkdir(parents=True, exist_ok=True)
    out: dict = {}
    started = datetime.now(timezone.utc)
    threads = [threading.Thread(target=run, args=(n, a, out)) for n, a in JOBS.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    status = {
        "started_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finished_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": os.environ.get("DRY_RUN", "") == "1",
        "run_url": os.environ.get("RUN_URL", ""),
        "monitors": {n: {"rc": v["rc"], "seconds": v["seconds"]} for n, v in sorted(out.items())},
    }
    if os.environ.get("DRY_RUN", "") != "1":
        (STATE / "run_status.json").write_text(json.dumps(status, indent=1) + "\n")
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    md = ["## BTC monitors" + (" (DRY RUN: nothing posted, state not saved)" if status["dry_run"] else ""),
          "", "| monitor | rc | seconds |", "|---|---|---|"]
    for n in JOBS:
        v = out.get(n, {"rc": "?", "seconds": "?"})
        md.append(f"| {n} | {v['rc']} | {v['seconds']} |")
    for n in JOBS:
        md += ["", f"**{n}**", "```", *out.get(n, {}).get("highlights", []), "```"]
    if summ:
        with open(summ, "a") as f:
            f.write("\n".join(md) + "\n")
    bad = [n for n, v in out.items() if v["rc"] != 0]
    for n in bad:
        print(f"::warning::monitor {n} exited rc={out[n]['rc']}")
    return 1 if (bad and STRICT) else 0


if __name__ == "__main__":
    sys.exit(main())
