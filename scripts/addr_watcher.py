#!/usr/bin/python3
"""BTC watched-address transfer watcher (> THRESHOLD_BTC).  Stdlib only.

Polls mempool.space (primary) / blockstream.info (fallback) for the addresses in
addresses.json, computes the net BTC change per new tx for each watched address,
and POSTs ONE signed webhook per batch when |net| > threshold.
Never logs or prints the webhook secret or signature.

  addr_watcher.py                       daemon (normally started by watchdog.sh)
  addr_watcher.py --self-test           offline logic tests, no HTTP
  addr_watcher.py --dry-run-once        one sweep, print payload instead of posting
  addr_watcher.py --replay ADDR [-n N]  analyse the latest N txs of a listed address,
                                        print the payload that WOULD be posted (no post, no state change)
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import logging
import os
import signal
import sys
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Optional
from zoneinfo import ZoneInfo


# --- GitHub Actions adaptation: paths / secrets come from the environment ---
SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("BTC_DATA_DIR", str(SCRIPT_DIR.parent / "data")))      # committed config (addresses, labels)
STATE_DIR = Path(os.environ.get("BTC_STATE_DIR", str(SCRIPT_DIR.parent / "state")))   # persisted between runs (state branch)
LOG_DIR = Path(os.environ.get("BTC_LOG_DIR", str(SCRIPT_DIR.parent / "logs")))        # ephemeral
for _d in (STATE_DIR, LOG_DIR):
    _d.mkdir(parents=True, exist_ok=True)
DRY_RUN = os.environ.get("DRY_RUN", "") == "1"   # never POST webhooks, never wake anyone


def webhook_url(env_name: str) -> str:
    url = os.environ.get(env_name, "").strip()
    if not url:
        raise RuntimeError(f"{env_name} is not set")
    return url


def env_secret() -> bytes:
    raw = os.environ.get("WEBHOOK_SECRET", "").strip().encode("ascii")
    if len(raw) != 64 or any(c not in b"0123456789abcdefABCDEF" for c in raw):
        raise RuntimeError("WEBHOOK_SECRET missing or has unexpected format")
    return raw

ADDR_PATH = DATA_DIR / "addresses.json"
LABELS_EXTRA_PATH = DATA_DIR / "labels_extra.json"   # label-only (not polled): extra attributed addresses for counterparty matching
STATE_PATH = STATE_DIR / "addr_state.json"
LOG_PATH = LOG_DIR / "addr_watcher.log"
LOCK_PATH = LOG_DIR / "addr_watcher.lock"
PID_PATH = LOG_DIR / "addr_watcher.pid"
APIS = ("https://mempool.space/api", "https://blockstream.info/api")
SPOT_URL = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
USER_AGENT = "btc-addr-watcher/1.0 (+box; address-monitor)"
TZ = ZoneInfo("America/Edmonton")

THRESHOLD_BTC = float(os.environ.get("ADDR_WATCH_THRESHOLD_BTC", "100"))
SWEEP_SEC = int(os.environ.get("ADDR_WATCH_SWEEP_SEC", "300"))   # one full pass over all addresses
MIN_SPACING = 1.0            # never faster than 1 request/sec
MIN_POST_GAP = 900           # seconds between webhook posts; extra hits wait and batch (max ~96 posts/day)
ALERT_MEMPOOL = os.environ.get("ADDR_WATCH_MEMPOOL", "0") == "1"
# exchange<->exchange reshuffles inside one entity are logged but not posted (noise);
# set ADDR_WATCH_ALERT_INTERNAL=1 to post them too. Non-exchange internal moves always post.
ALERT_INTERNAL_EXCHANGE = os.environ.get("ADDR_WATCH_ALERT_INTERNAL", "0") == "1"
# optional higher bar for exchange wallets only (default: same 100 BTC)
EXCHANGE_MIN_BTC = float(os.environ.get("ADDR_WATCH_EXCHANGE_MIN_BTC", str(THRESHOLD_BTC)))
SEEN_MAX = 200
PAGES_MAX = 4                # extra /txs/chain pages if a busy address had >25 new txs
TOP_COUNTERPARTIES = 5
HTTP_TIMEOUT = 20
POST_BACKOFF = (1, 2, 4, 8)
BACKOFF_429 = 90
LOG_MAX_BYTES = 1_000_000
LOG_BACKUPS = 3
PENDING_MAX = 200

log = logging.getLogger("btc-addr-watcher")


# ------------------------------------------------------------------ utils
def setup_logging() -> None:
    log.setLevel(logging.INFO)
    log.handlers.clear()

    class EdmontonFormatter(logging.Formatter):
        def formatTime(self, record, datefmt=None):
            return datetime.fromtimestamp(record.created, TZ).isoformat(timespec="seconds")

    fmt = EdmontonFormatter("%(asctime)s %(levelname)s %(message)s")
    fh = RotatingFileHandler(LOG_PATH, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUPS, encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    log.addHandler(fh)
    log.addHandler(sh)
    log.propagate = False


def utc_iso(ts: Optional[int | float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_secret() -> bytes:
    return env_secret()


def sign_body(secret: bytes, body: bytes, t: int) -> str:
    mac = hmac.new(secret, f"{t}.".encode("ascii") + body, hashlib.sha256)
    return f"t={t},v1={mac.hexdigest()}"


def atomic_write_json(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def encode_payload(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def entity_group(name: str) -> str:
    """'US Government (Bitfinex ...)' / 'Binance Pool' / 'Mt. Gox (trustee)' -> shared group key."""
    base = name.split(" (")[0].split(" / ")[0].strip()
    if base == "Binance Pool":
        base = "Binance"
    return base


# ------------------------------------------------------------------ HTTP
class RateLimited(Exception):
    pass


_api_cooldown: dict[str, float] = {}


def http_get(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def api_get(path: str) -> Any:
    """GET path from mempool.space, falling back to blockstream.info."""
    last: Optional[BaseException] = None
    for base in APIS:
        if _api_cooldown.get(base, 0) > time.time():
            continue
        try:
            return http_get(base + path)
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 429:
                ra = e.headers.get("Retry-After") if e.headers else None
                wait = min(600, int(ra)) if ra and ra.isdigit() else BACKOFF_429
                _api_cooldown[base] = time.time() + wait
                log.warning("%s rate-limited (429); cooling down %ss", base, wait)
            elif e.code >= 500:
                _api_cooldown[base] = time.time() + 30
                log.warning("%s HTTP %s", base, e.code)
            else:
                log.warning("%s HTTP %s on %s", base, e.code, path.split("/")[1] if "/" in path else path)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            last = e
            _api_cooldown[base] = time.time() + 15
            log.warning("%s error %s", base, type(e).__name__)
    raise RuntimeError(f"all APIs failed for {path[:40]}: {type(last).__name__ if last else 'cooldown'}")


def fetch_spot() -> Optional[float]:
    try:
        return float(http_get(SPOT_URL)["data"]["amount"])
    except Exception as e:
        log.warning("spot price fetch failed: %s", type(e).__name__)
        return None


# ------------------------------------------------------------------ tx analysis
def load_addresses() -> list[dict[str, Any]]:
    data = json.loads(ADDR_PATH.read_text(encoding="utf-8"))
    seen, out = set(), []
    for row in data:
        a = row["address"]
        if a in seen:
            continue
        seen.add(a)
        out.append(row)
    return out


def load_index(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """address -> {entity, category}: extra label-only addresses first, polled rows override."""
    idx: dict[str, dict[str, Any]] = {}
    try:
        for a, m in json.loads(LABELS_EXTRA_PATH.read_text(encoding="utf-8")).items():
            idx[a] = {"entity": m["entity"], "category": m["category"]}
    except (OSError, ValueError):
        pass
    for r in rows:
        idx[r["address"]] = r
    return idx


def analyse_tx(tx: dict[str, Any], addr: str) -> dict[str, Any]:
    """Net satoshi change for addr plus counterparties. Pure function (unit-tested)."""
    recv = 0
    sent = 0
    outs: dict[str, int] = {}
    ins: dict[str, int] = {}
    for vin in tx.get("vin", []):
        po = vin.get("prevout") or {}
        a = po.get("scriptpubkey_address")
        v = int(po.get("value") or 0)
        if a == addr:
            sent += v
        elif a:
            ins[a] = ins.get(a, 0) + v
    for vout in tx.get("vout", []):
        a = vout.get("scriptpubkey_address")
        v = int(vout.get("value") or 0)
        if a == addr:
            recv += v
        elif a:
            outs[a] = outs.get(a, 0) + v
    net = recv - sent
    direction = "in" if net > 0 else "out"
    cp = ins if net > 0 else outs
    top = sorted(cp.items(), key=lambda kv: -kv[1])
    return {"net_sat": net, "direction": direction, "counterparties": top, "cp_total": sum(cp.values())}


def build_transfer(row, tx, info, price, addr_index) -> dict[str, Any]:
    btc = abs(info["net_sat"]) / 1e8
    group = entity_group(row["entity"])
    cps = []
    same_value = 0
    for a, v in info["counterparties"]:
        meta = addr_index.get(a)
        if meta and entity_group(meta["entity"]) == group:
            same_value += v
        if len(cps) < TOP_COUNTERPARTIES:
            cps.append({
                "address": a,
                "btc": round(v / 1e8, 8),
                "entity": meta["entity"] if meta else None,
                "category": meta["category"] if meta else None,
            })
    cp_total = info["cp_total"]
    internal = bool(cp_total) and same_value >= 0.99 * cp_total
    cp_entities = sorted({
        addr_index[a]["entity"] for a, _ in info["counterparties"] if a in addr_index
    })
    st = tx.get("status", {})
    return {
        "entity": row["entity"],
        "category": row["category"],
        "confidence": row["confidence"],
        "address": row["address"],
        "direction": info["direction"],
        "btc": round(btc, 8),
        "approx_usd": round(btc * price) if price else None,
        "txid": tx["txid"],
        "tx_url": f"https://mempool.space/tx/{tx['txid']}",
        "block_time_utc": utc_iso(st.get("block_time")),
        "block_height": st.get("block_height"),
        "confirmed": bool(st.get("confirmed")),
        "counterparties": cps,
        "counterparty_entities": cp_entities,
        "internal": internal,
        "source_url": row.get("source_url"),
        "note": row.get("note"),
    }


def suppress_internal(t: dict[str, Any]) -> bool:
    return bool(t["internal"]) and t["category"] == "exchange" and not ALERT_INTERNAL_EXCHANGE


def build_payload(transfers: list[dict[str, Any]], price: Optional[float]) -> dict[str, Any]:
    transfers = sorted(transfers, key=lambda t: -t["btc"])
    return {
        "event_type": "btc_address_transfer",
        "generated_at_utc": utc_iso(time.time()),
        "threshold_btc": THRESHOLD_BTC,
        "btc_usd": price,
        "transfer_count": len(transfers),
        "transfers": transfers,
    }


# ------------------------------------------------------------------ fetching
def fetch_stats(addr: str) -> dict[str, Any]:
    return api_get(f"/address/{addr}")


def stats_sig(d: dict[str, Any]) -> list[int]:
    c, m = d["chain_stats"], d["mempool_stats"]
    return [c["tx_count"], m["tx_count"],
            c["funded_txo_sum"] + c["spent_txo_sum"],
            m["funded_txo_sum"] + m["spent_txo_sum"]]


def fetch_txs(addr: str, stop_ids: set[str]) -> list[dict[str, Any]]:
    """Latest page (mempool + 25 confirmed); page further back only if all of it is unseen."""
    txs = api_get(f"/address/{addr}/txs")
    out = list(txs)
    pages = 0
    while pages < PAGES_MAX:
        conf = [t for t in out if t.get("status", {}).get("confirmed")]
        if len(conf) < 25 or not stop_ids or any(t["txid"] in stop_ids for t in conf[-25:]):
            break
        last = conf[-1]["txid"]
        nxt = api_get(f"/address/{addr}/txs/chain/{last}")
        if not nxt:
            break
        out.extend(nxt)
        pages += 1
        time.sleep(MIN_SPACING)
    return out


# ------------------------------------------------------------------ state
def load_state() -> dict[str, Any]:
    default: dict[str, Any] = {"addrs": {}, "pending": [], "last_post_ts": 0, "sweeps": 0}
    if not STATE_PATH.exists():
        return default
    try:
        d = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        for k, v in default.items():
            d.setdefault(k, v)
        return d
    except (OSError, json.JSONDecodeError):
        log.warning("addr_state.json unreadable; starting fresh (will re-baseline silently)")
        return default


def trim_seen(seen: dict[str, Any]) -> None:
    if len(seen) > SEEN_MAX:
        for k in list(seen)[: len(seen) - SEEN_MAX]:
            del seen[k]


# ------------------------------------------------------------------ core
def process_address(row, state, addr_index, dry: bool) -> list[dict[str, Any]]:
    """Returns new transfers (>threshold) found for this address; updates state['addrs']."""
    addr = row["address"]
    st = state["addrs"].get(addr)
    stats = fetch_stats(addr)
    sig = stats_sig(stats)
    if st is not None and st.get("sig") == sig:
        st["last_ok"] = int(time.time())
        return []
    time.sleep(MIN_SPACING)
    baseline = st is None
    seen: dict[str, Any] = {} if baseline else st["seen"]
    txs = fetch_txs(addr, set() if baseline else set(seen))
    hits: list[dict[str, Any]] = []
    for tx in txs:
        txid = tx["txid"]
        confirmed = bool(tx.get("status", {}).get("confirmed"))
        prev = seen.get(txid)
        if baseline:
            # silent baseline: remember confirmed + mempool txs as already seen/alerted
            seen[txid] = {"c": confirmed, "a": True}
            continue
        if prev is not None:
            if confirmed and not prev["c"]:
                prev["c"] = True      # confirmation of an already-seen tx: never re-alert if it was alerted
            continue
        if not confirmed and not ALERT_MEMPOOL:
            continue                  # wait until it confirms; not marked seen
        info = analyse_tx(tx, addr)
        if abs(info["net_sat"]) / 1e8 > THRESHOLD_BTC:
            hits.append((tx, info))
            seen[txid] = {"c": confirmed, "a": True}
        else:
            seen[txid] = {"c": confirmed, "a": False}
    trim_seen(seen)
    state["addrs"][addr] = {"sig": sig, "seen": seen, "last_ok": int(time.time()),
                            "baselined_at": (st or {}).get("baselined_at", int(time.time()))}
    if baseline:
        log.info("baselined %s (%s): %d txs recorded, no alerts", addr[:12], row["entity"], len(seen))
        return []
    out = []
    if hits:
        price = None  # price filled in by caller (single fetch per batch)
        for tx, info in hits:
            out.append((row, tx, info))
    return out


def maybe_post(state, pending_ready: list[dict[str, Any]], dry: bool, force: bool = False) -> None:
    now = time.time()
    if not pending_ready:
        return
    if not dry and not force and now - state.get("last_post_ts", 0) < MIN_POST_GAP:
        log.info("%d pending transfer(s) held for batching (last post %ds ago)",
                 len(pending_ready), int(now - state.get("last_post_ts", 0)))
        return
    price = fetch_spot()
    for t in pending_ready:
        t["approx_usd"] = round(t["btc"] * price) if price else None
    payload = build_payload(pending_ready, price)
    body = encode_payload(payload)
    if dry:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    status = post_webhook(body)
    log.info("webhook posted: %d transfer(s), HTTP %s", len(pending_ready), status)
    state["pending"] = []
    state["last_post_ts"] = int(time.time())


def post_webhook(body: bytes) -> int:
    if DRY_RUN:
        log.info("DRY_RUN: would POST %d bytes to address webhook", len(body))
        print(body.decode()[:2000])
        return 200
    WEBHOOK_URL = webhook_url("WEBHOOK_URL_ADDR")
    secret = load_secret()
    t = int(time.time())
    signature = sign_body(secret, body, t)     # never logged
    last_err: Optional[BaseException] = None
    for attempt, delay in enumerate((0,) + POST_BACKOFF):
        if delay:
            time.sleep(delay)
        try:
            req = urllib.request.Request(
                WEBHOOK_URL, data=body, method="POST",
                headers={"Content-Type": "application/json", "X-Signature": signature,
                         "User-Agent": USER_AGENT},
            )
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                resp.read()
                return int(resp.getcode())
        except urllib.error.HTTPError as e:
            try:
                e.read()
            except Exception:
                pass
            if e.code >= 500 or e.code == 429:
                last_err = e
                log.warning("webhook HTTP %s on attempt %s; will retry", e.code, attempt + 1)
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            log.warning("webhook network error attempt %s: %s", attempt + 1, type(e).__name__)
    raise last_err or RuntimeError("webhook post failed")


def sweep(state, rows, addr_index, stopping, dry: bool = False) -> None:
    n = len(rows)
    spacing = max(MIN_SPACING, SWEEP_SEC / max(1, n))
    new_transfers: list[dict[str, Any]] = []
    errors = 0
    t0 = time.monotonic()
    for i, row in enumerate(rows):
        if stopping["flag"]:
            break
        started = time.monotonic()
        try:
            found = process_address(row, state, addr_index, dry)
            for r, tx, info in found:
                t = build_transfer(r, tx, info, None, addr_index)
                if t["category"] == "exchange" and t["btc"] <= EXCHANGE_MIN_BTC:
                    continue
                if suppress_internal(t):
                    log.info("internal exchange move not posted: %s %s %.2f BTC %s",
                             t["entity"], t["direction"], t["btc"], t["txid"][:16])
                    continue
                log.info("HIT %s %s %.2f BTC addr=%s tx=%s confirmed=%s internal=%s",
                         t["entity"], t["direction"], t["btc"], t["address"][:12], t["txid"][:16],
                         t["confirmed"], t["internal"])
                new_transfers.append(t)
        except Exception as e:
            errors += 1
            log.warning("address %s (%s) failed: %s", row["address"][:12], row["entity"], e)
        # sleep to stagger requests across the sweep window
        rest = spacing - (time.monotonic() - started)
        deadline = time.monotonic() + max(0.0, rest)
        while not stopping["flag"] and time.monotonic() < deadline:
            time.sleep(min(1.0, deadline - time.monotonic()))
        if not dry and (i % 20 == 19):
            atomic_write_json(STATE_PATH, state)
    pending = state["pending"] + new_transfers
    state["pending"] = pending[-PENDING_MAX:]
    state["sweeps"] = state.get("sweeps", 0) + 1
    if not dry:
        atomic_write_json(STATE_PATH, state)
    try:
        maybe_post(state, state["pending"], dry)
    except Exception:
        log.exception("webhook post failed; %d transfer(s) kept pending", len(state["pending"]))
    if not dry:
        atomic_write_json(STATE_PATH, state)
    log.info("sweep done: %d addrs, %d errors, %d new hit(s), %d pending, %.0fs",
             n, errors, len(new_transfers), len(state["pending"]), time.monotonic() - t0)


def sweep_once(state, rows, addr_index) -> None:
    """GitHub Actions mode: one pass over all addresses with a small worker pool.
    Oldest-checked addresses go first and a wall-clock budget bounds the run; anything
    not reached (or failed / rate limited) is simply retried by the next run because its
    stats signature in state is unchanged."""
    import concurrent.futures as cf
    import random
    workers = int(os.environ.get("ADDR_WORKERS", "4"))
    budget = float(os.environ.get("ADDR_BUDGET_SEC", "200"))
    t0 = time.monotonic()
    rows = sorted(rows, key=lambda r: (state["addrs"].get(r["address"]) or {}).get("last_ok", 0))
    new_transfers: list = []
    stats = {"ok": 0, "errors": 0, "skipped": 0}
    lock = __import__("threading").Lock()

    def work(row):
        if time.monotonic() - t0 > budget:
            with lock:
                stats["skipped"] += 1
            return
        started = time.monotonic()
        try:
            found = process_address(row, state, addr_index, DRY_RUN)
            out = []
            for r, tx, info in found:
                t = build_transfer(r, tx, info, None, addr_index)
                if t["category"] == "exchange" and t["btc"] <= EXCHANGE_MIN_BTC:
                    continue
                if suppress_internal(t):
                    log.info("internal exchange move not posted: %s %s %.2f BTC %s",
                             t["entity"], t["direction"], t["btc"], t["txid"][:16])
                    continue
                log.info("HIT %s %s %.2f BTC addr=%s tx=%s confirmed=%s internal=%s",
                         t["entity"], t["direction"], t["btc"], t["address"][:12], t["txid"][:16],
                         t["confirmed"], t["internal"])
                out.append(t)
            with lock:
                stats["ok"] += 1
                new_transfers.extend(out)
        except Exception as e:
            with lock:
                stats["errors"] += 1
            log.warning("address %s (%s) failed: %s", row["address"][:12], row["entity"], e)
        rest = MIN_SPACING * 1.0 - (time.monotonic() - started)
        if rest > 0:
            time.sleep(rest + random.random() * 0.3)

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(work, rows))
    pending = state["pending"] + new_transfers
    state["pending"] = pending[-PENDING_MAX:]
    state["sweeps"] = state.get("sweeps", 0) + 1
    try:
        maybe_post(state, state["pending"], DRY_RUN)
    except Exception:
        log.exception("webhook post failed; %d transfer(s) kept pending", len(state["pending"]))
    state["last_run_ts"] = int(time.time())
    atomic_write_json(STATE_PATH, state)
    log.info("sweep_once done: %d addrs, ok=%d errors=%d skipped=%d, %d new hit(s), %d pending, %.0fs",
             len(rows), stats["ok"], stats["errors"], stats["skipped"], len(new_transfers),
             len(state["pending"]), time.monotonic() - t0)


def run_once() -> int:
    setup_logging()
    state = load_state()
    rows = load_addresses()
    addr_index = load_index(rows)
    log.info("addr_watcher --once: %d addresses, %d already in state", len(rows), len(state["addrs"]))
    sweep_once(state, rows, addr_index)
    return 0


# ------------------------------------------------------------------ daemon
class AlreadyRunning(Exception):
    pass


def acquire_lock() -> Any:
    fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise AlreadyRunning("addr_watcher already running")
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    os.fsync(fd)
    PID_PATH.write_text(f"{os.getpid()}\n", encoding="utf-8")
    return fd


def release_lock(fd: Any) -> None:
    try:
        if PID_PATH.exists() and int(PID_PATH.read_text().strip()) == os.getpid():
            PID_PATH.unlink()
    except (OSError, ValueError):
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    except OSError:
        pass


def run_daemon() -> int:
    setup_logging()
    try:
        fd = acquire_lock()
    except AlreadyRunning:
        log.info("another addr_watcher holds the lock; exiting")
        return 0
    stopping = {"flag": False}

    def handle_stop(signum, _f):
        log.info("received signal %s; shutting down", signum)
        stopping["flag"] = True

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)
    log.info("addr_watcher started pid=%s threshold=%s BTC sweep=%ss mempool_alerts=%s",
             os.getpid(), THRESHOLD_BTC, SWEEP_SEC, ALERT_MEMPOOL)
    state = load_state()
    try:
        while not stopping["flag"]:
            started = time.monotonic()
            try:
                rows = load_addresses()
                addr_index = load_index(rows)
                sweep(state, rows, addr_index, stopping)
            except Exception:
                log.exception("sweep failed")
            # sweep() paces itself; guard against a degenerate empty/instant sweep
            if time.monotonic() - started < 30:
                time.sleep(30)
    finally:
        release_lock(fd)
        log.info("addr_watcher stopped")
    return 0


# ------------------------------------------------------------------ dry-run tools
def replay(addr: str, n: int) -> int:
    rows = load_addresses()
    addr_index = load_index(rows)
    row = next((r for r in rows if r["address"] == addr), None)
    if not row:
        print("address not in addresses.json", file=sys.stderr)
        return 2
    txs = api_get(f"/address/{addr}/txs")[: max(1, n)]
    found = []
    print(f"# {row['entity']} {addr}: examined {len(txs)} latest txs (threshold {THRESHOLD_BTC} BTC)", file=sys.stderr)
    for tx in txs:
        info = analyse_tx(tx, addr)
        btc = info["net_sat"] / 1e8
        print(f"#  {tx['txid'][:16]} net={btc:+.4f} BTC confirmed={tx['status'].get('confirmed')}", file=sys.stderr)
        if abs(btc) > THRESHOLD_BTC:
            found.append(build_transfer(row, tx, info, None, addr_index))
    if not found:
        print("# no tx above threshold in this window", file=sys.stderr)
        return 1
    price = fetch_spot()
    for t in found:
        t["approx_usd"] = round(t["btc"] * price) if price else None
    print(json.dumps(build_payload(found, price), indent=2, ensure_ascii=False))
    print("# DRY RUN: nothing was posted", file=sys.stderr)
    return 0


def dry_run_once() -> int:
    """Real sweep logic against a throw-away in-memory state; never posts, never writes state."""
    rows = load_addresses()
    addr_index = load_index(rows)
    state = {"addrs": {}, "pending": [], "last_post_ts": 0, "sweeps": 0}
    global SWEEP_SEC
    SWEEP_SEC = 0
    sweep(state, rows[:5], addr_index, {"flag": False}, dry=True)
    return 0


def self_test() -> int:
    fails = []

    def check(name, cond):
        print(("ok   " if cond else "FAIL ") + name)
        if not cond:
            fails.append(name)

    A, B, C = "A_addr", "B_addr", "C_addr"
    tx_out = {"txid": "t1", "status": {"confirmed": True, "block_time": 1700000000, "block_height": 1},
              "vin": [{"prevout": {"scriptpubkey_address": A, "value": 50_000_000_000}}],
              "vout": [{"scriptpubkey_address": B, "value": 30_000_000_000},
                       {"scriptpubkey_address": C, "value": 19_999_000_000},
                       {"scriptpubkey_address": A, "value": 0}]}
    i = analyse_tx(tx_out, A)
    check("outflow net -500 BTC", i["net_sat"] == -50_000_000_000 + 0 and i["direction"] == "out")
    check("counterparties sorted by value", i["counterparties"][0][0] == B)
    tx_change = {"txid": "t2", "status": {"confirmed": True},
                 "vin": [{"prevout": {"scriptpubkey_address": A, "value": 50_000_000_000}}],
                 "vout": [{"scriptpubkey_address": B, "value": 10_000_000},
                          {"scriptpubkey_address": A, "value": 49_989_000_000}]}
    check("change output nets below threshold", abs(analyse_tx(tx_change, A)["net_sat"]) / 1e8 < THRESHOLD_BTC)
    tx_in = {"txid": "t3", "status": {"confirmed": True},
             "vin": [{"prevout": {"scriptpubkey_address": B, "value": 20_000_000_000}}],
             "vout": [{"scriptpubkey_address": A, "value": 19_999_000_000}]}
    i = analyse_tx(tx_in, A)
    check("inflow direction in, counterparty is input", i["direction"] == "in" and i["counterparties"][0][0] == B)
    idx = {A: {"entity": "Binance", "category": "exchange"}, B: {"entity": "Binance Pool", "category": "exchange"},
           C: {"entity": "Kraken", "category": "exchange"}}
    row = {"entity": "Binance", "category": "exchange", "confidence": "official", "address": A, "source_url": "u", "note": "n"}
    t = build_transfer(row, tx_out, analyse_tx(tx_out, A), 60000.0, idx)
    check("transfer fields", t["direction"] == "out" and t["btc"] == 500.0 and t["approx_usd"] == 30_000_000
          and t["block_time_utc"] == "2023-11-14T22:13:20Z" and t["confirmed"] is True)
    check("counterparty entity match + not internal (Kraken share)", t["counterparty_entities"] == ["Binance Pool", "Kraken"] and not t["internal"])
    tx_int = {"txid": "t4", "status": {"confirmed": True},
              "vin": [{"prevout": {"scriptpubkey_address": A, "value": 20_000_000_000}}],
              "vout": [{"scriptpubkey_address": B, "value": 19_999_000_000}]}
    t2 = build_transfer(row, tx_int, analyse_tx(tx_int, A), 60000.0, idx)
    check("internal (same entity group) detected + suppressed for exchange", t2["internal"] and suppress_internal(t2))
    row_g = dict(row, entity="US Government (X)", category="government")
    idx_g = {A: {"entity": "US Government (X)", "category": "government"}, B: {"entity": "US Government (Y)", "category": "government"}}
    t3 = build_transfer(row_g, tx_int, analyse_tx(tx_int, A), 60000.0, idx_g)
    check("internal government move NOT suppressed", t3["internal"] and not suppress_internal(t3))
    p = build_payload([t, t2], 60000.0)
    check("payload shape", p["event_type"] == "btc_address_transfer" and p["transfer_count"] == 2 and p["transfers"][0]["btc"] >= p["transfers"][1]["btc"])
    s = sign_body(b"k" * 64, b'{"a":1}', 1700000000)
    check("signature format t=...,v1=<64 hex>", s.startswith("t=1700000000,v1=") and len(s.split("v1=")[1]) == 64)
    check("sig matches HMAC(secret, 't.body')",
          s.split("v1=")[1] == hmac.new(b"k" * 64, b'1700000000.{"a":1}', hashlib.sha256).hexdigest())
    rows = load_addresses()
    check("addresses.json loads with required fields",
          len(rows) > 40 and all(k in rows[0] for k in ("entity", "category", "address", "source_url", "confidence", "note")))
    check("no duplicate addresses", len({r["address"] for r in rows}) == len(rows))
    print("FAILED: %s" % fails if fails else "ALL OK")
    return 1 if fails else 0


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] in {"-h", "--help"}:
        print(__doc__)
        return 0
    if len(argv) > 1 and argv[1] == "--self-test":
        return self_test()
    if len(argv) > 1 and argv[1] == "--once":
        return run_once()
    if len(argv) > 1 and argv[1] == "--replay":
        setup_logging()
        n = int(argv[argv.index("-n") + 1]) if "-n" in argv else 25
        return replay(argv[2], n)
    if len(argv) > 1 and argv[1] == "--dry-run-once":
        setup_logging()
        return dry_run_once()
    if len(argv) > 1:
        print(f"unknown argument: {argv[1]}", file=sys.stderr)
        return 2
    try:
        return run_daemon()
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
