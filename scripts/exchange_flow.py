#!/usr/bin/python3
"""CoinGlass aggregate BTC exchange-balance inflow watcher. Stdlib + optional
cryptography (OpenSSL fallback). No LLM.

Polls the same public JSON the CoinGlass Balance page uses, stores per-exchange
snapshots, and POSTs one signed webhook when a single exchange's net inflow
over ~1 hour is >= 3,000 BTC, or the total across exchanges is >= 5,000 BTC.
Outflows are logged, not posted. Never logs or prints the webhook secret or
CoinGlass transport keys.

  exchange_flow.py                  daemon (normally started by the watchdog)
  exchange_flow.py --self-test      offline logic tests, no HTTP
  exchange_flow.py --once           one poll, then exit (posts if triggered)
  exchange_flow.py --once --dry-run one poll, print payload instead of posting
"""
from __future__ import annotations

import base64
import fcntl
import gzip
import hashlib
import hmac
import json
import logging
import os
import signal
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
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

STATE_PATH = STATE_DIR / "exchange_flow_state.json"
LOG_PATH = LOG_DIR / "exchange_flow.log"
LOCK_PATH = LOG_DIR / "exchange_flow.lock"
PID_PATH = LOG_DIR / "exchange_flow.pid"

# Same webhook as the address-transfer watcher (BTC 知名地址大额转账提醒; env WEBHOOK_URL_ADDR).
# Payload is marked event_type=exchange_netflow so the routine can tell them apart.

# Public website API backing https://www.coinglass.com/Balance (no paid key).
# Official open-api-v4.coinglass.com/api/exchange/balance/list requires CG-API-KEY.
BALANCE_URL = (
    "https://capi.coinglass.com/api/exchange/chain/v3/balance/list?symbol=BTC"
)
SOURCE_PAGE = "https://www.coinglass.com/Balance"
SPOT_URL = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
TZ = ZoneInfo("America/Edmonton")

POLL_SEC = int(os.environ.get("EXCHANGE_FLOW_POLL_SEC", str(12 * 60)))
WINDOW_SEC = 60 * 60
BASELINE_MIN_AGE = 45 * 60
BASELINE_MAX_AGE = 90 * 60  # if no snapshot in this window, reseed (no 1h delta)
EXCHANGE_INFLOW_BTC = float(os.environ.get("EXCHANGE_FLOW_EXCHANGE_BTC", "3000"))
TOTAL_INFLOW_BTC = float(os.environ.get("EXCHANGE_FLOW_TOTAL_BTC", "5000"))
DEBOUNCE_SEC = 3 * 60 * 60
EXCHANGE_BUMP_BTC = EXCHANGE_INFLOW_BTC
TOTAL_BUMP_BTC = TOTAL_INFLOW_BTC
SNAPSHOT_KEEP_SEC = 12 * 60 * 60
HTTP_TIMEOUT = 20
POST_BACKOFF = (1, 2, 4, 8)
BACKOFF_429 = 90
LOG_MAX_BYTES = 1_000_000
LOG_BACKUPS = 3
TOTAL_KEY = "__total__"
CUSTODY_NOTE = (
    "Large single-exchange swings (especially Coinbase / Coinbase Pro) may be "
    "custody reshuffles rather than spot selling or buying. This alert covers "
    "net inflows only."
)

log = logging.getLogger("btc-exchange-flow")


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


def r2(x: float) -> float:
    return round(float(x), 2)


# ------------------------------------------------------------------ AES (website transport encoding)
def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("empty ciphertext")
    n = data[-1]
    if not (1 <= n <= 16 and len(data) >= n and data.endswith(bytes([n]) * n)):
        raise ValueError("invalid pkcs7 padding")
    return data[:-n]


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    if not data or len(data) % 16 != 0:
        raise ValueError("ciphertext is not AES-block aligned")
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return dec.update(data) + dec.finalize()
    except ImportError:
        proc = subprocess.run(
            ["openssl", "enc", "-aes-128-ecb", "-d", "-K", key.hex(), "-nopad"],
            input=data, capture_output=True, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError("openssl AES decrypt failed")
        return proc.stdout


def _seed_for_v(v: str, url: str, cache_ts: str, time_header: str) -> str:
    # v selects which public seed the Balance page uses to unwrap the transport key.
    if v == "0":
        return cache_ts
    if v == "1":
        return urllib.parse.urlparse(url).path
    if v == "2":
        return time_header
    # Legacy constants still present in the page bundle; current responses use v=1.
    legacy = {"55": "170b070da9654622", "66": "d6537d845a964081", "77": "863f08689c97435b"}
    if v in legacy:
        return legacy[v]
    raise RuntimeError(f"unsupported CoinGlass transport version v={v!r}")


def unwrap_coinglass(body: dict[str, Any], headers: dict[str, str], url: str, cache_ts: str) -> Any:
    """Return the decoded `data` field. Accepts plain JSON or the page transport wrap."""
    data = body.get("data")
    if isinstance(data, (list, dict)):
        return data
    if body.get("code") not in (0, "0") and body.get("success") is not True:
        raise RuntimeError(f"CoinGlass error code={body.get('code')!r} msg={body.get('msg')!r}")
    if not isinstance(data, str) or not data:
        raise RuntimeError("CoinGlass returned no data (need encryption headers?)")
    v = str(headers.get("v") or "")
    user = headers.get("user") or ""
    if not v or not user:
        raise RuntimeError("encrypted CoinGlass body without v/user headers")
    seed = _seed_for_v(v, url, cache_ts, headers.get("time") or "")
    key0 = base64.b64encode(seed.encode("utf-8"))[:16]
    inner_key = gzip.decompress(pkcs7_unpad(aes_ecb_decrypt(key0, base64.b64decode(user))))
    if len(inner_key) != 16:
        raise RuntimeError("unexpected inner key length")
    plain = gzip.decompress(pkcs7_unpad(aes_ecb_decrypt(inner_key, base64.b64decode(data))))
    return json.loads(plain)


# ------------------------------------------------------------------ HTTP
def http_get(url: str, headers: dict[str, str]) -> tuple[bytes, dict[str, str], int]:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        raw = resp.read()
        rh = {k.lower(): v for k, v in resp.headers.items()}
        return raw, rh, int(resp.getcode())


def fetch_spot() -> Optional[float]:
    try:
        raw, _, _ = http_get(SPOT_URL, {"User-Agent": "btc-exchange-flow/1.0 (+box)", "Accept": "application/json"})
        return float(json.loads(raw)["data"]["amount"])
    except (urllib.error.URLError, TimeoutError, OSError, KeyError, ValueError, TypeError) as e:
        log.warning("spot price fetch failed: %s", type(e).__name__)
        return None


def fetch_balances() -> list[dict[str, Any]]:
    cache_ts = str(int(time.time() * 1000))
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "encryption": "true",
        "language": "en",
        "cache-ts-v2": cache_ts,
        "Origin": "https://www.coinglass.com",
        "Referer": SOURCE_PAGE,
    }
    raw, rh, status = http_get(BALANCE_URL, headers)
    if status != 200:
        raise RuntimeError(f"CoinGlass HTTP {status}")
    body = json.loads(raw)
    data = unwrap_coinglass(body, rh, BALANCE_URL, cache_ts)
    if isinstance(data, dict):
        data = data.get("data") or data.get("list") or data.get("balances") or data
    if not isinstance(data, list):
        raise RuntimeError(f"unexpected CoinGlass payload type {type(data).__name__}")
    return data


def parse_rows(rows: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for row in rows:
        name = (row.get("exchangeName") or row.get("exchange_name") or row.get("exchange") or "").strip()
        if not name:
            continue  # skip the synthetic Total row if present
        bal = row.get("balance", row.get("total_balance"))
        if bal is None:
            continue
        ch = row.get("balanceChange", row.get("balance_change_1d", 0.0)) or 0.0
        chp = row.get("balanceChangePercent", row.get("balance_change_percent_1d", 0.0)) or 0.0
        out[name] = {
            "balance": float(bal),
            "change_24h": float(ch),
            "change_24h_pct": float(chp),
        }
    if not out:
        raise RuntimeError("CoinGlass list had no named exchanges")
    return out


# ------------------------------------------------------------------ state / 1h deltas
def load_state() -> dict[str, Any]:
    default: dict[str, Any] = {"snapshots": [], "alerts": {}, "polls": 0, "last_ok_ts": 0}
    if not STATE_PATH.exists():
        return default
    try:
        d = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        for k, v in default.items():
            d.setdefault(k, v)
        return d
    except (OSError, json.JSONDecodeError):
        log.warning("exchange_flow_state.json unreadable; starting fresh (will reseed)")
        return default


def trim_snapshots(state: dict[str, Any], now: float) -> None:
    keep_after = now - SNAPSHOT_KEEP_SEC
    state["snapshots"] = [s for s in state["snapshots"] if s.get("ts", 0) >= keep_after]


def find_baseline(snapshots: list[dict[str, Any]], now: float) -> Optional[dict[str, Any]]:
    """Snapshot closest to 1h ago, but only if it falls in [now-90m, now-45m]."""
    lo, hi, target = now - BASELINE_MAX_AGE, now - BASELINE_MIN_AGE, now - WINDOW_SEC
    window = [s for s in snapshots if lo <= float(s.get("ts", 0)) <= hi]
    if not window:
        return None
    return min(window, key=lambda s: abs(float(s["ts"]) - target))


def compute_changes(
    current: dict[str, dict[str, float]],
    baseline: dict[str, dict[str, float]],
) -> tuple[dict[str, float], float, float]:
    """Per-exchange 1h change and total, using only names present in both snapshots."""
    changes: dict[str, float] = {}
    total = 0.0
    total_bal = 0.0
    for name, cur in current.items():
        total_bal += cur["balance"]
        prev = baseline.get(name)
        if not prev:
            continue
        delta = cur["balance"] - prev["balance"]
        changes[name] = delta
        total += delta
    return changes, total, total_bal


def debounce_ok(last: Optional[dict[str, Any]], change: float, now: float, threshold: float, bump: float) -> bool:
    if change < threshold:
        return False
    if not last:
        return True
    if now - float(last.get("ts", 0)) >= DEBOUNCE_SEC:
        return True
    if change >= float(last.get("change_1h", 0.0)) + bump:
        return True
    return False


def build_payload(
    triggers: list[dict[str, Any]],
    total_change: float,
    total_balance: float,
    total_triggered: bool,
    price: Optional[float],
    now: float,
    baseline_ts: float,
    contributors: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "event_type": "exchange_netflow",
        "generated_at_utc": utc_iso(now),
        "observed_at_utc": utc_iso(now),
        "baseline_at_utc": utc_iso(baseline_ts),
        "window_min": int(WINDOW_SEC / 60),
        "source": "coinglass",
        "source_url": SOURCE_PAGE,
        "threshold_exchange_btc": EXCHANGE_INFLOW_BTC,
        "threshold_total_btc": TOTAL_INFLOW_BTC,
        "btc_usd": price,
        "triggers": triggers,
        "contributors": contributors,
        "total_change_1h_btc": r2(total_change),
        "total_balance_btc": r2(total_balance),
        "total_triggered": total_triggered,
        "note": CUSTODY_NOTE,
    }


def row_payload(name: str, change: float, cur: dict[str, float]) -> dict[str, Any]:
    return {
        "exchange": name,
        "change_1h_btc": r2(change),
        "balance_btc": r2(cur["balance"]),
        "change_24h_btc": r2(cur["change_24h"]),
        "change_24h_pct": r2(cur["change_24h_pct"]),
    }


def evaluate(
    current: dict[str, dict[str, float]],
    changes: dict[str, float],
    total_change: float,
    total_balance: float,
    state: dict[str, Any],
    now: float,
) -> tuple[list[dict[str, Any]], bool, list[dict[str, Any]]]:
    alerts: dict[str, Any] = state.setdefault("alerts", {})
    triggers: list[dict[str, Any]] = []
    for name, change in sorted(changes.items(), key=lambda kv: -kv[1]):
        if change < 0:
            log.info(
                "outflow %s %s BTC in ~1h (balance=%s, 24h=%s)",
                name, r2(change), r2(current[name]["balance"]), r2(current[name]["change_24h"]),
            )
            continue
        if debounce_ok(alerts.get(name), change, now, EXCHANGE_INFLOW_BTC, EXCHANGE_BUMP_BTC):
            triggers.append(row_payload(name, change, current[name]))
    total_triggered = debounce_ok(
        alerts.get(TOTAL_KEY), total_change, now, TOTAL_INFLOW_BTC, TOTAL_BUMP_BTC,
    )
    # Top positive contributors, for context when only the total threshold fires.
    contributors = [
        row_payload(name, ch, current[name])
        for name, ch in sorted(changes.items(), key=lambda kv: -kv[1])
        if ch > 0
    ][:8]
    return triggers, total_triggered, contributors


# ------------------------------------------------------------------ post
def post_webhook(body: bytes) -> int:
    if DRY_RUN:
        log.info("DRY_RUN: would POST %d bytes to exchange_netflow webhook", len(body))
        return 200
    WEBHOOK_URL = webhook_url("WEBHOOK_URL_ADDR")
    secret = load_secret()
    t = int(time.time())
    signature = sign_body(secret, body, t)  # never logged
    last_err: Optional[BaseException] = None
    for attempt, delay in enumerate((0,) + POST_BACKOFF):
        if delay:
            time.sleep(delay)
        try:
            req = urllib.request.Request(
                WEBHOOK_URL, data=body, method="POST",
                headers={"Content-Type": "application/json", "X-Signature": signature,
                         "User-Agent": "btc-exchange-flow/1.0 (+box)"},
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


def maybe_post(
    state: dict[str, Any],
    payload: dict[str, Any],
    triggers: list[dict[str, Any]],
    total_triggered: bool,
    total_change: float,
    now: float,
    dry: bool,
) -> None:
    if not triggers and not total_triggered:
        return
    body = encode_payload(payload)
    if dry:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        log.info("DRY-RUN would post %d exchange trigger(s) total_triggered=%s total_1h=%s",
                 len(triggers), total_triggered, payload["total_change_1h_btc"])
        return
    status = post_webhook(body)
    log.info("webhook posted HTTP %s exchange_triggers=%s total_triggered=%s total_1h=%s",
             status, [t["exchange"] for t in triggers], total_triggered, payload["total_change_1h_btc"])
    alerts = state.setdefault("alerts", {})
    for t in triggers:
        alerts[t["exchange"]] = {"ts": int(now), "change_1h": t["change_1h_btc"]}
    if total_triggered:
        alerts[TOTAL_KEY] = {"ts": int(now), "change_1h": r2(total_change)}


# ------------------------------------------------------------------ poll
def poll_once(state: dict[str, Any], dry: bool = False) -> dict[str, Any]:
    now = time.time()
    rows = fetch_balances()
    current = parse_rows(rows)
    snap = {"ts": int(now), "balances": current}
    baseline = find_baseline(state["snapshots"], now)
    state["snapshots"].append(snap)
    trim_snapshots(state, now)
    state["polls"] = int(state.get("polls", 0)) + 1
    state["last_ok_ts"] = int(now)

    names = sorted(current, key=lambda n: -current[n]["balance"])
    total_bal = sum(v["balance"] for v in current.values())
    summary = " ".join(f"{n}={r2(current[n]['balance'])} (24h {r2(current[n]['change_24h']):+})" for n in names[:6])

    if baseline is None:
        reason = "no 45–90m baseline (reseed / warming up)"
        log.info("poll ok exchanges=%d total=%s %s; %s. top: %s",
                 len(current), r2(total_bal), reason, utc_iso(now), summary)
        return {"seeded": True, "balances": current, "total_balance": total_bal, "payload": None}

    age_min = (now - float(baseline["ts"])) / 60.0
    changes, total_change, _tb = compute_changes(current, baseline["balances"])
    triggers, total_triggered, contributors = evaluate(current, changes, total_change, total_bal, state, now)
    price = fetch_spot() if (triggers or total_triggered) else None
    payload = None
    if triggers or total_triggered:
        payload = build_payload(
            triggers, total_change, total_bal, total_triggered, price, now,
            float(baseline["ts"]), contributors,
        )
        maybe_post(state, payload, triggers, total_triggered, total_change, now, dry)
    log.info(
        "poll ok exchanges=%d total=%s 1h=%s (baseline %.0fm ago) triggers=%s total_triggered=%s. top: %s",
        len(current), r2(total_bal), r2(total_change), age_min,
        [t["exchange"] for t in triggers], total_triggered, summary,
    )
    return {
        "seeded": False,
        "balances": current,
        "total_balance": total_bal,
        "total_change_1h": total_change,
        "baseline_age_min": age_min,
        "payload": payload,
        "triggers": triggers,
        "total_triggered": total_triggered,
    }


# ------------------------------------------------------------------ daemon
class AlreadyRunning(Exception):
    pass


def acquire_lock() -> Any:
    fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise AlreadyRunning("exchange_flow already running")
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


def sleep_interruptible(seconds: float, stopping: dict[str, bool]) -> None:
    deadline = time.monotonic() + max(0.0, seconds)
    while not stopping["flag"]:
        left = deadline - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(left, 1.0))


def run_loop(once: bool, dry: bool, take_lock: bool) -> int:
    setup_logging()
    fd = None
    if take_lock:
        try:
            fd = acquire_lock()
        except AlreadyRunning:
            log.info("another exchange_flow holds the lock; exiting")
            return 0
    stopping = {"flag": False}

    def handle_stop(signum, _f):
        log.info("received signal %s; shutting down", signum)
        stopping["flag"] = True

    if not once:
        signal.signal(signal.SIGTERM, handle_stop)
        signal.signal(signal.SIGINT, handle_stop)
    log.info(
        "exchange_flow started pid=%s poll=%ss exchange>=%s total>=%s debounce=%ss",
        os.getpid(), POLL_SEC, EXCHANGE_INFLOW_BTC, TOTAL_INFLOW_BTC, DEBOUNCE_SEC,
    )
    state = load_state()
    try:
        while not stopping["flag"]:
            started = time.monotonic()
            try:
                poll_once(state, dry=dry)
                atomic_write_json(STATE_PATH, state)
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    log.warning("poll HTTP %s; backing off %ss", e.code, BACKOFF_429)
                    if once:
                        return 1
                    sleep_interruptible(BACKOFF_429, stopping)
                    continue
                log.exception("poll failed")
            except Exception:
                log.exception("poll failed")
                if once:
                    return 1
            if once or stopping["flag"]:
                break
            sleep_interruptible(max(1.0, POLL_SEC - (time.monotonic() - started)), stopping)
    finally:
        if fd is not None:
            release_lock(fd)
        log.info("exchange_flow stopped")
    return 0


# ------------------------------------------------------------------ tests
def self_test() -> int:
    fails = 0

    def check(name: str, cond: bool) -> None:
        nonlocal fails
        if cond:
            print("ok  ", name)
        else:
            fails += 1
            print("FAIL", name)

    # AES + gzip fixture (matches the website transport wrap)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7

    def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
        padder = PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(padded) + enc.finalize()

    path = "/api/exchange/chain/v3/balance/list"
    inner = b"0123456789abcdef"
    user_plain = gzip.compress(inner)
    key0 = base64.b64encode(path.encode())[:16]
    user_tok = base64.b64encode(aes_ecb_encrypt(key0, user_plain)).decode()
    payload = [{"exchangeName": "Binance", "balance": 100.0, "balanceChange": 1.0, "balanceChangePercent": 1.0}]
    data_tok = base64.b64encode(aes_ecb_encrypt(inner, gzip.compress(json.dumps(payload).encode()))).decode()
    got = unwrap_coinglass(
        {"code": "0", "msg": "success", "data": data_tok, "success": True},
        {"v": "1", "user": user_tok},
        "https://capi.coinglass.com" + path + "?symbol=BTC",
        "0",
    )
    check("unwrap v=1 AES-ECB+gzip fixture", got == payload)
    check("plain JSON passthrough", unwrap_coinglass({"data": payload}, {}, "u", "0") == payload)

    rows = parse_rows(payload + [{"exchangeName": "", "balance": 999}, {"exchange_name": "Coinbase Pro", "total_balance": 50, "balance_change_1d": -2, "balance_change_percent_1d": -4}])
    check("parse skips empty name, maps official-style fields", set(rows) == {"Binance", "Coinbase Pro"} and rows["Coinbase Pro"]["balance"] == 50)

    now = 2_000_000.0
    # no baseline in window -> None
    snaps = [{"ts": now - 200 * 60, "balances": {}}]
    check("baseline rejected when older than 90m", find_baseline(snaps, now) is None)
    snaps = [{"ts": now - 20 * 60, "balances": {}}]
    check("baseline rejected when newer than 45m", find_baseline(snaps, now) is None)
    snaps = [
        {"ts": now - 50 * 60, "balances": {}},
        {"ts": now - 62 * 60, "balances": {}},
        {"ts": now - 80 * 60, "balances": {}},
    ]
    bl = find_baseline(snaps, now)
    check("baseline picks snapshot closest to 60m", bl is not None and bl["ts"] == now - 62 * 60)

    cur = {"Binance": {"balance": 8000, "change_24h": 100, "change_24h_pct": 1},
           "Coinbase Pro": {"balance": 20000, "change_24h": -500, "change_24h_pct": -2},
           "Kraken": {"balance": 1000, "change_24h": 10, "change_24h_pct": 1}}
    base = {"Binance": {"balance": 4000, "change_24h": 0, "change_24h_pct": 0},
            "Coinbase Pro": {"balance": 25000, "change_24h": 0, "change_24h_pct": 0},
            "NewEx": {"balance": 1, "change_24h": 0, "change_24h_pct": 0}}
    changes, total, tbal = compute_changes(cur, base)
    check("1h deltas skip names not in both snapshots", "NewEx" not in changes and "Kraken" not in changes)
    check("Binance +4000, Coinbase -5000, total -1000",
          changes["Binance"] == 4000 and changes["Coinbase Pro"] == -5000 and total == -1000 and tbal == 29000)

    st = {"alerts": {}}
    trig, tot_hit, _c = evaluate(cur, changes, total, tbal, st, now)
    check("inflow >=3000 triggers; outflow is not a trigger; total -1000 is not",
          [t["exchange"] for t in trig] == ["Binance"] and not tot_hit)

    st = {"alerts": {"Binance": {"ts": now - 60, "change_1h": 4000}}}
    trig, _, _ = evaluate(cur, changes, total, tbal, st, now)
    check("debounce blocks same exchange within 3h without +3000 bump", trig == [])
    st = {"alerts": {"Binance": {"ts": now - 60, "change_1h": 4000}}}
    bigger = dict(changes, Binance=7200)
    trig, _, _ = evaluate(cur, bigger, total, tbal, st, now)
    check("debounce allows +3000 further inflow inside 3h", len(trig) == 1 and trig[0]["change_1h_btc"] == 7200)
    st = {"alerts": {"Binance": {"ts": now - DEBOUNCE_SEC - 1, "change_1h": 4000}}}
    trig, _, _ = evaluate(cur, changes, total, tbal, st, now)
    check("debounce expires after 3h", len(trig) == 1)

    many = {f"E{i}": 600.0 for i in range(10)}  # 10 * 600 = 6000
    cur2 = {k: {"balance": 10000, "change_24h": 0, "change_24h_pct": 0} for k in many}
    st = {"alerts": {}}
    trig, tot_hit, contrib = evaluate(cur2, many, 6000.0, 100000.0, st, now)
    check("total >=5000 flags even with no single exchange >=3000", trig == [] and tot_hit and len(contrib) == 8)

    p = build_payload(trig, 6000, 100000, True, 42000.0, now, now - 3600, contrib)
    check("payload event_type is exchange_netflow", p["event_type"] == "exchange_netflow")
    check("payload has custody note and 24h fields on contributors",
          "custody" in p["note"].lower() and "change_24h_btc" in p["contributors"][0])
    s = sign_body(b"k" * 64, b'{"a":1}', 1700000000)
    check("signature format t=...,v1=<64 hex>", s.startswith("t=1700000000,v1=") and len(s.split("v1=")[1]) == 64)
    check("sig matches HMAC(secret, 't.body')",
          s.split("v1=")[1] == hmac.new(b"k" * 64, b'1700000000.{"a":1}', hashlib.sha256).hexdigest())
    check("debounce_ok total allows +5000 bump",
          debounce_ok({"ts": now - 10, "change_1h": 5000}, 10000, now, 5000, 5000) is True)
    check("debounce_ok total blocks short of +5000 bump",
          debounce_ok({"ts": now - 10, "change_1h": 5000}, 9999, now, 5000, 5000) is False)

    print("FAILED: %s" % fails if fails else "ALL OK")
    return 1 if fails else 0


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] in {"-h", "--help"}:
        print(__doc__)
        return 0
    if len(argv) > 1 and argv[1] == "--self-test":
        return self_test()
    once = "--once" in argv[1:]
    dry = "--dry-run" in argv[1:] or DRY_RUN
    unknown = [a for a in argv[1:] if a not in {"--once", "--dry-run"}]
    if unknown:
        print(f"unknown argument: {unknown[0]}", file=sys.stderr)
        return 2
    try:
        # --once/--dry-run still take the lock so they cannot race the daemon.
        return run_loop(once=once, dry=dry, take_lock=True)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
