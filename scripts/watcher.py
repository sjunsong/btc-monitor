#!/usr/bin/python3
"""BTC 5-minute 1% move watcher. Stdlib only. Never logs the webhook secret."""

from __future__ import annotations

import fcntl
import hmac
import hashlib
import json
import logging
import os
import signal
import sys
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime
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

STATE_PATH = STATE_DIR / "state.json"
LOG_PATH = LOG_DIR / "watcher.log"
LOCK_PATH = LOG_DIR / "watcher.lock"
PID_PATH = LOG_DIR / "watcher.pid"
CANDLES_URL = "https://api.exchange.coinbase.com/products/BTC-USD/candles"
SPOT_URL = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
USER_AGENT = "btc-watcher/1.0 (+box; price-monitor)"
TZ = ZoneInfo("America/Edmonton")

POLL_SEC = 60
WINDOW_CANDLES = 5
WINDOW_MINUTES = 5
THRESHOLD_PCT = 1.0
COOLDOWN_SEC = 30 * 60
SPOT_HISTORY_MAX = 12
LOG_MAX_BYTES = 1_000_000
LOG_BACKUPS = 3
HTTP_TIMEOUT = 15
POST_BACKOFF = (1, 2, 4, 8)

log = logging.getLogger("btc-watcher")


@dataclass
class Move:
    direction: str
    pct: float  # signed: >0 up, <0 down
    from_price: float
    to_price: float
    from_time: int
    to_time: int


def iso(ts: int | float) -> str:
    return datetime.fromtimestamp(ts, TZ).isoformat()


def setup_logging() -> None:
    log.setLevel(logging.INFO)
    log.handlers.clear()
    fmt = logging.Formatter(
        fmt="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    class EdmontonFormatter(logging.Formatter):
        def formatTime(self, record, datefmt=None):
            dt = datetime.fromtimestamp(record.created, TZ)
            if datefmt:
                return dt.strftime(datefmt) + dt.strftime("%z")
            return dt.isoformat(timespec="seconds")

    fmt = EdmontonFormatter("%(asctime)s %(levelname)s %(message)s")
    fh = RotatingFileHandler(
        LOG_PATH, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUPS, encoding="utf-8"
    )
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    log.addHandler(fh)
    log.addHandler(sh)
    log.propagate = False


def load_secret() -> bytes:
    return env_secret()


def sign_body(secret: bytes, body: bytes, t: int) -> str:
    mac = hmac.new(secret, f"{t}.".encode("ascii") + body, hashlib.sha256)
    return f"t={t},v1={mac.hexdigest()}"


def atomic_write_json(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    tmp.write_text(data, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_state() -> dict[str, Any]:
    default: dict[str, Any] = {
        "last_alert_ts": None,
        "last_alert_direction": None,
        "last_alert_price": None,
        "last_price": None,
        "last_price_ts": None,
        "last_poll_ts": None,
        "source": None,
        "spot_history": [],
    }
    if not STATE_PATH.exists():
        return default
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            log.warning("state.json is not an object; starting fresh")
            return default
        for k, v in default.items():
            data.setdefault(k, v)
        return data
    except (OSError, json.JSONDecodeError) as e:
        log.warning("failed to read state.json (%s); starting fresh", type(e).__name__)
        return default


def save_state(state: dict[str, Any]) -> None:
    atomic_write_json(STATE_PATH, state)


def http_get_json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8"))


def fetch_candles(lookback_min: int = WINDOW_CANDLES + 7) -> list[list[float]]:
    end = int(time.time())
    start = end - max(WINDOW_CANDLES + 7, lookback_min) * 60
    start_iso = datetime.fromtimestamp(start, tz=ZoneInfo("UTC")).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    end_iso = datetime.fromtimestamp(end, tz=ZoneInfo("UTC")).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    url = (
        f"{CANDLES_URL}?granularity=60"
        f"&start={start_iso}&end={end_iso}"
    )
    data = http_get_json(url)
    if not isinstance(data, list) or not data:
        raise RuntimeError("candles response empty or not a list")
    candles: list[list[float]] = []
    for row in data:
        if not isinstance(row, list) or len(row) < 6:
            continue
        candles.append(
            [
                int(row[0]),
                float(row[1]),
                float(row[2]),
                float(row[3]),
                float(row[4]),
                float(row[5]),
            ]
        )
    if not candles:
        raise RuntimeError("no usable candles")
    candles.sort(key=lambda r: r[0])
    return candles


def fetch_spot() -> float:
    data = http_get_json(SPOT_URL)
    amount = data["data"]["amount"]
    return float(amount)


def update_spot_history(state: dict[str, Any], price: float, ts: int) -> list[list[float]]:
    hist = state.get("spot_history") or []
    cleaned: list[list[float]] = []
    for item in hist:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            cleaned.append([int(item[0]), float(item[1])])
    # Replace a sample in the same minute, otherwise append.
    minute = ts - (ts % 60)
    if cleaned and int(cleaned[-1][0]) - (int(cleaned[-1][0]) % 60) == minute:
        cleaned[-1] = [ts, price]
    else:
        cleaned.append([ts, price])
    cutoff = ts - (SPOT_HISTORY_MAX * 60)
    cleaned = [p for p in cleaned if p[0] >= cutoff]
    state["spot_history"] = cleaned
    return cleaned


def spot_history_as_candles(history: list[list[float]]) -> list[list[float]]:
    candles = []
    for ts, price in history:
        candles.append([int(ts), price, price, price, price, 0.0])
    candles.sort(key=lambda r: r[0])
    return candles


def compute_move(candles: list[list[float]], window: int = WINDOW_CANDLES) -> Optional[Move]:
    """Move from the earlier window extreme to the later one.

    Direction is up if the window low occurs before the window high,
    down otherwise. Same-candle ties use open/close.
    """
    if not candles:
        return None
    rows = sorted(candles, key=lambda r: r[0])
    rows = rows[-window:]
    if len(rows) < 2 and not (len(rows) == 1 and rows[0][2] != rows[0][1]):
        return None

    min_low = min(r[1] for r in rows)
    max_high = max(r[2] for r in rows)
    if min_low <= 0 or max_high <= 0:
        return None
    if max_high == min_low:
        return None

    t_low = next(r[0] for r in rows if r[1] == min_low)
    t_high = next(r[0] for r in rows if r[2] == max_high)

    if t_low < t_high:
        direction = "up"
    elif t_high < t_low:
        direction = "down"
    else:
        same = next(r for r in rows if r[0] == t_low)
        _low, _high, open_, close = same[1], same[2], same[3], same[4]
        if close > open_:
            direction = "up"
        elif close < open_:
            direction = "down"
        else:
            # Doji: compare wicks from open.
            if (max_high - open_) >= (open_ - min_low):
                direction = "up"
            else:
                direction = "down"

    if direction == "up":
        from_price, to_price = min_low, max_high
        from_time, to_time = int(t_low), int(t_high)
        if t_low == t_high:
            from_time = to_time = int(t_low)
        pct = (to_price - from_price) / from_price * 100.0
    else:
        from_price, to_price = max_high, min_low
        from_time, to_time = int(t_high), int(t_low)
        if t_low == t_high:
            from_time = to_time = int(t_high)
        pct = (to_price - from_price) / from_price * 100.0

    return Move(direction, pct, from_price, to_price, from_time, to_time)


def best_move(candles: list[list[float]], state: dict[str, Any], now: int) -> Optional[Move]:
    """Slide the 5-candle window over every candle since the previous poll (inclusive of the
    still-forming newest one) and return the best alert-worthy move; falls back to the latest
    window's move (for logging). With a fresh state this equals compute_move(candles)."""
    rows = sorted(candles, key=lambda r: r[0])
    seen = state.get("last_checked_candle_ts")
    latest = compute_move(rows)
    if seen is None:
        return latest
    best: Optional[Move] = None
    for i in range(len(rows)):
        if rows[i][0] < int(seen):
            continue
        m = compute_move(rows[: i + 1])
        if m is None or not should_alert(m, state, now):
            continue
        if best is None or abs(m.pct) > abs(best.pct):
            best = m
    return best or latest


def should_alert(move: Move, state: dict[str, Any], now: int) -> bool:
    if abs(move.pct) < THRESHOLD_PCT:
        return False
    last_ts = state.get("last_alert_ts")
    last_dir = state.get("last_alert_direction")
    last_price = state.get("last_alert_price")
    if last_ts is None or not last_dir or last_price is None:
        return True
    try:
        last_ts = int(last_ts)
        last_price = float(last_price)
    except (TypeError, ValueError):
        return True
    if move.direction != last_dir:
        return True
    if now - last_ts >= COOLDOWN_SEC:
        return True
    if last_price <= 0:
        return True
    if move.direction == "up":
        further = (move.to_price - last_price) / last_price * 100.0
    else:
        further = (last_price - move.to_price) / last_price * 100.0
    return further >= THRESHOLD_PCT


def post_webhook(body: bytes) -> int:
    if DRY_RUN:
        log.info("DRY_RUN: would POST %d bytes to price webhook: %s", len(body), body.decode()[:300])
        return 200
    WEBHOOK_URL = webhook_url("WEBHOOK_URL_PRICE")
    secret = load_secret()
    t = int(time.time())
    signature = sign_body(secret, body, t)
    # Do not log secret or signature.
    last_err: Optional[BaseException] = None
    for attempt, delay in enumerate((0,) + POST_BACKOFF):
        if delay:
            time.sleep(delay)
        try:
            req = urllib.request.Request(
                WEBHOOK_URL,
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-Signature": signature,
                    "User-Agent": USER_AGENT,
                },
            )
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                status = resp.getcode()
                # Drain body so the connection can close cleanly; do not log it.
                resp.read()
                return int(status)
        except urllib.error.HTTPError as e:
            status = int(e.code)
            try:
                e.read()
            except Exception:
                pass
            # Retry 5xx / 429; do not retry other 4xx (signature/payload issues).
            if status >= 500 or status == 429:
                last_err = e
                log.warning(
                    "webhook HTTP %s on attempt %s; will retry",
                    status,
                    attempt + 1,
                )
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            log.warning(
                "webhook network error on attempt %s: %s",
                attempt + 1,
                type(e).__name__,
            )
            continue
    if last_err:
        raise last_err
    raise RuntimeError("webhook post failed without a captured error")


def encode_payload(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def build_alert_payload(move: Move, source: str) -> dict[str, Any]:
    return {
        "event": "btc_price_move",
        "direction": move.direction,
        "pct": round(abs(move.pct), 2),
        "from_price": round(move.from_price, 2),
        "to_price": round(move.to_price, 2),
        "from_time": iso(move.from_time),
        "to_time": iso(move.to_time),
        "window_minutes": WINDOW_MINUTES,
        "source": source,
    }


def poll_once(state: dict[str, Any]) -> None:
    now = int(time.time())
    source = "coinbase"
    candles: Optional[list[list[float]]] = None
    last_price: Optional[float] = None
    last_price_ts: Optional[int] = None

    try:
        # Actions cron can be delayed or skipped: look back to the previous poll so a spike
        # that happened (and maybe reversed) between runs is still seen.
        lp = state.get("last_poll_ts")
        lookback = WINDOW_CANDLES + 7
        if lp:
            lookback = min(180, max(lookback, int((now - int(lp)) / 60) + WINDOW_CANDLES + 2))
        candles = fetch_candles(lookback)
        newest = candles[-1]
        last_price = float(newest[4])
        last_price_ts = int(newest[0])
        source = "coinbase"
    except Exception as e:
        log.warning("candles fetch failed (%s); trying spot fallback", type(e).__name__)
        try:
            last_price = fetch_spot()
            last_price_ts = now
            source = "coinbase_spot"
            hist = update_spot_history(state, last_price, now)
            candles = spot_history_as_candles(hist)
        except Exception:
            log.exception("spot fallback also failed")
            state["last_poll_ts"] = now
            save_state(state)
            return

    state["last_price"] = last_price
    state["last_price_ts"] = last_price_ts
    state["last_poll_ts"] = now
    state["source"] = source

    if last_price_ts is not None and now - last_price_ts > 180:
        log.warning(
            "newest candle is stale: age=%ss price=%s",
            now - last_price_ts,
            last_price,
        )

    move = best_move(candles, state, now) if candles else None
    if candles and source == "coinbase":
        state["last_checked_candle_ts"] = int(candles[-1][0])
    if move is None:
        log.info(
            "poll price=%s source=%s candles=%s no_move",
            last_price,
            source,
            0 if not candles else len(candles[-WINDOW_CANDLES:]),
        )
        save_state(state)
        return

    trigger = should_alert(move, state, now)
    log.info(
        "poll price=%s source=%s window=%s dir=%s pct=%.3f from=%.2f to=%.2f trigger=%s",
        last_price,
        source,
        len(candles[-WINDOW_CANDLES:]),
        move.direction,
        move.pct,
        move.from_price,
        move.to_price,
        trigger,
    )
    if not trigger:
        save_state(state)
        return

    payload = build_alert_payload(move, source)
    body = encode_payload(payload)
    try:
        status = post_webhook(body)
    except Exception:
        log.exception("alert post failed; state not updated so it can retry")
        save_state(state)
        return

    log.info(
        "alert posted status=%s direction=%s pct=%.2f from=%.2f to=%.2f from_time=%s to_time=%s",
        status,
        move.direction,
        abs(move.pct),
        move.from_price,
        move.to_price,
        iso(move.from_time),
        iso(move.to_time),
    )
    state["last_alert_ts"] = now
    state["last_alert_direction"] = move.direction
    state["last_alert_price"] = move.to_price
    save_state(state)


class AlreadyRunning(Exception):
    pass


def acquire_lock() -> Any:
    fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise AlreadyRunning("watcher already running")
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    os.fsync(fd)
    PID_PATH.write_text(f"{os.getpid()}\n", encoding="utf-8")
    return fd


def release_lock(fd: Any) -> None:
    try:
        if PID_PATH.exists():
            try:
                if int(PID_PATH.read_text(encoding="utf-8").strip()) == os.getpid():
                    PID_PATH.unlink()
            except (OSError, ValueError):
                pass
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    except OSError:
        pass


def run_daemon() -> int:
    setup_logging()
    try:
        fd = acquire_lock()
    except AlreadyRunning:
        log.info("another watcher instance holds the lock; exiting")
        return 0

    stopping = {"flag": False}

    def handle_stop(signum, _frame):
        log.info("received signal %s; shutting down", signum)
        stopping["flag"] = True

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)
    log.info("watcher started pid=%s", os.getpid())
    state = load_state()
    try:
        while not stopping["flag"]:
            started = time.monotonic()
            try:
                poll_once(state)
            except Exception:
                log.exception("poll cycle failed")
            elapsed = time.monotonic() - started
            remaining = POLL_SEC - elapsed
            # Sleep in short slices so SIGTERM is not delayed a full minute.
            deadline = time.monotonic() + max(0.0, remaining)
            while not stopping["flag"] and time.monotonic() < deadline:
                time.sleep(min(1.0, deadline - time.monotonic()))
    finally:
        release_lock(fd)
        log.info("watcher stopped")
    return 0


def run_once(loop_sec: int) -> int:
    """GitHub Actions mode: poll now, then keep polling every POLL_SEC for loop_sec seconds."""
    setup_logging()
    state = load_state()
    end = time.monotonic() + max(0, loop_sec)
    n = 0
    while True:
        started = time.monotonic()
        try:
            poll_once(state)
            n += 1
        except Exception:
            log.exception("poll cycle failed")
        if time.monotonic() + POLL_SEC > end:
            break
        time.sleep(max(1.0, POLL_SEC - (time.monotonic() - started)))
    log.info("run_once done: %d poll(s) in this run", n)
    return 0 if n else 1


def self_test() -> int:
    """Offline logic tests. Never posts."""
    failures: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            print(f"PASS  {name}")
        else:
            msg = f"FAIL  {name}" + (f": {detail}" if detail else "")
            print(msg)
            failures.append(msg)

    # 1.2% drop: high first at 100000, later low at 98800.
    drop_12 = [
        [1000, 99900.0, 100000.0, 99950.0, 99980.0, 1.0],
        [1060, 99900.0, 99980.0, 99980.0, 99920.0, 1.0],
        [1120, 99500.0, 99920.0, 99920.0, 99600.0, 1.0],
        [1180, 99000.0, 99600.0, 99600.0, 99100.0, 1.0],
        [1240, 98800.0, 99100.0, 99100.0, 98850.0, 1.0],
    ]
    m = compute_move(drop_12)
    check("1.2% drop returns a move", m is not None)
    if m:
        check("1.2% drop direction is down", m.direction == "down", str(m))
        check(
            "1.2% drop pct is -1.2",
            abs(m.pct - (-1.2)) < 1e-9,
            f"pct={m.pct}",
        )
        check(
            "1.2% drop prices",
            m.from_price == 100000.0 and m.to_price == 98800.0,
            str(m),
        )
        check("1.2% drop meets threshold", abs(m.pct) >= THRESHOLD_PCT)
        check(
            "1.2% drop alerts on empty state",
            should_alert(m, {}, 2000),
        )

    # 0.8% drop should not trigger.
    drop_08 = [
        [1000, 99900.0, 100000.0, 99950.0, 99980.0, 1.0],
        [1060, 99900.0, 99980.0, 99980.0, 99920.0, 1.0],
        [1120, 99600.0, 99920.0, 99920.0, 99700.0, 1.0],
        [1180, 99300.0, 99700.0, 99700.0, 99400.0, 1.0],
        [1240, 99200.0, 99400.0, 99400.0, 99250.0, 1.0],
    ]
    m08 = compute_move(drop_08)
    check("0.8% drop returns a move", m08 is not None)
    if m08:
        check("0.8% drop direction is down", m08.direction == "down", str(m08))
        check(
            "0.8% drop pct is -0.8",
            abs(m08.pct - (-0.8)) < 1e-9,
            f"pct={m08.pct}",
        )
        check(
            "0.8% drop does not meet threshold",
            abs(m08.pct) < THRESHOLD_PCT,
        )
        check(
            "0.8% drop does not alert",
            not should_alert(m08, {}, 2000),
        )

    # 1.2% rise: low first, high later.
    up_12 = [
        [1000, 100000.0, 100100.0, 100020.0, 100050.0, 1.0],
        [1060, 100040.0, 100300.0, 100050.0, 100200.0, 1.0],
        [1120, 100180.0, 100600.0, 100200.0, 100500.0, 1.0],
        [1180, 100480.0, 101000.0, 100500.0, 100900.0, 1.0],
        [1240, 100880.0, 101200.0, 100900.0, 101150.0, 1.0],
    ]
    mup = compute_move(up_12)
    check("1.2% rise returns a move", mup is not None)
    if mup:
        check("1.2% rise direction is up", mup.direction == "up", str(mup))
        check(
            "1.2% rise pct is +1.2",
            abs(mup.pct - 1.2) < 1e-9,
            f"pct={mup.pct}",
        )
        check("1.2% rise alerts on empty state", should_alert(mup, {}, 2000))

    # Newest-first input is sorted correctly.
    mrev = compute_move(list(reversed(drop_12)))
    check(
        "newest-first candles still detect 1.2% drop",
        mrev is not None and mrev.direction == "down" and abs(mrev.pct - (-1.2)) < 1e-9,
        str(mrev),
    )

    # Same-candle range, bearish close → down. Window high and low
    # both live in the t=1120 candle; other candles stay inside that range.
    same_down = [
        [1000, 99400.0, 99600.0, 99450.0, 99500.0, 1.0],
        [1060, 99480.0, 99700.0, 99500.0, 99650.0, 1.0],
        [1120, 98800.0, 100000.0, 99650.0, 98900.0, 1.0],
        [1180, 98900.0, 99100.0, 98900.0, 99000.0, 1.0],
        [1240, 98950.0, 99150.0, 99000.0, 99100.0, 1.0],
    ]
    msd = compute_move(same_down)
    check(
        "same-candle 1.2% bearish is down",
        msd is not None and msd.direction == "down" and abs(abs(msd.pct) - 1.2) < 1e-9,
        str(msd),
    )

    # Cooldown: same direction within 30 minutes, not a further 1% → skip.
    if m:
        st = {
            "last_alert_ts": 1240,
            "last_alert_direction": "down",
            "last_alert_price": 98800.0,
        }
        # Another 1.2% window that only extends 0.5% further (to 98306).
        # From 98800, 0.5% further is 98306; 1% further is 97812.
        small_further = Move("down", -1.2, 99500.0, 98306.0, 2000, 2240)
        check(
            "cooldown blocks same-direction without further 1%",
            not should_alert(small_further, st, 1240 + 10 * 60),
        )
        further = Move("down", -1.2, 99000.0, 97812.0, 2000, 2240)
        check(
            "cooldown allows same-direction after a further 1%",
            should_alert(further, st, 1240 + 10 * 60),
        )
        opposite = Move("up", 1.2, 98300.0, 99480.0, 2000, 2240)
        check(
            "opposite-direction 1% alerts during cooldown",
            should_alert(opposite, st, 1240 + 10 * 60),
        )
        later_same = Move("down", -1.2, 100000.0, 98800.0, 20000, 20240)
        check(
            "same-direction 1% alerts after 30 minutes",
            should_alert(later_same, st, 1240 + COOLDOWN_SEC),
        )
        almost = should_alert(later_same, st, 1240 + COOLDOWN_SEC - 1)
        check(
            "same-direction without further 1% still blocked 1s before cooldown ends",
            not almost,
        )

    if failures:
        print(f"\n{len(failures)} failed")
        return 1
    print("\nAll self-tests passed (no HTTP posts were made).")
    return 0


def test_post() -> int:
    """Exactly one live signed connectivity POST. Not a price-move payload."""
    setup_logging()
    body = encode_payload(
        {"event": "test", "note": "connectivity test, not a price move"}
    )
    try:
        status = post_webhook(body)
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code}")
        log.error("test post HTTP %s", e.code)
        return 1
    except Exception:
        print("HTTP error")
        log.exception("test post failed")
        return 1
    print(f"HTTP {status}")
    log.info("connectivity test post status=%s", status)
    return 0 if 200 <= status < 300 else 1


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] in {"-h", "--help"}:
        print(
            "Usage: watcher.py            run daemon\n"
            "       watcher.py --self-test   offline tests, no posts\n"
            "       watcher.py --test-post   one signed connectivity POST"
        )
        return 0
    if len(argv) > 1 and argv[1] == "--self-test":
        return self_test()
    if len(argv) > 1 and argv[1] == "--test-post":
        return test_post()
    if len(argv) > 1 and argv[1] == "--once":
        loop = int(argv[argv.index("--loop-sec") + 1]) if "--loop-sec" in argv else 0
        return run_once(loop)
    if len(argv) > 1:
        print(f"unknown argument: {argv[1]}", file=sys.stderr)
        return 2
    try:
        return run_daemon()
    except Exception:
        # Last-resort log if setup_logging already ran.
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
