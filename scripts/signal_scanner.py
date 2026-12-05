#!/usr/bin/env python3
"""Free, keyless news/price signal scanner.  Stdlib only.  NO LLM, NO X API.

Polls RSS/Atom feeds + Coinbase/alternative.me/mempool.space every few minutes,
scores candidate stories, and (only above a threshold) sends ONE signed webhook
that wakes an AI routine.  With signal_config.json webhook_url empty it is a
dry run: would-be payloads are appended to signals_dryrun.jsonl.

Never logs/prints the webhook secret.

Usage:
  signal_scanner.py                 daemon
  signal_scanner.py --once          one cycle, then exit
  signal_scanner.py --backtest      fetch feeds once, replay the last ~24h of items
                                    through the scorer with throw-away state, print
                                    what WOULD have fired (no state/files touched)
  signal_scanner.py --self-test     offline unit checks
"""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import email.utils
import fcntl
import hashlib
import hmac
import html
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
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

DIR = STATE_DIR
CONFIG_PATH = DATA_DIR / "signal_config.json"
STATE_PATH = STATE_DIR / "signal_state.json"
LOG_PATH = LOG_DIR / "signal_scanner.log"
LOCK_PATH = LOG_DIR / "signal_scanner.lock"
PID_PATH = LOG_DIR / "signal_scanner.pid"
DRYRUN_PATH = LOG_DIR / "signals_dryrun.jsonl"
SENT_LOG_PATH = LOG_DIR / "signals_sent.jsonl"
# alerted.json (items already reported to the user) is written by the AI routines on the owner's
# box and is not published; the scanner's own sent-cluster dedupe in signal_state.json still applies.
ALERTED_PATH = STATE_DIR / "alerted.json"

TZ = ZoneInfo("America/Edmonton")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36 signal-scanner/1.0"
HTTP_TIMEOUT = 15

DEFAULT_CONFIG: dict[str, Any] = {
    "webhook_url": "",            # empty -> dry run (log only)
    "poll_sec": 240,
    "day_threshold": 7,           # min score to wake in daytime (06-24 MT)
    "night_threshold": 9,         # min score to wake 00-06 MT
    "critical_score": 10,         # bypasses min gap / daily cap (score is capped at 10)
    "min_gap_min": 20,            # between non-critical wakes
    "max_items": 8,
    "max_wakes_per_day": 15,      # non-critical cap
    "cluster_window_min": 45,
    "cluster_min_sources": 3,
    "fresh_max_min": 90,          # newest member must be this fresh
    "btc_1h_move_pct": 3.0,
    "btc_24h_move_pct": 8.0,
    "fng_jump": 10,
    "mempool_fee_sat_vb": 100,
    "disabled_feeds": [],
    "extra_feeds": [],            # [{"name":..,"url":..,"cat":"crypto|macro|geopolitics|tech|general","every":240}]
}

log = logging.getLogger("signal-scanner")

# --------------------------------------------------------------------------- feeds
def gnews(q: str, cat: str, name: str) -> dict:
    url = ("https://news.google.com/rss/search?q=" + urllib.parse.quote_plus(q + " when:2h")
           + "&hl=en-US&gl=US&ceid=US:en")
    return {"name": name, "url": url, "cat": cat, "every": 600, "gnews": True}

FEEDS: list[dict] = [
    # crypto
    {"name": "CoinDesk", "url": "https://www.coindesk.com/arc/outboundfeeds/rss/", "cat": "crypto"},
    {"name": "Cointelegraph", "url": "https://cointelegraph.com/rss", "cat": "crypto"},
    {"name": "The Block", "url": "https://www.theblock.co/rss.xml", "cat": "crypto"},
    {"name": "Decrypt", "url": "https://decrypt.co/feed", "cat": "crypto"},
    {"name": "CryptoSlate", "url": "https://cryptoslate.com/feed/", "cat": "crypto"},
    {"name": "SEC press", "url": "https://www.sec.gov/news/pressreleases.rss", "cat": "crypto", "official": True},
    # macro / markets
    {"name": "CNBC Markets", "url": "https://search.cnbc.com/rs/search/combinedcms/view.xml?partnerId=wrss01&id=15839069", "cat": "macro"},
    {"name": "CNBC Top", "url": "https://search.cnbc.com/rs/search/combinedcms/view.xml?partnerId=wrss01&id=100003114", "cat": "general"},
    {"name": "Bloomberg Markets", "url": "https://feeds.bloomberg.com/markets/news.rss", "cat": "macro"},
    {"name": "Bloomberg Politics", "url": "https://feeds.bloomberg.com/politics/news.rss", "cat": "geopolitics"},
    {"name": "Bloomberg Tech", "url": "https://feeds.bloomberg.com/technology/news.rss", "cat": "tech"},
    {"name": "WSJ Markets", "url": "https://feeds.content.dowjones.io/public/rss/RSSMarketsMain", "cat": "macro"},
    {"name": "WSJ World", "url": "https://feeds.content.dowjones.io/public/rss/RSSWorldNews", "cat": "geopolitics"},
    {"name": "MarketWatch", "url": "https://feeds.content.dowjones.io/public/rss/mw_topstories", "cat": "macro"},
    {"name": "BBC Business", "url": "https://feeds.bbci.co.uk/news/business/rss.xml", "cat": "macro"},
    {"name": "NYT Business", "url": "https://rss.nytimes.com/services/xml/rss/nyt/Business.xml", "cat": "macro"},
    {"name": "FT", "url": "https://www.ft.com/rss/home", "cat": "general"},
    {"name": "Federal Reserve", "url": "https://www.federalreserve.gov/feeds/press_all.xml", "cat": "macro", "official": True},
    # geopolitics
    {"name": "BBC World", "url": "https://feeds.bbci.co.uk/news/world/rss.xml", "cat": "geopolitics"},
    {"name": "NYT World", "url": "https://rss.nytimes.com/services/xml/rss/nyt/World.xml", "cat": "geopolitics"},
    {"name": "Al Jazeera", "url": "https://www.aljazeera.com/xml/rss/all.xml", "cat": "geopolitics"},
    {"name": "Sky News World", "url": "https://feeds.skynews.com/feeds/rss/world.xml", "cat": "geopolitics"},
    {"name": "CNBC World", "url": "https://search.cnbc.com/rs/search/combinedcms/view.xml?partnerId=wrss01&id=100727362", "cat": "geopolitics"},
    # tech
    {"name": "TechCrunch", "url": "https://techcrunch.com/feed/", "cat": "tech"},
    {"name": "The Verge", "url": "https://www.theverge.com/rss/index.xml", "cat": "tech"},
    {"name": "Ars Technica", "url": "https://feeds.arstechnica.com/arstechnica/index", "cat": "tech"},
    # Google News searches (many publishers per query -> good for clustering)
    gnews("bitcoin OR crypto OR ethereum", "crypto", "GN bitcoin/crypto"),
    gnews("bitcoin ETF OR SEC OR CFTC crypto OR stablecoin", "crypto", "GN crypto regulation"),
    gnews("crypto hack OR exploit OR drained OR halts withdrawals", "crypto", "GN crypto hack"),
    gnews("Strategy OR MicroStrategy OR Tesla OR government bitcoin purchase OR sells", "crypto", "GN bitcoin treasuries"),
    gnews("Federal Reserve OR FOMC OR inflation OR CPI OR jobs report", "macro", "GN fed/macro"),
    gnews("stock market OR Wall Street OR Nasdaq OR S&P 500 OR Treasury yields", "macro", "GN markets"),
    gnews("war OR missile OR airstrike OR ceasefire OR invasion", "geopolitics", "GN war"),
    gnews("sanctions OR coup OR assassination OR nuclear OR summit", "geopolitics", "GN geopolitics"),
    gnews("OpenAI OR Anthropic OR Nvidia OR xAI OR DeepSeek", "tech", "GN AI"),
    gnews("Apple OR Microsoft OR Google OR Meta OR Tesla acquisition OR outage OR antitrust", "tech", "GN bigtech"),
]

# --------------------------------------------------------------------------- sources
TIER1 = {"reuters", "bloomberg", "wsj", "nyt", "bbc", "cnbc", "ft", "ap", "coindesk", "cointelegraph",
         "theblock", "marketwatch", "aljazeera", "axios", "politico", "sec", "federalreserve",
         "theguardian", "cnn", "foxbusiness", "barrons", "techcrunch", "theverge", "decrypt", "skynews"}
ALIASES = [
    ("wallstreetjournal", "wsj"), ("wsj", "wsj"), ("newyorktimes", "nyt"), ("nytimes", "nyt"),
    ("bloomberg", "bloomberg"), ("reuters", "reuters"), ("bbc", "bbc"), ("cnbc", "cnbc"),
    ("financialtimes", "ft"), ("ftcom", "ft"), ("associatedpress", "ap"), ("apnews", "ap"),
    ("theblock", "theblock"), ("coindesk", "coindesk"), ("cointelegraph", "cointelegraph"),
    ("aljazeera", "aljazeera"), ("marketwatch", "marketwatch"), ("theguardian", "theguardian"),
    ("skynews", "skynews"), ("techcrunch", "techcrunch"), ("theverge", "theverge"),
    ("decrypt", "decrypt"), ("yahoofinance", "yahoo"), ("yahoo", "yahoo"), ("secpress", "sec"),
    ("federalreserve", "federalreserve"), ("foxbusiness", "foxbusiness"), ("barrons", "barrons"),
]

def norm_source(name: str) -> str:
    k = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    for needle, canon in ALIASES:
        if needle in k:
            return canon
    return k or "unknown"

# --------------------------------------------------------------------------- text
STOP = set("""a an the and or of to in on at for from by with as is are was were be been it its this that these those
after before over under into amid says say said new news report reports reported live update updates how why what who
when will would could should may might can has have had not no than then up down out off about against more most
us u.s us's his her their our your you he she they we i vs via per also just now today yesterday week""".split())

def tokens(title: str) -> frozenset[str]:
    t = html.unescape(title).lower()
    t = re.sub(r"[’']s\b", "", t)
    t = t.replace("u.s.", "us").replace("s&p", "sp")
    out = set()
    for w in re.findall(r"[a-z0-9$%.,]+", t):
        w = w.strip(".,")
        if not w or w in STOP:
            continue
        if len(w) > 4 and w.endswith("s") and not w.endswith("ss"):
            w = w[:-1]
        if len(w) >= 3 or re.search(r"\d", w):
            out.add(w)
    return frozenset(out)

def same_story(a: frozenset, b: frozenset) -> bool:
    if not a or not b:
        return False
    sh = len(a & b)
    if sh < 3:
        return False
    return sh / len(a | b) >= 0.40 or sh / min(len(a), len(b)) >= 0.65

def strip_publisher(title: str, source: str) -> str:
    t = html.unescape(title).strip()
    for sep in (" - ", " | ", " — "):
        if sep in t:
            head, _, tail = t.rpartition(sep)
            if source and (norm_source(tail) == norm_source(source) or tail.lower() in source.lower()):
                return head.strip()
            if len(tail) < 28 and sep == " - " and not re.search(r"[.!?]$", tail):
                # Google News "Title - Publisher"
                return head.strip()
    return t

def amount_usd(text: str) -> float:
    """Largest $ amount mentioned, in USD (handles $1.2B, $500 million, $309M)."""
    best = 0.0
    for m in re.finditer(r"\$\s?([\d,]+(?:\.\d+)?)\s?(trillion|billion|million|thousand|tn|bn|b|m|k)?\b", text, re.I):
        try:
            v = float(m.group(1).replace(",", ""))
        except ValueError:
            continue
        u = (m.group(2) or "").lower()
        mult = {"trillion": 1e12, "tn": 1e12, "billion": 1e9, "bn": 1e9, "b": 1e9,
                "million": 1e6, "m": 1e6, "thousand": 1e3, "k": 1e3}.get(u, 1.0)
        best = max(best, v * mult)
    return best

def amount_btc(text: str) -> float:
    """Largest BTC amount mentioned (10 .. 10M), so '$57,000' is ignored."""
    best = 0.0
    for m in re.finditer(r"([\d,]+(?:\.\d+)?)\s?(?:bitcoin|btc)\b", text, re.I):
        try:
            v = float(m.group(1).replace(",", ""))
        except ValueError:
            continue
        if 10 <= v <= 1e7:
            best = max(best, v)
    return best

def index_drop_pct(text: str) -> float:
    m = re.search(r"\b(s&p 500|s&p|nasdaq|dow|stocks|wall street|nikkei|kospi|hang seng|ftse|dax)\b[^.]{0,50}?"
                  r"\b(fall|falls|fell|drop|drops|dropped|slide|slides|slid|plunge|plunges|plunged|tumble|tumbles|tumbled|"
                  r"sink|sinks|sank|slump|slumps|slumped|crash|crashes|crashed|tank|tanks|sell-?off)\b[^.]{0,30}?(\d+(?:\.\d+)?)\s?%",
                  text, re.I)
    return float(m.group(3)) if m else 0.0

# --------------------------------------------------------------------------- rules
# (category, severity 1-10, name, regex, optional min $ amount)
R = re.I
RULES: list[tuple[str, int, str, re.Pattern, float]] = []
def rule(cat: str, sev: int, name: str, rx: str, min_usd: float = 0.0) -> None:
    RULES.append((cat, sev, name, re.compile(rx, R), min_usd))

# ---- crypto
rule("crypto", 9, "exchange halts withdrawals", r"\b(halts?|suspends?|pauses?|freezes?)\b.{0,30}\b(withdraw\w*|deposits?|trading)\b|\bwithdrawals?\b.{0,20}\b(halted|suspended|paused|frozen)\b")
rule("crypto", 9, "hack/exploit >= $50M", r"\b(hack(ed)?|exploit(ed)?|drain(ed)?|stolen|breach(ed)?|heist|rug ?pull)\b", 50e6)
rule("crypto", 7, "hack/exploit >= $10M", r"\b(hack(ed)?|exploit(ed)?|drain(ed)?|stolen|heist|rug ?pull)\b", 10e6)
rule("crypto", 8, "stablecoin depeg", r"\b(de-?pegs?|de-?pegged|loses? (its )?peg|breaks? (its )?peg)\b")
rule("crypto", 8, "bitcoin ETF approval/record flow", r"\b(etf)\b.{0,60}\b(approv\w+|record (outflows?|inflows?)|largest (outflows?|inflows?))\b|\brecord (outflows?|inflows?)\b.{0,40}\betf")
rule("crypto", 7, "SEC/CFTC/DOJ crypto action", r"\b(sec|cftc|doj|justice department|treasury|ofac)\b.{0,40}\b(sues?|sued|charges?|charged|fines?|settles?|approves?|rejects?|bans?|indicts?|seiz\w+|sanctions?)\b.{0,60}\b(crypto|bitcoin|binance|coinbase|tether|ethereum|stablecoin|exchange|ripple|xrp|token)\b")
rule("crypto", 9, "liquidations >= $500M", r"\bliquidat\w+\b", 500e6)
rule("crypto", 7, "liquidations >= $200M", r"\bliquidat\w+\b", 200e6)
rule("crypto", 8, "treasury/gov buys or sells BTC", r"\b(strategy|microstrategy|saylor|tesla|metaplanet|trump media|us government|u\.s\. government|government|el salvador|bhutan|mt\.? gox|blackrock|fidelity|grayscale)\b.{0,50}\b(buys?|bought|purchas\w+|acquires?|sells?|sold|dump\w*|transfers?|moves?|moved|offload\w*|deposits?|deposited|sends?|sent)\b.{0,40}\b(btc|bitcoin)\b")
rule("crypto", 9, "US agency quantum/crypto warning", r"\b(nsa|cisa|nist|white house|odni|national security agency)\b.{0,80}\b(quantum|post-quantum|cryptograph\w+|encryption)\b|\b(quantum|post-quantum|cryptograph\w+|encryption)\b.{0,80}\b(nsa|cisa|nist|white house|odni|national security agency)\b|\b(u\.?s\.? (agencies|agency|government|gov['’]?t))\b.{0,80}\b(quantum|post-quantum|cryptograph\w+|encryption)\b")
rule("crypto", 8, "quantum/crypto-security shock", r"\b(bitcoin|btc|crypto|ethereum|cryptocurrency)\b.{0,80}\b(quantum|post-quantum|cryptograph\w+)\b.{0,80}\b(crash\w*|plunge\w*|tumble\w*|falls?|fell|drops?|warnings?|threats?|fears?|alarm|sell-?off|sinks?|sank)\b|\b(quantum|post-quantum)\b.{0,80}\b(bitcoin|btc|crypto)\b.{0,40}\b(crash\w*|plunge\w*|warnings?|threats?|fears?|alarm|sell-?off)\b")
rule("crypto", 7, "bitcoin ban / strategic reserve", r"\b(bans?|banned|outlaws?|crackdown)\b.{0,40}\b(crypto|bitcoin|mining|stablecoins?)\b|\bstrategic bitcoin reserve\b")
rule("crypto", 6, "major exchange/crypto-firm collapse", r"\b(bankrupt\w*|insolven\w*|collaps\w+|files? for (chapter|bankruptcy))\b.{0,40}\b(crypto|exchange|binance|coinbase|kraken|bitfinex|tether|miner)\b")
rule("crypto", 6, "bitcoin big price level move", r"^(?!.*\b(volume|inflows?|interest|demand|searches|hashrate|adoption|transactions|mining)\b).*\b(bitcoin|btc)\b.{0,40}\b(plunge\w*|crash\w*|tumble\w*|soar\w*|surge\w*|skyrocket\w*|record high|all-time high|ath)\b")
rule("crypto", 5, "bitcoin price level", r"\b(bitcoin|btc)\b.{0,30}\b(falls?|drops?|slides?|sinks?|jumps?|rallies|rallies|breaks?|tops?|reclaims?|below|above|hits?)\b.{0,20}\$\s?\d")
# ---- macro
rule("macro", 9, "market circuit breaker/halt", r"\bcircuit[- ]breakers?\b|\btrading (halted|halt)\b.{0,30}\b(nyse|nasdaq|market|stocks?)\b")
rule("macro", 9, "emergency Fed action", r"\bemergency\b.{0,30}\b(rate (cut|hike)|fed|fomc|meeting)\b")
rule("macro", 7, "Fed rate decision", r"\b(fed|fomc|federal reserve|powell)\b.{0,50}\b(cuts?|hikes?|raises?|lowers?|holds?|keeps?|leaves?)\b.{0,25}\b(interest )?rates?\b|\bfed (rate )?decision\b")
rule("macro", 7, "CPI/NFP/jobs surprise", r"\b(cpi|inflation|payrolls?|nfp|jobs report|unemployment|pce|gdp)\b.{0,60}\b(hotter|cooler|stronger|weaker|surpris\w+|above expectations|below expectations|beats?|misses?|tops? forecasts?|falls? short|worse than|better than|unexpected\w*|jumps?|surges?|plunges?|spikes?|slows?|accelerat\w+|rises?|falls?)\b")
rule("macro", 6, "yield/dollar/oil shock", r"\b(treasury yields?|10-year yield|dollar|oil|crude|gold)\b.{0,40}\b(surge\w*|spike\w*|plunge\w*|soar\w*|tumble\w*|crash\w*|jump\w*|record)\b")
rule("macro", 7, "bank failure / systemic", r"\b(bank runs?|bank failures?|banks? fail\w*|bailout|sovereign default)\b")
rule("macro", 8, "FOMC statement", r"\bFOMC statement\b|\bFederal Reserve issues FOMC\b")
rule("macro", 6, "tariff / trade war", r"\b(tariffs?|trade war)\b.{0,50}\b(impos\w+|announc\w+|raise\w*|hikes?|slaps?|lifts?|suspend\w*|retaliat\w+|threat\w+)\b")
# ---- geopolitics
rule("geopolitics", 9, "nuclear strike/test", r"\bnuclear\b.{0,30}\b(strikes?|attacks?|tests?|detonat\w+|warheads?)\b|\b(detonat\w+|tests?)\b.{0,20}\bnuclear\b")
rule("geopolitics", 6, "nuclear threat", r"\bnuclear (weapons?|threat|standoff|deal|talks)\b")
rule("geopolitics", 9, "assassination/coup", r"\bassassinat(ed|es|ing)\b|\bassassination\b(?! (plot|fear|attempt|threat|scare))|\bcoup\b(?! (plot|bill|law|attempt|scare))|\bkilled in attack\b|\bshot dead\b.{0,30}\b(president|prime minister|leader|minister)\b")
rule("geopolitics", 9, "war declared / invasion", r"\b(declares? war|invades?|invaded|invasion of (?!privacy|the body|personal)|full-scale (attack|war)|martial law)\b")
rule("geopolitics", 8, "missile/airstrike", r"\b(missiles?|airstrikes?|air strikes?|drone attack|bombing|bombs?|shelling|rocket attack)\b.{0,60}\b(strike\w*|hit|hits|kill\w*|launch\w*|fire\w*|pound\w*|attack\w*|target\w*|rain\w*|intercept\w*)\b|\b(strikes?|attacks?)\b.{0,30}\b(on|against) (iran|israel|ukraine|russia|taiwan|china|north korea|gaza|lebanon|syria|yemen|venezuela)\b")
rule("geopolitics", 7, "ceasefire / peace deal", r"\b(ceasefire|cease-fire|truce|peace (deal|agreement|talks)|armistice)\b")
rule("geopolitics", 6, "sanctions", r"\bsanctions?\b.{0,50}\b(impos\w+|announc\w+|new|lift\w*|ease\w*|expand\w*|target\w*|on russia|on iran|on china)\b")
rule("geopolitics", 6, "leader exit / emergency", r"\b(resigns?|ousted|impeach\w*|state of emergency|evacuat\w+|hostages?)\b")
rule("geopolitics", 6, "Taiwan/Hormuz/Strait", r"\b(taiwan strait|strait of hormuz|south china sea|blockade)\b")
# ---- tech
rule("tech", 7, "big-tech acquisition >= $2B", r"\b(openai|google|alphabet|apple|microsoft|meta|nvidia|amazon|tesla|xai|anthropic|spacex|intel|amd|oracle|salesforce|ibm|tsmc|qualcomm|broadcom)\b.{0,80}\b(acquir\w+|acquisition|to buy|buys?|merger|takeover|merge)\b|\b(acquir\w+|acquisition|buys?|takeover)\b.{0,80}\b(openai|google|alphabet|apple|microsoft|meta|nvidia|amazon|tesla|xai|anthropic|spacex)\b", 2e9)
rule("tech", 7, "major outage", r"\b(outage|goes? down|down for (users|thousands)|service disruption)\b.{0,50}\b(openai|chatgpt|aws|amazon web services|azure|google|gmail|cloudflare|github|apple|icloud|microsoft|meta|facebook|instagram|whatsapp|x\.com|starlink|claude|anthropic)\b|\b(openai|chatgpt|aws|azure|google cloud|cloudflare|github|icloud|whatsapp|instagram|claude|anthropic)\b.{0,40}\b(outage|is down|goes down|went down|down for)\b")
rule("tech", 7, "antitrust/court ruling", r"\b(antitrust|doj|ftc|european commission|eu)\b.{0,60}\b(rules?|ruling|fines?|fined|sues?|sued|blocks?|orders?|verdict|breakup|break up|approves?)\b.{0,60}\b(google|alphabet|apple|amazon|meta|microsoft|nvidia|openai|tesla|x corp|xai)\b")
rule("tech", 7, "major AI/tech launch", r"\b(openai|anthropic|google|deepmind|xai|meta|nvidia|apple|microsoft|tesla|deepseek)\b.{0,50}\b(launch\w*|releas\w+|unveil\w*|announc\w+|debut\w*|introduc\w+)\b.{0,50}\b(gpt-?\d\w*|gemini( \d\S*)?|claude( \S+)?|grok( \d\S*)?|llama( \d\S*)?|model|iphone|chip|blackwell|rubin|robotaxi|optimus|agi|superintelligence)\b")
rule("tech", 6, "big-tech layoffs/CEO exit", r"\b(openai|google|apple|microsoft|meta|nvidia|tesla|amazon|xai)\b.{0,40}\b(lays? off|layoffs|ceo (steps|resigns|out|fired|exits)|steps down|ousts?|fired)\b")
rule("tech", 6, "nvidia/AI earnings or export ban", r"\b(nvidia|tsmc|asml|amd)\b.{0,50}\b(earnings|export (ban|controls?|curbs?|restrictions?)|record revenue|guidance|beats?|misses?)\b")
rule("tech", 6, "openai/xai funding or IPO", r"\b(openai|anthropic|xai|spacex|deepseek)\b.{0,50}\b(raises?|funding|valuation|ipo|files? to go public|valued)\b")
# ---- cross-category index drop handled in code

NOISE = re.compile(r"\b(black friday|cyber monday|best deals?|top deals?|deals? (of|on) the|coupon|discount|horoscope|recipe|nfl|nba|nhl|mlb|premier league|champions league|"
                   r"oscars|grammys?|celebrity|review|gift guide|best .{0,20} (to buy|of 20\d\d)|podcast|newsletter|quiz|crossword|wordle|"
                   r"how to|what to know|explained|explainer|opinion|op-ed|price prediction|price analysis|technical analysis|"
                   r"horoscope|fashion|travel|real estate|mortgage rates|weather|1[0-8]\d\d|19[0-7]\d|ancient|archaeolog\w+|museum|police blotter)\b", R)
SOFT = re.compile(r"\b(threatens?|vows?|how|apologi[sz]es?|claws? back|exclusive|reopened|aftermath|lessons?|could|might|may|would|expects?|expected|forecasts?|predicts?|analysts?|poll|says? (it )?(will|plans?)|rumou?rs?|"
                  r"reportedly|calls? for|why|whether|should|worth|news today|fast-tracks?|prepares? for|after .{0,30} advisory)\b|\?\s*$", R)

def score_title(title: str, summary: str, feed_cat: str) -> tuple[int, str, str]:
    """-> (severity, category, rule name) for one item. severity 0 = no rule."""
    best = (0, feed_cat if feed_cat != "general" else "", "")
    text = title
    usd = amount_usd(title)
    for cat, sev, name, rx, min_usd in RULES:
        if not rx.search(text):
            continue
        if min_usd and usd < min_usd:
            continue
        if name.startswith("treasury/gov") and amount_btc(text) >= 1000:
            sev = max(sev, 9)
        if sev > best[0]:
            best = (sev, cat, name)
    d = index_drop_pct(title)
    if d >= 2.0:
        sev = 9 if d >= 4.0 else 8
        if sev > best[0]:
            best = (sev, "macro", f"index drop {d:g}%")
    sev, cat, name = best
    if sev:
        if NOISE.search(title):
            sev -= 4
        if SOFT.search(title):
            sev -= 3
        # Legislative / hypothetical coup or assassination talk is not a breaking event.
        if name == "assassination/coup" and re.search(
            r"\b(plot|plots|fear|fears|scare|attempt|threat|bill|law|legislation|guard against|future coup)\b", title, R
        ):
            sev -= 4
    return max(sev, 0), cat, name

# --------------------------------------------------------------------------- IO helpers
def http_get(url: str, timeout: int = HTTP_TIMEOUT) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/xml, text/xml, application/json, */*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def parse_time(s: str) -> Optional[float]:
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.timestamp()
    except Exception:
        pass
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.timestamp()
    except Exception:
        return None

def _lname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()

def parse_feed(raw: bytes, feed: dict) -> list[dict]:
    root = ET.fromstring(raw.lstrip(b"\xef\xbb\xbf").strip())
    out = []
    for el in root.iter():
        if _lname(el.tag) not in ("item", "entry"):
            continue
        d: dict[str, str] = {}
        link = ""
        for ch in el:
            n = _lname(ch.tag)
            txt = (ch.text or "").strip()
            if n == "title":
                d["title"] = txt
            elif n == "link":
                link = link or ch.attrib.get("href") or txt
            elif n in ("pubdate", "published", "updated", "date") and "time" not in d:
                d["time"] = txt
            elif n == "source":
                d["source"] = txt
            elif n in ("description", "summary") and "summary" not in d:
                d["summary"] = re.sub(r"<[^>]+>", " ", html.unescape(txt))[:300]
        if not d.get("title"):
            continue
        src_name = d.get("source") or feed["name"]
        title = strip_publisher(d["title"], d.get("source", "")) if feed.get("gnews") else html.unescape(d["title"]).strip()
        ts = parse_time(d.get("time", ""))
        out.append({
            "title": title,
            "url": link or "",
            "source": src_name,
            "src": norm_source(src_name),
            "ts": ts,
            "summary": d.get("summary", ""),
            "feed": feed["name"],
            "fcat": feed.get("cat", "general"),
        })
    return out

def item_id(it: dict) -> str:
    key = re.sub(r"[?#].*$", "", it.get("url") or "") if "news.google.com" not in (it.get("url") or "") else ""
    key = key or (it["src"] + "|" + " ".join(sorted(tokens(it["title"]))))
    return hashlib.sha1(key.encode()).hexdigest()[:16]

def atomic_write(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

def iso(ts: Optional[float]) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else ""

# --------------------------------------------------------------------------- numeric signals
def fetch_json(url: str) -> Any:
    return json.loads(http_get(url))

def numeric_signals(state: dict, cfg: dict, now: float) -> tuple[Optional[float], list[dict]]:
    """Returns (btc_price, candidate items).  Each numeric item carries its own score."""
    items: list[dict] = []
    price: Optional[float] = None
    ns = state.setdefault("numeric", {})
    try:
        price = float(fetch_json("https://api.coinbase.com/v2/prices/BTC-USD/spot")["data"]["amount"])
    except Exception as e:
        log.warning("spot fetch failed: %s", type(e).__name__)
    # 1h / 24h move from 5-minute candles
    try:
        c = fetch_json("https://api.exchange.coinbase.com/products/BTC-USD/candles?granularity=300")
        c = sorted(c, key=lambda r: r[0])  # [time, low, high, open, close, vol]
        if len(c) >= 13:
            last = c[-1][4]
            last13 = c[-13:]
            lo = min(r[1] for r in last13); hi = max(r[2] for r in last13)
            t_lo = next(r[0] for r in last13 if r[1] == lo); t_hi = next(r[0] for r in last13 if r[2] == hi)
            if t_lo < t_hi:
                mv, direction = (hi - lo) / lo * 100, "up"
            else:
                mv, direction = (hi - lo) / hi * 100, "down"
            thr = cfg["btc_1h_move_pct"]
            if mv >= thr:
                sev = 9 if mv >= 5 else 7
                key = f"btc1h-{direction}"
                prev = ns.get(key, {})
                if now - prev.get("ts", 0) > 2 * 3600 or mv >= prev.get("mv", 0) + 1.5:
                    items.append({
                        "category": "crypto", "severity": sev, "score": sev,
                        "reason": f"BTC {direction} {mv:.2f}% within 1h (${lo:,.0f} -> ${hi:,.0f})" if direction == "up"
                                  else f"BTC down {mv:.2f}% within 1h (${hi:,.0f} -> ${lo:,.0f})",
                        "title": f"BTC {'surges' if direction == 'up' else 'drops'} {mv:.1f}% in 1 hour, now ~${last:,.0f}",
                        "source": "Coinbase", "url": "https://www.coinbase.com/price/bitcoin",
                        "published_utc": iso(now), "cluster_sources": ["Coinbase"], "_nkey": key, "_nmv": mv,
                    })
        if len(c) >= 288:
            c24 = c[-288:]
            o = c24[0][3]; last = c24[-1][4]
            mv = (last - o) / o * 100
            if abs(mv) >= cfg["btc_24h_move_pct"]:
                key = "btc24h-up" if mv > 0 else "btc24h-down"
                prev = ns.get(key, {})
                if now - prev.get("ts", 0) > 8 * 3600:
                    items.append({
                        "category": "crypto", "severity": 7, "score": 7,
                        "reason": f"BTC {mv:+.1f}% over 24h", "title": f"BTC {mv:+.1f}% over the past 24h, now ~${last:,.0f}",
                        "source": "Coinbase", "url": "https://www.coinbase.com/price/bitcoin",
                        "published_utc": iso(now), "cluster_sources": ["Coinbase"], "_nkey": key, "_nmv": abs(mv),
                    })
    except Exception as e:
        log.warning("candles fetch failed: %s", type(e).__name__)
    # Fear & Greed
    try:
        d = fetch_json("https://api.alternative.me/fng/?limit=3")["data"]
        v0, v1 = int(d[0]["value"]), int(d[1]["value"])
        ts0 = int(d[0]["timestamp"])
        last_ts = ns.get("fng_ts")
        if last_ts is None:
            ns["fng_ts"] = ts0                      # baseline
        elif ts0 != last_ts:
            ns["fng_ts"] = ts0
            jump = v0 - v1
            crossed = (v0 <= 10 < v1) or (v0 >= 90 > v1) or (v0 > 25 >= v1 and v1 <= 10)
            if abs(jump) >= cfg["fng_jump"] or crossed:
                items.append({
                    "category": "crypto", "severity": 7, "score": 7,
                    "reason": f"Fear & Greed moved {v1}->{v0} ({d[0]['value_classification']})",
                    "title": f"Crypto Fear & Greed index {v1} -> {v0} ({d[0]['value_classification']})",
                    "source": "alternative.me", "url": "https://alternative.me/crypto/fear-and-greed-index/",
                    "published_utc": iso(now), "cluster_sources": ["alternative.me"], "_nkey": "fng", "_nmv": abs(jump),
                })
        ns["fng_last"] = v0
    except Exception as e:
        log.warning("fng fetch failed: %s", type(e).__name__)
    # mempool fee spike
    try:
        f = fetch_json("https://mempool.space/api/v1/fees/recommended")
        fast = int(f["fastestFee"])
        hist = ns.setdefault("fee_hist", [])
        hist.append(fast)
        del hist[:-60]
        med = sorted(hist)[len(hist) // 2]
        if fast >= cfg["mempool_fee_sat_vb"] and fast >= 5 * max(med, 1):
            prev = ns.get("fee", {})
            if now - prev.get("ts", 0) > 6 * 3600:
                items.append({
                    "category": "crypto", "severity": 7, "score": 7,
                    "reason": f"mempool fastest fee {fast} sat/vB (median {med})",
                    "title": f"Bitcoin mempool fees spike to {fast} sat/vB", "source": "mempool.space",
                    "url": "https://mempool.space/", "published_utc": iso(now), "cluster_sources": ["mempool.space"],
                    "_nkey": "fee", "_nmv": fast,
                })
    except Exception as e:
        log.warning("mempool fetch failed: %s", type(e).__name__)
    return price, items

# --------------------------------------------------------------------------- engine
class Engine:
    """Holds the rolling item buffer + sent clusters; pure logic, testable/backtestable."""

    def __init__(self, cfg: dict, state: Optional[dict] = None):
        self.cfg = cfg
        self.state = state if state is not None else {}
        self.state.setdefault("items", {})        # id -> item (recent buffer)
        self.state.setdefault("sent", [])         # sent cluster records
        self.state.setdefault("wakes", [])        # list of wake timestamps
        self.state.setdefault("numeric", {})
        self.alerted: list[dict] = []

    # ---- ingestion
    def ingest(self, items: list[dict], now: float, baseline: bool = False) -> int:
        buf = self.state["items"]
        new = 0
        for it in items:
            ts = it["ts"]
            if ts is None or ts > now + 600:
                ts = now
            if now - ts > 6 * 3600:
                continue
            if sum(1 for ch in it["title"] if ord(ch) > 0x24F) > 0.25 * len(it["title"]):
                continue                      # non-English headline
            iid = item_id(it)
            if iid in buf:
                continue
            sev, cat, name = score_title(it["title"], it["summary"], it["fcat"])
            if it["feed"] and it.get("official") is None:
                pass
            buf[iid] = {
                "id": iid, "title": it["title"], "url": it["url"], "source": it["source"], "src": it["src"],
                "ts": ts, "seen": now, "sev": sev, "cat": cat or it["fcat"], "rule": name,
                "toks": sorted(tokens(it["title"])), "fcat": it["fcat"],
            }
            new += 1
        # prune
        for k in [k for k, v in buf.items() if now - v["ts"] > 4 * 3600]:
            del buf[k]
        return new

    def rescore(self) -> None:
        """Re-apply current RULES to buffered items so a code/rule update takes effect
        without waiting for the item to age out. Does not un-baseline already-sent clusters."""
        for v in self.state["items"].values():
            sev, cat, name = score_title(v["title"], "", v.get("fcat") or "general")
            v["sev"] = sev
            v["cat"] = cat or v.get("fcat") or "macro"
            v["rule"] = name
            v["toks"] = sorted(tokens(v["title"]))

    # ---- clustering
    def clusters(self, now: float) -> list[list[dict]]:
        win = self.cfg["cluster_window_min"] * 60
        recent = [v for v in self.state["items"].values() if now - v["ts"] <= 3 * 3600]
        recent.sort(key=lambda v: v["ts"])
        groups_l: list[list[dict]] = []
        for v in recent:
            tv = frozenset(v["toks"])
            placed = False
            for g in groups_l:
                if same_story(tv, frozenset(g[0]["toks"])) or sum(same_story(tv, frozenset(m["toks"])) for m in g) * 2 >= len(g) and len(g) > 1:
                    g.append(v); placed = True; break
            if not placed:
                groups_l.append([v])
        groups = dict(enumerate(groups_l))
        # split by time window: keep the densest 45-min window per group (by distinct sources)
        out = []
        for g in groups.values():
            g.sort(key=lambda v: v["ts"])
            best: list[dict] = []
            bestn = -1
            for a in range(len(g)):
                w = [v for v in g[a:] if v["ts"] - g[a]["ts"] <= win]
                n = len({v["src"] for v in w})
                if n > bestn or (n == bestn and w and w[-1]["ts"] > best[-1]["ts"]):
                    best, bestn = w, n
            # also attach members outside the window for context but score on window
            out.append(best)
        return out

    def score_cluster(self, g: list[dict]) -> dict:
        srcs: dict[str, str] = {}
        for v in g:
            srcs.setdefault(v["src"], v["source"])
        n = len(srcs)
        top = max(g, key=lambda v: (v["sev"], v["src"] in TIER1, -v["ts"]))
        rule_sev = top["sev"]
        cat = top["cat"] if rule_sev else max(g, key=lambda v: v["ts"])["fcat"]
        if cat in ("general", ""):
            cat = next((v["cat"] for v in g if v["cat"] not in ("general", "")), "macro")
        base = rule_sev if rule_sev else 4
        if not rule_sev and (all(NOISE.search(v["title"]) for v in g) or all(SOFT.search(v["title"]) for v in g)):
            base = 2
        minsrc = self.cfg["cluster_min_sources"]
        tier1 = any(v["src"] in TIER1 for v in g)
        # Don't ding a single non-tier-1 source when the rule itself is top-severity (9+).
        corr = -1 if n == 1 and not tier1 and rule_sev < 9 else 0
        if n >= minsrc:
            corr = 1 if n < 6 else 2
        t1 = 1 if (tier1 and n >= 2) else 0
        score = min(10, base + corr + t1)
        if not rule_sev and n < minsrc:
            score = min(score, 3)
        rep = min((v for v in g if v["src"] in TIER1), key=lambda v: v["ts"], default=None) or min(g, key=lambda v: v["ts"])
        reason = (f"rule '{top['rule']}' (sev {rule_sev})" if rule_sev else "cluster only")
        if n >= minsrc:
            reason += f" + {n} sources within {self.cfg['cluster_window_min']}min"
        return {"score": score, "cat": cat, "reason": reason, "n": n, "rep": rep, "sources": list(srcs.values()),
                "toks": sorted(frozenset().union(*[frozenset(v["toks"]) for v in g])), "ids": [v["id"] for v in g],
                "newest": max(v["ts"] for v in g), "sev": rule_sev, "rule": top["rule"] if rule_sev else ""}

    # ---- dedupe vs prior alerts
    def matches_alerted(self, rep: dict) -> bool:
        gen = {"bitcoin", "btc", "crypto", "market", "price", "bitcoin's", "million", "billion"}
        rt = set(rep["toks"]) - gen if "toks" in rep else set(tokens(rep["title"])) - gen
        for a in self.alerted:
            u = a.get("url", "")
            if u and u == rep.get("url"):
                return True
            at = set(tokens(a.get("title", ""))) - gen
            if len(rt & at) >= 3:
                return True
        return False

    def is_suppressed(self, c: dict, now: float) -> bool:
        ctoks = frozenset(c["toks"])
        ids = set(c["ids"])
        match = [s for s in self.state["sent"] if now - s["ts"] <= 24 * 3600
                 and (ids & set(s["ids"]) or same_story(ctoks, frozenset(s["toks"])))]
        if match:
            last = max(match, key=lambda s: (s["score"], s["ts"]))
            lastt = max(s["ts"] for s in match)
            if c["score"] >= last["score"] + 2 and now - lastt > 30 * 60:
                c["reason"] += f" [escalated from {last['score']}]"
                return False
            return True
        # same-rule cooldown (ongoing-war style repeats), except top-severity rules
        # Same-rule cooldown (6h): only if the new cluster is actually about the same story
        # (same_story, or >=3 shared tokens). Stops "NSA urges..." copycats from re-waking,
        # but a Kyiv missile and a Riyadh missile can both fire. +2 score still escalates.
        if c.get("rule"):
            ctoks = frozenset(c["toks"])
            rs = []
            for rec in self.state["sent"]:
                if rec.get("rule") != c["rule"] or now - rec["ts"] >= 6 * 3600:
                    continue
                stoks = frozenset(rec["toks"])
                if same_story(ctoks, stoks) or len(ctoks & stoks) >= 3:
                    rs.append(rec)
            if rs and c["score"] < max(r["score"] for r in rs) + 2:
                return True
        return False

    # ---- main decision
    def threshold(self, now: float) -> int:
        h = dt.datetime.fromtimestamp(now, TZ).hour
        return self.cfg["night_threshold"] if h < 6 else self.cfg["day_threshold"]

    def candidates(self, now: float) -> list[dict]:
        thr = self.threshold(now)
        fresh = self.cfg["fresh_max_min"] * 60
        out = []
        for g in self.clusters(now):
            c = self.score_cluster(g)
            if c["score"] < thr or now - c["newest"] > fresh:
                continue
            if self.matches_alerted(c["rep"]):
                continue
            if self.is_suppressed(c, now):
                continue
            out.append(c)
        out.sort(key=lambda c: (-c["score"], c["newest"]))
        return out

    def to_payload_item(self, c: dict) -> dict:
        rep = c["rep"]
        return {
            "category": c["cat"] if c["cat"] in ("crypto", "macro", "geopolitics", "tech") else "macro",
            "severity": c["score"], "reason": c["reason"], "title": rep["title"], "source": rep["source"],
            "url": rep["url"], "published_utc": iso(rep["ts"]), "cluster_sources": c["sources"],
        }

    def decide(self, now: float, numeric: list[dict]) -> tuple[list[dict], list[dict]]:
        """-> (payload_items, cluster_records_to_mark_sent).  Applies gap/cap rules."""
        thr = self.threshold(now)
        cands = self.candidates(now)
        cands = [c for c in cands if c["score"] >= thr]
        num = [n for n in numeric if n["score"] >= thr]
        if not cands and not num:
            return [], []
        top = max([c["score"] for c in cands] + [n["score"] for n in num])
        critical = top >= self.cfg["critical_score"]
        wakes = [w for w in self.state["wakes"] if now - w < 24 * 3600]
        self.state["wakes"] = wakes
        if not critical:
            if wakes and now - wakes[-1] < self.cfg["min_gap_min"] * 60:
                return [], []
            if len(wakes) >= self.cfg["max_wakes_per_day"]:
                return [], []
        entries = [(n["score"], 0, n, None) for n in num] + [(c["score"], 1, self.to_payload_item(c), c) for c in cands]
        entries.sort(key=lambda e: (-e[0], e[1]))
        entries = entries[: self.cfg["max_items"]]
        payload, marks = [], []
        for _, _, item, c in entries:
            item = {k: v for k, v in item.items() if not k.startswith("_") and k != "score"}
            payload.append(item)
            if c is not None:
                marks.append(c)
        return payload, marks

    def mark_sent(self, marks: list[dict], numeric: list[dict], payload_numeric_titles: set[str], now: float) -> None:
        for c in marks:
            self.state["sent"].append({"ts": now, "score": c["score"], "toks": c["toks"][:40], "ids": c["ids"],
                                       "title": c["rep"]["title"], "rule": c.get("rule", "")})
        ns = self.state["numeric"]
        for n in numeric:
            if n["title"] in payload_numeric_titles:
                ns[n["_nkey"]] = {"ts": now, "mv": n["_nmv"]}
        self.state["wakes"].append(now)
        self.state["sent"] = [s for s in self.state["sent"] if now - s["ts"] < 24 * 3600][-200:]

    def baseline_mark(self, now: float) -> int:
        """First run: record every current cluster at/above the day threshold as already sent."""
        n = 0
        for g in self.clusters(now):
            c = self.score_cluster(g)
            if c["score"] >= self.cfg["day_threshold"]:
                self.state["sent"].append({"ts": now, "score": c["score"], "toks": c["toks"][:40], "ids": c["ids"],
                                           "title": c["rep"]["title"], "baseline": True, "rule": c.get("rule", "")})
                n += 1
        return n

# --------------------------------------------------------------------------- config / secret / delivery
def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        cfg.update(json.loads(CONFIG_PATH.read_text()))
    except FileNotFoundError:
        atomic_write(CONFIG_PATH, DEFAULT_CONFIG)
        os.chmod(CONFIG_PATH, 0o644)
    except Exception as e:
        log.warning("bad signal_config.json (%s); using defaults", type(e).__name__)
    return cfg

def load_secret() -> bytes:
    return env_secret()

def sign_body(secret: bytes, body: bytes, t: int) -> str:
    mac = hmac.new(secret, f"{t}.".encode("ascii") + body, hashlib.sha256)
    return f"t={t},v1={mac.hexdigest()}"

def post_webhook(url: str, body: bytes) -> int:
    secret = load_secret()
    last: Optional[BaseException] = None
    for delay in (0, 1, 2, 4, 8):
        if delay:
            time.sleep(delay)
        t = int(time.time())
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Signature": sign_body(secret, body, t), "User-Agent": "signal-scanner/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
                r.read()
                return r.getcode()
        except urllib.error.HTTPError as e:
            if e.code >= 500 or e.code == 429:
                last = e
                log.warning("webhook HTTP %s; retry", e.code)
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = e
            log.warning("webhook network error %s; retry", type(e).__name__)
    raise last or RuntimeError("webhook failed")

def load_alerted() -> list[dict]:
    try:
        d = json.loads(ALERTED_PATH.read_text())
        return d.get("items", [])
    except Exception:
        return []

# --------------------------------------------------------------------------- scanning
def fetch_feed(feed: dict) -> tuple[str, Optional[list[dict]], str]:
    try:
        return feed["name"], parse_feed(http_get(feed["url"]), feed), ""
    except Exception as e:
        return feed["name"], None, type(e).__name__ + (f" {e.code}" if isinstance(e, urllib.error.HTTPError) else "")

def active_feeds(cfg: dict) -> list[dict]:
    dis = set(cfg.get("disabled_feeds", []))
    return [f for f in FEEDS + list(cfg.get("extra_feeds", [])) if f["name"] not in dis]

def scan_feeds(feeds: list[dict], health: dict, now: float, force: bool = False) -> list[dict]:
    def is_due(f: dict) -> bool:
        h = health.get(f["name"], {})
        if not force and now < h.get("backoff_until", 0):
            return False
        return force or now - h.get("last", 0) >= f.get("every", 240) - 15
    due = [f for f in feeds if is_due(f)]
    log.info("scanning %d/%d due feeds", len(due), len(feeds))
    items: list[dict] = []
    byname = {f["name"]: f for f in feeds}
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for name, res, err in ex.map(fetch_feed, due):
            h = health.setdefault(name, {})
            h["last"] = now
            if res is None:
                h["fails"] = h.get("fails", 0) + 1
                h["err"] = err
                # Exponential backoff on 429/503, especially Google News (shared quota).
                if "429" in err or "503" in err:
                    mins = min(15 * (2 ** min(h["fails"] - 1, 3)), 120)  # 15, 30, 60, 120
                    until = now + mins * 60
                    h["backoff_until"] = until
                    if byname.get(name, {}).get("gnews"):
                        for f2 in feeds:
                            if f2.get("gnews"):
                                health.setdefault(f2["name"], {})["backoff_until"] = max(
                                    health[f2["name"]].get("backoff_until", 0), until)
                    log.warning("feed %s failed (%s) x%d; backing off %d min", name, err, h["fails"], mins)
                elif h["fails"] in (1, 5, 20) or h["fails"] % 100 == 0:
                    log.warning("feed %s failed (%s) x%d", name, err, h["fails"])
            else:
                if h.get("fails"):
                    log.info("feed %s recovered after %d failures", name, h["fails"])
                h["fails"] = 0
                h["err"] = ""
                h["backoff_until"] = 0
                h["n"] = len(res)
                items.extend(res)
    return items

def setup_logging(console: bool = False) -> None:
    log.setLevel(logging.INFO)
    h = RotatingFileHandler(LOG_PATH, maxBytes=1_000_000, backupCount=3)
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    if console:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(sh)

def load_state() -> dict:
    try:
        return json.loads(STATE_PATH.read_text())
    except Exception:
        return {}

def cycle(eng: Engine, cfg: dict, now: float, force_feeds: bool = False) -> None:
    state = eng.state
    health = state.setdefault("health", {})
    first = not state.get("baselined")
    items = scan_feeds(active_feeds(cfg), health, now, force=force_feeds or first)
    new = eng.ingest(items, now)
    eng.rescore()
    eng.alerted = load_alerted()
    price, numeric = numeric_signals(state, cfg, now)
    if first:
        n = eng.baseline_mark(now)
        state["baselined"] = now
        log.info("baseline: %d items buffered, %d clusters pre-marked, feeds ok=%d/%d; no wake",
                 len(state["items"]), n, sum(1 for h in health.values() if not h.get("fails")), len(health))
        return
    payload_items, marks = eng.decide(now, numeric)
    log.info("cycle: new=%d buffer=%d numeric=%d -> %d signal(s)", new, len(state["items"]), len(numeric), len(payload_items))
    if not payload_items:
        return
    payload = {"event_type": "news_signal", "generated_at_utc": iso(now),
               "btc_price": price, "items": payload_items}
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    num_titles = {i["title"] for i in payload_items}
    url = "" if DRY_RUN else webhook_url("WEBHOOK_URL_SIGNAL")
    rec = {"at_local": dt.datetime.fromtimestamp(now, TZ).isoformat(timespec="seconds"), "payload": payload}
    if not url:
        with DRYRUN_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        log.info("DRY-RUN would wake with %d item(s): %s", len(payload_items),
                 " | ".join(f"[{i['category']} {i['severity']}] {i['title'][:90]}" for i in payload_items))
        eng.mark_sent(marks, numeric, num_titles, now)
        return
    try:
        status = post_webhook(url, body)
        log.info("webhook posted HTTP %s with %d item(s)", status, len(payload_items))
        with SENT_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        eng.mark_sent(marks, numeric, num_titles, now)
    except Exception as e:
        log.error("webhook post failed: %s", type(e).__name__)   # items stay unsent -> retried next cycle

def run_daemon() -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    lock = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("signal_scanner already running", file=sys.stderr)
        sys.exit(0)
    PID_PATH.write_text(str(os.getpid()) + "\n")
    setup_logging()
    log.info("signal_scanner started pid=%d", os.getpid())
    state = load_state()
    eng = Engine(load_config(), state)
    while True:
        t0 = time.time()
        try:
            cfg = load_config()
            eng.cfg = cfg
            cycle(eng, cfg, t0)
            atomic_write(STATE_PATH, state)
        except Exception as e:
            log.exception("cycle error: %s", type(e).__name__)
        time.sleep(max(20, load_config().get("poll_sec", 240) - (time.time() - t0)))

# --------------------------------------------------------------------------- backtest / tests
def backtest(hours: float = 24) -> None:
    cfg = load_config()
    now = time.time()
    feeds = active_feeds(cfg)
    health: dict = {}
    items = scan_feeds(feeds, health, now, force=True)
    print(f"feeds ok: {sum(1 for h in health.values() if not h.get('fails'))}/{len(health)}; items fetched: {len(items)}")
    for n, h in sorted(health.items()):
        print(f"  {'OK ' if not h.get('fails') else 'ERR'} {n:24s} n={h.get('n','-')} {h.get('err','')}")
    items = [i for i in items if i["ts"]]
    items.sort(key=lambda i: i["ts"])
    start = now - hours * 3600
    eng = Engine(cfg, {})
    eng.alerted = []                      # backtest ignores alerted.json
    step = 240
    t = max(start, items[0]["ts"]) if items else start
    fired = 0
    while t <= now:
        batch = [i for i in items if t - step < i["ts"] <= t]
        eng.ingest(batch, t)
        pay, marks = eng.decide(t, [])
        if pay:
            fired += 1
            eng.mark_sent(marks, [], set(), t)
            lt = dt.datetime.fromtimestamp(t, TZ).strftime("%m-%d %H:%M")
            print(f"\nWAKE {lt} MT ({len(pay)} items)")
            for i in pay:
                print(f"  [{i['category']:11s} {i['severity']}] {i['title'][:110]}  <{i['source']}; {len(i['cluster_sources'])} src> {i['reason']}")
        t += step
    print(f"\nwakes in last {hours:g}h (3 of ~24h feed history may be partial): {fired}")

def self_test() -> None:
    assert amount_usd("hack drains $62 million") == 62e6 and amount_usd("$1.2B") == 1.2e9 and amount_usd("$309M liquidated") == 309e6
    assert index_drop_pct("Nasdaq tumbles 2.4% as tech sells off") == 2.4
    s = lambda t: score_title(t, "", "general")
    assert s("Exchange X halts withdrawals after $80 million hack")[0] == 9
    assert s("Fed cuts interest rates by 25 basis points")[0] == 7
    assert s("Fed could cut interest rates in March")[0] <= 5
    assert s("Israel launches missile strike on Iran")[0] >= 8
    assert s("Black Friday deals: best laptop")[0] == 0
    assert s("Bitcoin price prediction: will BTC hit $100K?")[0] <= 3
    assert s("NSA Urges Immediate Switch to Post-Quantum Cryptography After AI Discoveries")[0] == 9
    assert s("Bitcoin crashes to $56K as US agencies warn of new cryptography threat")[0] >= 8
    assert s("Metaplanet deposited 2,100 BTC to Coinbase Prime")[0] == 9
    assert s("Bitcoin Sell-Off Triggers $309 million in Crypto Long Liquidations")[0] >= 7
    assert amount_btc("Transfers 2,100 Bitcoin to Coinbase Prime") == 2100
    assert s("ApeChain halts operations after $9.87 million ApeCoin exploit")[0] < 9
    assert s("XRP News Today: XRPL Fast-Tracks Post-Quantum Security Plan After NSA Advisory")[0] <= 6
    assert s("New RFMF Bill to guard against future coup")[0] < 7
    assert s("Iran's Trump Assassination Fear Rocks White House")[0] < 7
    assert s("Police Blotter: Assault to commit mayhem, invasion of privacy")[0] == 0
    assert s("FBI Identifies Indian Official In Sikh Leader Assassination Plot")[0] < 7
    a, b = tokens("Trump announces new tariffs on Chinese imports"), tokens("New tariffs on Chinese imports announced by Trump")
    assert same_story(a, b)
    assert not same_story(tokens("Apple unveils new iPhone"), tokens("Nvidia unveils new chip"))
    assert norm_source("The Wall Street Journal") == "wsj" and norm_source("Bloomberg.com") == "bloomberg"
    # engine: cluster of 4 sources with rule fires; same story not resent
    cfg = dict(DEFAULT_CONFIG)
    eng = Engine(cfg, {})
    now = time.time()
    mk = lambda src, title, off: {"title": title, "url": f"https://{src}.com/{abs(hash(title+src))}", "source": src, "src": norm_source(src),
                                  "ts": now - off, "summary": "", "feed": "t", "fcat": "geopolitics"}
    eng.ingest([mk(x, "Israel and Hamas agree to ceasefire deal after talks", 300 + i * 60) for i, x in enumerate(["Reuters", "BBC", "CNN", "Sky"])], now)
    pay, marks = eng.decide(now, [])
    assert pay and pay[0]["category"] == "geopolitics", pay
    eng.mark_sent(marks, [], set(), now)
    eng.state["wakes"] = []
    pay2, _ = eng.decide(now + 600, [])
    assert not pay2, pay2
    print("self-test OK")

def main() -> None:
    if "--self-test" in sys.argv:
        self_test()
    elif "--backtest" in sys.argv:
        hrs = float(sys.argv[sys.argv.index("--hours") + 1]) if "--hours" in sys.argv else 24
        backtest(hrs)
    elif "--once" in sys.argv:
        setup_logging(console=True)
        st = load_state()
        eng = Engine(load_config(), st)
        cycle(eng, eng.cfg, time.time())
        atomic_write(STATE_PATH, st)
    else:
        run_daemon()

if __name__ == "__main__":
    main()
