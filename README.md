# btc-monitor

Always-on BTC monitors that run on GitHub Actions (one workflow, cron `*/5 * * * *`).
Each run executes four monitors once, in parallel, then saves their state to the `state` branch.
Nothing here calls an LLM; a signed webhook is posted only when a threshold is crossed.

| monitor | script | what it does |
|---|---|---|
| price | `scripts/watcher.py --once --loop-sec 225` | polls Coinbase BTC-USD 1-minute candles every 60s for ~4 min; alerts on a >=1% move inside 5 candles (30 min same-direction cooldown). Looks back to the previous poll so a spike between delayed runs is still caught. |
| addr | `scripts/addr_watcher.py --once` | sweeps the ~119 addresses in `data/addresses.json` (mempool.space, blockstream.info fallback), alerts on a confirmed external transfer > 100 BTC; internal exchange shuffles are logged but not posted. |
| signal | `scripts/signal_scanner.py --once` | scans ~36 free news/RSS feeds plus Coinbase / alternative.me / mempool.space, scores and clusters stories, posts only above the threshold. |
| flow | `scripts/exchange_flow.py --once` | polls CoinGlass exchange balances, computes ~1h net inflow from its own snapshots, alerts on >=3,000 BTC at one exchange or >=5,000 BTC in total. |

## Secrets (Settings > Secrets and variables > Actions)
`WEBHOOK_SECRET` (HMAC key), `WEBHOOK_URL_PRICE`, `WEBHOOK_URL_ADDR` (also used for exchange flow), `WEBHOOK_URL_SIGNAL`.
None of these (nor any API key) is stored in the repo or in the `state` branch.
Repo variable `MONITOR_ENABLED=true` turns the scheduled runs on (manual runs always work).

## State
`state` branch, force-pushed as a single commit after every run: `state.json` (price cooldown), `addr_state.json`,
`signal_state.json`, `exchange_flow_state.json`, `run_status.json`. A run never overlaps another (`concurrency`).

## Manual run
Actions > btc-monitor > Run workflow. `dry_run` (default on) polls every source but posts nothing and saves nothing.

## Local
`python3 run_once.py` with `BTC_STATE_DIR`, `DRY_RUN=1`, and the env vars above (any dummy 64-hex secret for a dry run).

## 60-day schedule disable
GitHub may auto-disable scheduled workflows on a public repository after 60 days
with no activity on the default branch (a push to `state` may not count). A monthly
`keepalive` workflow commits `.keepalive` on `main` to reset that clock. If the
workflow ever shows as `disabled_inactivity`, re-enable it from the Actions tab
(or `gh workflow enable monitor.yml`).
