# MUSE AI COMPANY Backend

Free US-region (Virginia) backend. Sandbox shop/orders plus Muse24 cloud
Income Management Module. $0 budget, stdlib only, no secrets in repo,
no real-money payments.

## Shop endpoints (unchanged)
`/health`, `/api/status`, `/api/products`, `POST /api/orders`,
`GET /api/orders/<id>` (sandbox orders, Neon Postgres when
`DATABASE_URL` is set).

## Cloud income endpoints (`income_cloud.py`)
Reads (public, no secrets/personal data):
- `GET /api/income/health` — receiver mode, scheduler last runs, queue
  counts, free-tier quota, persistence warning, Dhaka time
- `GET /api/income/dashboard` — earnings by type (separate), top
  opportunities, platforms, queue, paused/stopped, budget $0
- `GET /api/income/opportunities?verdict=build&page=1&per_page=10`
  (37 verified opportunities in `income_opportunities.json`)
- `GET /api/income/earnings`, `/api/income/report`
  (today/weekly/monthly/lifetime), `/api/income/jobs`,
  `/api/income/leads`, `/api/income/backup`
- `GET /api/income/sections/<key>` — all 19 control-panel sections with
  real data, blockers and next action

Writes (header `X-Income-Admin` must match env `INCOME_ADMIN_TOKEN`;
if the env var is unset, writes return 503 disabled — never open):
- `POST /api/income/jobs` — enqueue `discover|research|report|
  content_draft|health|backup` with unique `dedupe_key`
- `POST /api/income/run-due` — process due + missed (overdue) jobs
- `POST /api/income/sync` — phone sync, deduped ledger/queue push
- `POST /api/income/pause|resume|stopall`

Job queue is persistent in Neon (`income_jobs`, `income_ledger`,
`income_leads`, `income_state`, `income_opportunities`) when
`DATABASE_URL` is set; otherwise in-memory with `persistence: "none"`.
Scheduler (Asia/Dhaka, slot dedupe keys, missed-job recovery on wake):
6h discovery (RSS leads UNVERIFIED, daily fetch cap), 09:00 research,
22:00 report, daily backup snapshot. Render free tier sleeps when idle —
**no artificial keep-alive traffic is generated**; missed slots recover
on the next wake (Apps Script scheduler or any authorized request).
Note: an older external keep-alive ping cron exists in the owner's
automation — it should be retired to respect free-hosting restrictions;
this service does not depend on it.

## Telegram receiver rule (only one receiver)
Cloud never calls `getUpdates` and never sets a webhook. Default
`TELEGRAM_RECEIVER=phone`: the phone runner for @Museaiagent11_bot is
the single update receiver. Cloud Telegram *sending* (22:00 report)
only happens when the owner sets `TG_TOKEN` + `TG_CHAT` in Render env.

## Env vars (owner sets in Render, never in repo/chat)
- `DATABASE_URL` — Neon Postgres (already used for orders)
- `INCOME_ADMIN_TOKEN` — enables income write endpoints + phone sync push
- `TG_TOKEN`, `TG_CHAT` — optional, enables 22:00 report sending
- `TELEGRAM_RECEIVER` — `phone` (default) or `cloud` (label only here;
  this module still never polls)

## Deploy / rollback
Deploy: push to the existing GitHub repo (`partycasino7777-ai/
muse-ai-backend`) → Render auto-deploys the Docker service. Verify
`/health`, then `/api/income/health`.
Rollback: restore `app.py`/`render.yaml`/`README.md` from the pre-cloud
backup (`backup-2026-12-28-pre-cloud/`, SHA256-verified) and redeploy;
income endpoints simply stop being served, shop/orders unaffected.

## Cloud Telegram webhook receiver (2026-12-28, code-ready, not deployed)
`telegram_webhook.py` migrates @Museaiagent11_bot receiving from phone
polling to a secure cloud webhook — same bot, no new bot, exactly one
receiver at any time.
- `POST /telegram/webhook` — requires header
  `X-Telegram-Bot-Api-Secret-Token` == env `TELEGRAM_WEBHOOK_SECRET`
  (503 when env unset, 401 on mismatch). `update_id` dedupe is
  persistent (Neon `income_processed_updates`). Always 200 after
  handling. Public: `/start /help /shop` (Mini App button)
  `/paysupport`. Owner-only (`TG_CHAT`): `/income` + all income
  commands + `inc:<key>` callbacks for all 19 sections, opportunities
  pagination, pause/resume/stopall state change.
- Phone commands (`/status /battery /storage /pending /tick /disable
  /enable /forcestop /uninstall /pause /resume`) are queued as
  persistent `income_phone_actions` for the phone sync client;
  `/uninstall` is RED — owner approve button in cloud before queueing.
  Phone executes with the same allowlist/exclusions (Nagad/bKash
  excluded) and reports results via `POST /api/income/sync`
  (`phone_action_results`; response carries `pending_phone_actions`).
- Admin (`X-Income-Admin`): `POST /api/telegram/setup-webhook`
  (setWebhook, secret token, allowed_updates message/callback_query,
  drop_pending_updates=false), `POST /api/telegram/rollback-webhook`
  (deleteWebhook), `GET /api/telegram/status` (getWebhookInfo +
  table counts; never returns token/secret).

Migration order: deploy → owner sets Render env `TG_TOKEN`, `TG_CHAT`,
`TELEGRAM_WEBHOOK_SECRET`, `INCOME_ADMIN_TOKEN` (optional
`PUBLIC_BASE_URL`, default https://muse-ai-backend-mnma.onrender.com)
→ admin setup-webhook (phone getUpdates then returns 409; phone runner
logs it and switches to sync-only, or set `PHONE_POLLING=0`) → verify
`/income` with phone offline → rollback = admin rollback-webhook +
restart phone runner (polling resumes).
Env additions: `TELEGRAM_WEBHOOK_SECRET`, `PUBLIC_BASE_URL`.
`TELEGRAM_RECEIVER=cloud` labels the mode; receiving is webhook-only,
cloud never polls getUpdates.

Permanent storage: Neon tables now also cover `income_campaigns`,
`income_user_settings`, `income_activity_logs`,
`income_backup_snapshots`, `income_processed_updates`,
`income_phone_actions` (plus jobs/ledger/leads/state/opportunities).
No data depends on Render's temporary filesystem; without
`DATABASE_URL` everything is in-memory and health says
`persistence: "none"` with table counts. Daily backup job writes a
snapshot row; `GET /api/income/backup` returns the latest.
