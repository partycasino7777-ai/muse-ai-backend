"""Muse24 cloud Income Management Module for the existing Render backend.

Cloud-first, phone-independent, $0, stdlib only. Telegram receiving is
handled by telegram_webhook.py (POST /telegram/webhook, secret-token
verified) once the owner sets TG_TOKEN/TG_CHAT/TELEGRAM_WEBHOOK_SECRET
in the host env and calls the admin setup-webhook endpoint; until then
the phone runner remains the only receiver (TELEGRAM_RECEIVER=phone).
Exactly one receiver is ever active: setWebhook makes phone getUpdates
return 409, and the phone runner then switches to sync-only mode.

Storage: Neon Postgres (DATABASE_URL, HTTP SQL, parameterized) when set;
otherwise in-memory with persistence="none" warnings (free-tier sleep
loses memory, so scheduled slots use dedupe keys and missed jobs are
recovered on wake/startup/run-due). No artificial keep-alive traffic:
the scheduler tolerates Render free-tier sleep instead of pinging.

Writes require X-Income-Admin matching env INCOME_ADMIN_TOKEN; when the
env var is unset, writes are disabled (503), never open.
"""
import hmac, json, os, threading, time
import urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
    DHAKA = ZoneInfo("Asia/Dhaka")
except Exception:
    DHAKA = timezone(timedelta(hours=6), "Asia/Dhaka")

START = time.time()
TYPES = ("estimated", "confirmed", "withdrawable", "withdrawn")
JOB_TYPES = ("discover", "research", "report", "content_draft", "health", "backup")
RSS_QUERIES = ["creator monetization OR publisher program",
               "affiliate program Bangladesh OR sponsorship",
               "Telegram mini apps monetization"]
RSS_DAILY_CAP = 30
SECTION_KEYS = ["dashboard", "research", "discover", "ads", "social", "channel",
                "group", "bot", "affiliate", "content", "traffic", "earnings",
                "withdrawal", "settings", "autofix", "system", "pause",
                "resume", "stopall"]

_SEED_OPPS = [
    {"platform": "Gumroad", "category": "Digital products", "verdict": "build", "fit_score": 4,
     "bangladesh_status": "verified BD BDT bank payout", "min_withdrawal": "3500 BDT staged / $100 until enabled [U detail]",
     "payout_methods": "BD bank (BDT)", "owner_next_step": "Owner: create Gumroad account + BD bank/ID"},
    {"platform": "Telegram Stars shop sales", "category": "Telegram monetization", "verdict": "build", "fit_score": 4,
     "bangladesh_status": "shop live; cashout BD/Fragment [U]", "min_withdrawal": "~1000 Stars [U]; 21d hold",
     "payout_methods": "Stars; Fragment/TON [U]", "owner_next_step": "Owner: check Stars balance/withdraw + enable 2SV"},
    {"platform": "Daraz Affiliate", "category": "Affiliate", "verdict": "accept", "fit_score": 4,
     "bangladesh_status": "verified BD", "min_withdrawal": "BDT 2500",
     "payout_methods": "payout channel [U]", "owner_next_step": "Owner: join Daraz Affiliate"},
    {"platform": "Fiverr seller services", "category": "Services", "verdict": "build", "fit_score": 4,
     "bangladesh_status": "BD seller [U detail]", "min_withdrawal": "$20 Payoneer min",
     "payout_methods": "Payoneer", "owner_next_step": "Owner: create Fiverr seller account, publish gigs"},
    {"platform": "YouTube Partner Program", "category": "Video monetization", "verdict": "build", "fit_score": 3,
     "bangladesh_status": "verified BD", "min_withdrawal": "$100",
     "payout_methods": "AdSense wire", "owner_next_step": "Owner: phone verify; agent: daily Shorts"},
]
_PLATFORMS = [
    {"platform": "Telegram shop @Museaiagent11_bot", "account_status": "live",
     "monetization_status": "Stars sales in Mini App; affiliate program not created",
     "payment_method": "Telegram Stars", "threshold": "~1000 Stars cashout [U]",
     "next_action": "Owner: Stars withdraw check + 2SV + affiliate program"},
    {"platform": "Gumroad", "account_status": "not_created", "monetization_status": "not_started",
     "payment_method": "BD bank BDT", "threshold": "3500 BDT staged",
     "next_action": "Owner: create account + BD bank/ID"},
    {"platform": "Daraz Affiliate", "account_status": "not_created", "monetization_status": "not_started",
     "payment_method": "payout channel [U]", "threshold": "BDT 2500",
     "next_action": "Owner: join affiliate program"},
    {"platform": "Fiverr seller", "account_status": "not_created", "monetization_status": "not_started",
     "payment_method": "Payoneer", "threshold": "$20",
     "next_action": "Owner: create seller account, publish gig drafts"},
    {"platform": "YouTube Golpo Karkhana", "account_status": "live ~11 subs",
     "monetization_status": "not_monetized; phone verify blocked",
     "payment_method": "AdSense wire", "threshold": "1000 subs + 4000h or 10M Shorts/90d; $100",
     "next_action": "Owner: phone verify; agent: daily Shorts"},
    {"platform": "Facebook Page/profile", "account_status": "unknown",
     "monetization_status": "unknown [U]", "payment_method": "bank/wire [U]",
     "threshold": "$25/$100 [U]", "next_action": "Owner: check monetization dashboard"},
]

_lock = threading.RLock()
_store = None


def now_dhaka():
    return datetime.now(DHAKA)


def _today():
    return now_dhaka().strftime("%Y-%m-%d")


def _load_opportunities():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "income_opportunities.json")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        rows = data.get("opportunities") or []
        if rows:
            return rows
    except (OSError, ValueError):
        pass
    return [dict(r) for r in _SEED_OPPS]


def _fresh_store():
    today = _today()
    return {
        "opportunities": _load_opportunities(),
        "platforms": [dict(p) for p in _PLATFORMS],
        "ledger": [{"date": today, "platform": "OPENING", "type": t, "amount": 0.0,
                    "currency": "USD", "reference": f"opening-{today}",
                    "notes": "Opening balance = 0. Confirmed earnings are $0."}
                   for t in TYPES],
        "leads": [], "jobs": [], "queue": [],
        "campaigns": [], "user_settings": {}, "activity_logs": [],
        "backup_snapshots": [], "processed_updates": [], "phone_actions": [],
        "state": {"paused": False, "stopped": False, "publishing_enabled": False,
                  "budget_cap_usd": 0, "last_runs": {}, "errors": [],
                  "quota": {"rss_fetches": 0, "rss_date": today, "jobs_run": 0},
                  "last_report": None, "backup_snapshot": None,
                  "last_sync": None},
    }


# --- Neon persistence (parameterized HTTP SQL, same pattern as app.py) ---
def _database_url():
    return os.environ.get("DATABASE_URL", "")


def _neon_sql(query, params=None):
    url = _database_url()
    host = urllib.parse.urlparse(url).hostname
    req = urllib.request.Request(
        f"https://{host}/sql",
        data=json.dumps({"query": query, "params": params or []}).encode(),
        headers={"Content-Type": "application/json",
                 "Neon-Connection-String": url})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read() or b"{}")


_TABLES = {"income_jobs": "dedupe_key", "income_ledger": "ref",
           "income_leads": "title", "income_state": "k",
           "income_opportunities": "platform",
           "income_campaigns": "id", "income_user_settings": "k",
           "income_activity_logs": "id", "income_backup_snapshots": "id",
           "income_processed_updates": "update_id",
           "income_phone_actions": "id"}


def _db_init():
    if not _database_url():
        return False
    for table, pk in _TABLES.items():
        _neon_sql(f"CREATE TABLE IF NOT EXISTS {table} "
                  f"({pk} TEXT PRIMARY KEY, data JSONB, updated_at TIMESTAMPTZ DEFAULT now())")
    return True


def _db_upsert(table, pk_value, data):
    if not _database_url():
        return False
    pk = _TABLES[table]
    _neon_sql(f"INSERT INTO {table} ({pk},data) VALUES ($1,$2::jsonb) "
              f"ON CONFLICT ({pk}) DO UPDATE SET data=$2::jsonb, updated_at=now()",
              [str(pk_value), json.dumps(data)])
    return True


def _db_rows(table):
    rows = _neon_sql(f"SELECT data FROM {table}").get("rows") or []
    out = []
    for r in rows:
        d = r.get("data")
        out.append(json.loads(d) if isinstance(d, str) else d)
    return [d for d in out if isinstance(d, dict)]


def store():
    """Initialized store; loads Neon rows when DATABASE_URL is set."""
    global _store
    with _lock:
        if _store is not None:
            return _store
        _store = _fresh_store()
        if _database_url():
            try:
                _db_init()
                jobs = _db_rows("income_jobs")
                ledger = _db_rows("income_ledger")
                leads = _db_rows("income_leads")
                opps = _db_rows("income_opportunities")
                states = _db_rows("income_state")
                for key, table in (("campaigns", "income_campaigns"),
                                   ("activity_logs", "income_activity_logs"),
                                   ("backup_snapshots", "income_backup_snapshots"),
                                   ("processed_updates", "income_processed_updates"),
                                   ("phone_actions", "income_phone_actions")):
                    rows = _db_rows(table)
                    if rows:
                        _store[key] = rows
                for row in _db_rows("income_user_settings"):
                    if row.get("k") == "main" and isinstance(row.get("settings"), dict):
                        _store["user_settings"] = row["settings"]
                if jobs:
                    _store["jobs"] = jobs
                if ledger:
                    _store["ledger"] = ledger
                if leads:
                    _store["leads"] = leads
                if opps:
                    _store["opportunities"] = opps
                for s in states:
                    if s.get("k") == "main" and isinstance(s.get("state"), dict):
                        _store["state"].update(s["state"])
                _store["persistence"] = "postgres"
            except Exception as e:  # degrade honestly, never crash the API
                _store["persistence"] = "memory"
                _store["state"]["errors"].append(
                    f"neon load failed: {type(e).__name__}")
        else:
            _store["persistence"] = "none"
        return _store


def reset_store():
    """Test helper: drop in-memory store (does not touch Neon)."""
    global _store
    with _lock:
        _store = None
    return store()


def _persist_state():
    s = store()
    try:
        _db_upsert("income_state", "main", {"k": "main", "state": s["state"]})
    except Exception:
        pass


def _persist_job(job):
    try:
        _db_upsert("income_jobs", job["dedupe_key"], job)
    except Exception:
        pass


def _persist(table, pk_value, row):
    try:
        return _db_upsert(table, pk_value, row)
    except Exception:
        return False


def log_activity(kind, detail=""):
    """Append an activity-log row (persisted to Neon when configured).
    Never log secrets/tokens; detail is truncated."""
    s = store()
    row = {"id": f"act-{int(time.time()*1000)}-{len(s['activity_logs'])}",
           "at": now_dhaka().isoformat(), "kind": str(kind)[:60],
           "detail": str(detail)[:300]}
    with _lock:
        s["activity_logs"].append(row)
        s["activity_logs"] = s["activity_logs"][-500:]
    _persist("income_activity_logs", row["id"], row)
    return row


def table_counts():
    s = store()
    return {"jobs": len(s["jobs"]), "ledger": len(s["ledger"]),
            "leads": len(s["leads"]), "opportunities": len(s["opportunities"]),
            "campaigns": len(s["campaigns"]),
            "activity_logs": len(s["activity_logs"]),
            "backup_snapshots": len(s["backup_snapshots"]),
            "processed_updates": len(s["processed_updates"]),
            "phone_actions": len(s["phone_actions"]),
            "phone_actions_pending": sum(
                1 for a in s["phone_actions"] if a.get("status") == "pending"),
            "user_settings_keys": len(s["user_settings"])}


def claim_update(update_id):
    """True if this Telegram update_id is new (process it); False if it
    was already processed (duplicate delivery — skip). Persistent via
    Neon processed_updates when DATABASE_URL is set."""
    s = store()
    uid = str(update_id)
    with _lock:
        if any(str(u.get("update_id")) == uid for u in s["processed_updates"]):
            return False
        row = {"update_id": uid, "at": now_dhaka().isoformat()}
        s["processed_updates"].append(row)
        s["processed_updates"] = s["processed_updates"][-1000:]
    _persist("income_processed_updates", uid, row)
    return True


def enqueue_phone_action(action, args=None, dedupe_key=None, tier="GREEN"):
    """Queue a phone-specific action for the phone to execute on sync.
    Dedupe by key; RED actions must be owner-approved before queueing
    (enforced by the webhook layer)."""
    s = store()
    key = dedupe_key or f"phone:{action}:{int(time.time())}"
    with _lock:
        for a in s["phone_actions"]:
            if a.get("dedupe_key") == key:
                return a, False
        row = {"id": f"pa-{len(s['phone_actions']) + 1}-{int(time.time())}",
               "dedupe_key": key, "action": str(action)[:60],
               "args": args or {}, "tier": tier, "status": "pending",
               "created_at": now_dhaka().isoformat(), "result": None}
        s["phone_actions"].append(row)
    _persist("income_phone_actions", row["id"], row)
    log_activity("phone_action_queued", f"{action} {row['id']}")
    return row, True


def pending_phone_actions():
    return [a for a in store()["phone_actions"] if a.get("status") == "pending"]


def complete_phone_action(action_id, result):
    s = store()
    for a in s["phone_actions"]:
        if a.get("id") == action_id:
            a["status"] = "done"
            a["result"] = str(result)[:500]
            a["completed_at"] = now_dhaka().isoformat()
            _persist("income_phone_actions", a["id"], a)
            log_activity("phone_action_done", f"{a.get('action')} {action_id}")
            return a
    return None


def apply_automation(action):
    """pause | resume | stopall — shared by API + webhook. Returns state."""
    s = store()
    if action == "pause":
        s["state"]["paused"] = True
    elif action == "resume":
        s["state"]["paused"] = False
        s["state"]["stopped"] = False
    elif action == "stopall":
        s["state"]["stopped"] = True
        s["state"]["paused"] = True
    else:
        raise ValueError(f"unknown automation action {action!r}")
    _persist_state()
    log_activity("automation", f"{action} -> {status_word()}")
    return {"status": status_word(), "paused": s["state"]["paused"],
            "stopped": s["state"]["stopped"]}


def receiver_mode():
    mode = os.environ.get("TELEGRAM_RECEIVER", "phone").strip().lower()
    return mode if mode in ("phone", "cloud") else "phone"


def telegram_send_enabled():
    return bool(os.environ.get("TG_TOKEN") and os.environ.get("TG_CHAT"))


def status_word():
    st = store()["state"]
    return "STOPPED" if st.get("stopped") else "PAUSED" if st.get("paused") else "ACTIVE"


def earnings(days=None):
    totals = {t: 0.0 for t in TYPES}
    cutoff = None
    if days:
        cutoff = (now_dhaka() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
    for r in store()["ledger"]:
        t = str(r.get("type", "")).lower()
        if t not in totals:
            continue
        if cutoff and str(r.get("date", "")) < cutoff:
            continue
        try:
            totals[t] += float(r.get("amount") or 0)
        except (TypeError, ValueError):
            continue
    return {t: round(v, 2) for t, v in totals.items()}


def report():
    s = store()
    return {"date_dhaka": _today(), "status": status_word(), "budget_cap_usd": 0,
            "today": earnings(1), "weekly": earnings(7), "monthly": earnings(30),
            "lifetime": earnings(None),
            "opportunities": len(s["opportunities"]), "leads": len(s["leads"]),
            "queue": len(s["queue"]),
            "jobs": {st: sum(1 for j in s["jobs"] if j["status"] == st)
                     for st in ("pending", "running", "done", "failed")},
            "note": "Ledger only; estimated/confirmed/withdrawable/withdrawn separate. "
                    "No earnings guaranteed."}


def dashboard():
    s = store()
    top = sorted([o for o in s["opportunities"]
                  if o.get("verdict") in ("build", "accept")],
                 key=lambda o: -int(o.get("fit_score") or 0))[:5]
    return {"status": status_word(), "budget_cap_usd": 0,
            "persistence": s.get("persistence", "none"),
            "receiver": receiver_mode(),
            "telegram_send_enabled": telegram_send_enabled(),
            "earnings": earnings(None), "report": report(),
            "opportunities_count": len(s["opportunities"]), "top_opportunities": top,
            "platforms": s["platforms"], "queue_count": len(s["queue"]),
            "queue": s["queue"][:20], "leads_count": len(s["leads"]),
            "paused": bool(s["state"].get("paused")),
            "stopped": bool(s["state"].get("stopped")),
            "publishing_enabled": bool(s["state"].get("publishing_enabled"))}


def health():
    s = store()
    return {"service": "muse24-income-cloud", "status": "ok",
            "automation_status": status_word(),
            "receiver": receiver_mode(),
            "receiver_note": "Single receiver only: phone polling by default; "
                             "cloud webhook after owner sets env + admin "
                             "setup-webhook (phone then sync-only on 409).",
            "table_counts": table_counts(),
            "telegram_send_enabled": telegram_send_enabled(),
            "persistence": s.get("persistence", "none"),
            "persistence_warning": None if s.get("persistence") == "postgres" else
                "In-memory only: free-tier sleep/restart loses jobs/ledger. "
                "Set DATABASE_URL (Neon) for persistence; missed slots are "
                "recovered on wake via dedupe keys.",
            "scheduler_last_runs": s["state"].get("last_runs", {}),
            "queue_counts": {"jobs_pending": sum(1 for j in s["jobs"] if j["status"] == "pending"),
                             "jobs_failed": sum(1 for j in s["jobs"] if j["status"] == "failed"),
                             "content_queue": len(s["queue"]), "leads": len(s["leads"])},
            "quota": dict(s["state"].get("quota", {}), rss_daily_cap=RSS_DAILY_CAP,
                          note="Free-tier quota tracked locally; no artificial "
                               "keep-alive traffic is generated."),
            "uptime_seconds": int(time.time() - START),
            "time_dhaka": now_dhaka().isoformat(),
            "budget_cap_usd": 0, "confirmed_earnings_usd": earnings(None)["confirmed"]}


# --- Job queue (persistent, dedupe, missed-job recovery, backoff) ---
def enqueue(job_type, dedupe_key=None, payload=None, run_after=None):
    if job_type not in JOB_TYPES:
        raise ValueError(f"unknown job type {job_type!r}")
    s = store()
    key = dedupe_key or f"{job_type}:{int(time.time())}"
    with _lock:
        for j in s["jobs"]:
            if j["dedupe_key"] == key:
                return j, False
        job = {"id": f"job-{len(s['jobs']) + 1}-{int(time.time())}",
               "dedupe_key": key, "type": job_type, "status": "pending",
               "attempts": 0, "run_after": run_after or time.time(),
               "created_at": now_dhaka().isoformat(), "updated_at": now_dhaka().isoformat(),
               "payload": payload or {}, "result": None, "error": None}
        s["jobs"].append(job)
        _persist_job(job)
        return job, True


def _fetch_rss(query):
    url = ("https://news.google.com/rss/search?q=" +
           urllib.parse.quote(query + " when:7d") + "&hl=en-US&gl=US&ceid=US:en")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        xml = r.read().decode("utf-8", "replace")
    items = []
    for item in ET.fromstring(xml).iter("item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        if title and link.startswith("https://news.google.com/"):
            items.append((title, link))
    return items[:5]


def discover():
    s = store()
    if s["state"].get("stopped"):
        return {"skipped": "emergency stop active", "added": 0}
    if s["state"].get("paused"):
        return {"skipped": "paused", "added": 0}
    quota = s["state"].setdefault("quota", {"rss_fetches": 0, "rss_date": _today(),
                                            "jobs_run": 0})
    if quota.get("rss_date") != _today():
        quota["rss_date"] = _today()
        quota["rss_fetches"] = 0
    seen = {l.get("title") for l in s["leads"]}
    added, ok, failures = 0, 0, []
    for q in RSS_QUERIES:
        if quota.get("rss_fetches", 0) >= RSS_DAILY_CAP:
            failures.append("rss daily cap reached")
            break
        quota["rss_fetches"] = quota.get("rss_fetches", 0) + 1
        try:
            items = _fetch_rss(q)
            ok += 1
        except Exception as e:
            failures.append(f"{q}: {type(e).__name__}")
            continue
        for title, link in items:
            if title in seen:
                continue
            lead = {"found": now_dhaka().strftime("%Y-%m-%d %H:%M"), "title": title,
                    "source_link": link, "review": "UNVERIFIED"}
            s["leads"].append(lead)
            seen.add(title)
            added += 1
            try:
                _db_upsert("income_leads", title, lead)
            except Exception:
                pass
    s["state"]["last_runs"]["discover"] = now_dhaka().isoformat()
    _persist_state()
    return {"sources_ok": ok, "added": added, "leads_total": len(s["leads"]),
            "failures": failures,
            "note": "Leads are UNVERIFIED headlines, not verified offers."}


def _send_telegram_report(rep):
    if not telegram_send_enabled():
        return "stored_only: TG_TOKEN/TG_CHAT not set in host env"
    token, chat = os.environ["TG_TOKEN"], os.environ["TG_CHAT"]
    text = ("💵 Muse24 daily report " + rep["date_dhaka"] +
            f"\nStatus {rep['status']} · Budget $0"
            f"\nConfirmed ${rep['lifetime']['confirmed']:.2f} · "
            f"Withdrawable ${rep['lifetime']['withdrawable']:.2f} · "
            f"Estimated ${rep['lifetime']['estimated']:.2f}"
            f"\nOpportunities {rep['opportunities']} · Leads {rep['leads']}")
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage",
                                 data=data)
    with urllib.request.urlopen(req, timeout=20) as r:
        ok = json.loads(r.read()).get("ok")
    return "sent" if ok else "send_failed"


def execute_job(job):
    s = store()
    t = job["type"]
    if t in ("discover", "research"):
        result = discover()
        if t == "research":
            result = {"discovery": result, "dashboard_top":
                      dashboard()["top_opportunities"]}
    elif t == "report":
        rep = report()
        s["state"]["last_report"] = rep
        result = {"report": rep, "telegram": _send_telegram_report(rep)}
    elif t == "content_draft":
        key = f"draft-{_today()}"
        if any(q.get("reference") == key for q in s["queue"]):
            result = {"skipped": "draft already exists today"}
        else:
            row = {"date": _today(), "platform": "Telegram/Facebook",
                   "asset": "Daily income content draft", "copy_ref": "CONTENT-PACK-7DAY.md",
                   "status": "draft_ready", "published_url": "", "reference": key}
            s["queue"].append(row)
            result = {"draft": row, "note": "DRAFT only; publishing needs explicit authorization."}
    elif t == "health":
        result = health()
    elif t == "backup":
        snap = {"created_at": now_dhaka().isoformat(), "ledger": s["ledger"],
                "jobs": s["jobs"], "leads_count": len(s["leads"]),
                "opportunities_count": len(s["opportunities"]),
                "state": {k: v for k, v in s["state"].items()
                          if k != "backup_snapshot"}}
        s["state"]["backup_snapshot"] = snap
        snap_row = {"id": f"backup-{_today()}", "created_at": snap["created_at"],
                    "snapshot": snap}
        s["backup_snapshots"] = [b for b in s["backup_snapshots"]
                                 if b.get("id") != snap_row["id"]] + [snap_row]
        _persist("income_backup_snapshots", snap_row["id"], snap_row)
        result = {"backup_created_at": snap["created_at"],
                  "ledger_rows": len(snap["ledger"]), "jobs": len(snap["jobs"]),
                  "persisted": s.get("persistence") == "postgres"}
    else:
        raise ValueError(f"unknown job type {t}")
    log_activity("job", f"{t} executed")
    s["state"]["last_runs"][t] = now_dhaka().isoformat()
    quota = s["state"].setdefault("quota", {})
    quota["jobs_run"] = quota.get("jobs_run", 0) + 1
    _persist_state()
    return result


def run_due(now=None):
    """Process due pending jobs once. Overdue (missed while asleep) jobs
    run here — missed-job recovery. Failures back off, max 3 attempts."""
    s = store()
    now = now or time.time()
    processed = []
    with _lock:
        due = [j for j in s["jobs"]
               if j["status"] == "pending" and float(j.get("run_after") or 0) <= now]
    for job in due:
        job["status"] = "running"
        job["attempts"] = int(job.get("attempts") or 0) + 1
        job["updated_at"] = now_dhaka().isoformat()
        _persist_job(job)
        try:
            job["result"] = execute_job(job)
            job["status"] = "done"
            job["error"] = None
        except Exception as e:
            job["error"] = f"{type(e).__name__}: {e}"[:300]
            if job["attempts"] < 3:
                job["status"] = "pending"
                job["run_after"] = now + 60 * (2 ** job["attempts"])
            else:
                job["status"] = "failed"
            s["state"].setdefault("errors", []).append(
                f"{now_dhaka().strftime('%Y-%m-%d %H:%M')} job {job['type']}: {job['error']}")
            s["state"]["errors"] = s["state"]["errors"][-20:]
        job["updated_at"] = now_dhaka().isoformat()
        _persist_job(job)
        processed.append({"id": job["id"], "type": job["type"],
                          "status": job["status"], "dedupe_key": job["dedupe_key"]})
    return {"processed": processed, "count": len(processed),
            "pending": sum(1 for j in s["jobs"] if j["status"] == "pending")}


def enqueue_slots():
    """Slot jobs with date dedupe keys; safe after sleep (missed recovery,
    never duplicates). Returns created dedupe keys."""
    now = now_dhaka()
    created = []
    bucket = (now.hour // 6) * 6
    slots = [("discover", f"discover:{_today()}:{bucket:02d}"),
             ("backup", f"backup:{_today()}")]
    if now.hour >= 9:
        slots.append(("research", f"research:{_today()}:0900"))
    if now.hour >= 22:
        slots.append(("report", f"report:{_today()}:2200"))
    for job_type, key in slots:
        _, was_created = enqueue(job_type, key)
        if was_created:
            created.append(key)
    return created


_scheduler_started = False


def start_scheduler():
    global _scheduler_started
    with _lock:
        if _scheduler_started:
            return False
        _scheduler_started = True
    store()
    try:  # missed-job recovery on startup/wake
        enqueue_slots()
        run_due()
    except Exception:
        pass

    def loop():
        while True:
            time.sleep(60)
            try:
                enqueue_slots()
                run_due()
            except Exception:
                pass

    threading.Thread(target=loop, daemon=True, name="income-cloud-scheduler").start()
    return True


# --- 19 control-panel sections (real data, honest blockers) ---
def section(key):
    s = store()
    st = s["state"]
    dash = dashboard()
    base = {"key": key, "status": status_word(), "budget_cap_usd": 0,
            "confirmed_earnings_usd": earnings(None)["confirmed"]}
    if key == "dashboard":
        return dict(base, title="💰 Income Dashboard", data=dash, blockers=[],
                    next_action="Owner account steps (Gumroad/Fiverr/Daraz) unlock earning.")
    if key in ("research", "discover"):
        return dict(base, title="🌐 Internet Research" if key == "research" else "🔍 Discover Opportunities",
                    data={"leads": s["leads"][-10:], "leads_count": len(s["leads"]),
                          "opportunities_count": len(s["opportunities"]),
                          "last_runs": st.get("last_runs", {})},
                    blockers=["RSS leads are UNVERIFIED until official BD eligibility/payout check."],
                    next_action="POST /api/income/jobs {type:discover} (admin) or wait for 6h slot.")
    if key == "ads":
        states = {}
        for q in s["queue"]:
            states[q.get("status", "?")] = states.get(q.get("status", "?"), 0) + 1
        return dict(base, title="📢 Ads Management",
                    data={"queue_states": states, "publishing_enabled": bool(st.get("publishing_enabled"))},
                    blockers=["Publishing OFF by default; needs owner targets + APPROVED rows. No paid ads ($0)."],
                    next_action="Owner enables publishing + allowlisted targets on phone module.")
    if key == "social":
        return dict(base, title="📱 Social Media Management", data={"platforms": s["platforms"]},
                    blockers=["Facebook monetization eligibility unverified [U]; Instagram/TikTok no BD monetization verified."],
                    next_action="Owner Facebook monetization dashboard check.")
    if key == "channel":
        return dict(base, title="📣 Telegram Channel Manager",
                    data={"receiver": receiver_mode(), "publishing_enabled": bool(st.get("publishing_enabled"))},
                    blockers=["Channel Ads share needs ~1000 subscribers [U BD]; no allowlisted targets in cloud."],
                    next_action="Owner adds own/permitted channel targets on phone module.")
    if key == "group":
        return dict(base, title="👥 Telegram Group Manager",
                    data={"publishing_enabled": bool(st.get("publishing_enabled"))},
                    blockers=["Only groups explicitly permitting promotion; no referral spam."],
                    next_action="Owner allowlists permitted groups on phone module.")
    if key == "bot":
        return dict(base, title="🤖 Bot Monetization",
                    data={"bot": "@Museaiagent11_bot", "receiver": receiver_mode(),
                          "telegram_send_enabled": telegram_send_enabled(),
                          "shop": "https://muse-ai-company.web.app/", "services": 8},
                    blockers=["Stars cashout [U]; Binance addresses empty; orders sandbox."],
                    next_action="Owner: Stars withdraw check + 2SV + shop affiliate + public Binance addresses.")
    if key == "affiliate":
        rows = [o for o in s["opportunities"]
                if "affiliate" in (str(o.get("category", "")) + str(o.get("platform", ""))).lower()]
        return dict(base, title="🔗 Affiliate Marketing", data={"programs": rows},
                    blockers=["No affiliate links live until owner accounts exist; disclosure required."],
                    next_action="Owner joins Daraz Affiliate / Fiverr Affiliates.")
    if key == "content":
        return dict(base, title="📝 Content Automation", data={"queue": s["queue"][:20]},
                    blockers=["Drafts are not published without explicit authorization."],
                    next_action="Daily content_draft job prepares DRAFT rows.")
    if key == "traffic":
        return dict(base, title="📈 Traffic Analytics",
                    data={"connected_sources": [], "metrics": None},
                    blockers=["No traffic source connected; no numbers fabricated. Organic only."],
                    next_action="Connect an authorized analytics source when owner approves.")
    if key == "earnings":
        return dict(base, title="💵 Earnings Report", data=report(), blockers=[],
                    next_action="Track confirmed rows only; estimates separate.")
    if key == "withdrawal":
        return dict(base, title="🏦 Withdrawal Information",
                    data={"earnings": earnings(None),
                          "thresholds": {"Gumroad": "3500 BDT staged", "Daraz": "BDT 2500",
                                         "Fiverr/Payoneer": "$20", "AdSense": "$100",
                                         "Telegram Stars": "~1000 [U]"}},
                    blockers=["Information only — withdrawals never initiated by automation."],
                    next_action="Owner withdraws manually when a threshold is reached.")
    if key == "settings":
        return dict(base, title="⚙️ Automation Settings",
                    data={"paused": bool(st.get("paused")), "stopped": bool(st.get("stopped")),
                          "publishing_enabled": bool(st.get("publishing_enabled")),
                          "receiver": receiver_mode(),
                          "telegram_send_enabled": telegram_send_enabled(),
                          "schedule_dhaka": {"discovery": "every 6h", "research": "09:00",
                                             "report": "22:00", "backup": "daily",
                                             "health_queue_check": "every 60s while awake; "
                                             "missed slots recover on wake"}},
                    blockers=["Write settings need INCOME_ADMIN_TOKEN env + X-Income-Admin header."],
                    next_action="Owner sets Render env vars; never in chat/repo.")
    if key == "autofix":
        return dict(base, title="🛠 Auto Repair",
                    data={"persistence": s.get("persistence"), "errors": st.get("errors", [])[-10:],
                          "jobs_failed": sum(1 for j in s["jobs"] if j["status"] == "failed")},
                    blockers=[], next_action="POST /api/income/run-due retries due jobs with backoff.")
    if key == "system":
        return dict(base, title="📊 System Status", data=health(), blockers=[],
                    next_action="Monitor quota + persistence in /api/income/health.")
    if key in ("pause", "resume", "stopall"):
        titles = {"pause": "⏸ Pause Automation", "resume": "▶️ Resume Automation",
                  "stopall": "🔴 Emergency Stop"}
        return dict(base, title=titles[key],
                    data={"paused": bool(st.get("paused")), "stopped": bool(st.get("stopped"))},
                    blockers=[], next_action=f"POST /api/income/{key} with admin header to apply.")
    return None


# --- HTTP routing (called from app.py) ---
def _admin_ok(headers):
    token = os.environ.get("INCOME_ADMIN_TOKEN", "")
    if not token:
        return False, 503, "writes disabled: INCOME_ADMIN_TOKEN not set in host env"
    got = ""
    for k, v in (headers or {}).items():
        if k.lower() == "x-income-admin":
            got = v
    if not hmac.compare_digest(got, token):
        return False, 401, "bad or missing X-Income-Admin header"
    return True, 200, ""


def handle(method, path, query, body, headers):
    """Returns (status_code, dict). path without query string."""
    s = store()
    q = {k: v[0] for k, v in (query or {}).items()}
    if method == "GET":
        if path == "/api/income/health":
            return 200, health()
        if path == "/api/income/dashboard":
            return 200, dashboard()
        if path == "/api/income/opportunities":
            rows = s["opportunities"]
            if q.get("verdict"):
                rows = [o for o in rows if o.get("verdict") == q["verdict"]]
            per = min(50, max(1, int(q.get("per_page", 10) or 10)))
            page = max(1, int(q.get("page", 1) or 1))
            pages = max(1, (len(rows) + per - 1) // per)
            page = min(page, pages)
            return 200, {"total": len(rows), "page": page, "pages": pages,
                         "per_page": per,
                         "opportunities": rows[(page - 1) * per:page * per]}
        if path == "/api/income/earnings":
            return 200, {"earnings": earnings(None), "ledger": s["ledger"]}
        if path == "/api/income/report":
            return 200, report()
        if path == "/api/income/jobs":
            return 200, {"jobs": s["jobs"][-100:]}
        if path == "/api/income/leads":
            return 200, {"leads": s["leads"][-100:], "count": len(s["leads"])}
        if path == "/api/income/backup":
            latest = (s["backup_snapshots"][-1] if s["backup_snapshots"]
                      else None)
            return 200, {"backup_snapshot": (latest or {}).get("snapshot")
                         or s["state"].get("backup_snapshot"),
                         "snapshots": len(s["backup_snapshots"]),
                         "persistence": s.get("persistence", "none")}
        if path == "/api/income/activity":
            return 200, {"activity_logs": s["activity_logs"][-100:]}
        if path == "/api/income/campaigns":
            return 200, {"campaigns": s["campaigns"]}
        if path == "/api/income/phone-actions":
            return 200, {"phone_actions": s["phone_actions"][-100:],
                         "pending": pending_phone_actions()}
        if path.startswith("/api/income/sections/"):
            key = path.rsplit("/", 1)[-1]
            sec = section(key)
            return (200, sec) if sec else (404, {"error": "unknown section",
                                                 "sections": SECTION_KEYS})
        return 404, {"error": "not found"}
    if method == "POST":
        ok, code, err = _admin_ok(headers)
        if not ok:
            return code, {"error": err}
        body = body or {}
        if path == "/api/income/jobs":
            try:
                job, created = enqueue(str(body.get("type", "")),
                                       body.get("dedupe_key"),
                                       body.get("payload") or {},
                                       body.get("run_after"))
            except ValueError as e:
                return 400, {"error": str(e), "job_types": list(JOB_TYPES)}
            return (201 if created else 200), {"job": job, "created": created,
                                               "deduped": not created}
        if path == "/api/income/run-due":
            enqueue_slots()
            return 200, run_due()
        if path in ("/api/income/pause", "/api/income/resume", "/api/income/stopall"):
            return 200, apply_automation(path.rsplit("/", 1)[-1])
        if path == "/api/income/sync":
            accepted = duplicates = 0
            seen = {(str(r.get("reference")), str(r.get("type")),
                     str(r.get("platform"))) for r in s["ledger"]}
            for row in body.get("ledger") or []:
                if not isinstance(row, dict):
                    continue
                key = (str(row.get("reference")), str(row.get("type")),
                       str(row.get("platform")))
                if key in seen or str(row.get("type", "")).lower() not in TYPES:
                    duplicates += 1
                    continue
                try:
                    amount = float(row.get("amount") or 0)
                except (TypeError, ValueError):
                    duplicates += 1
                    continue
                clean = {"date": str(row.get("date") or _today())[:10],
                         "platform": str(row.get("platform") or "?")[:80],
                         "type": str(row["type"]).lower(), "amount": amount,
                         "currency": str(row.get("currency") or "USD")[:8],
                         "reference": str(row.get("reference") or "")[:120],
                         "notes": str(row.get("notes") or "")[:300]}
                s["ledger"].append(clean)
                seen.add(key)
                accepted += 1
                try:
                    _db_upsert("income_ledger",
                               f"{key[0]}:{key[1]}:{key[2]}", clean)
                except Exception:
                    pass
            qseen = {(str(r.get("date")), str(r.get("asset")),
                      str(r.get("target", ""))) for r in s["queue"]}
            q_accepted = 0
            for row in body.get("queue") or []:
                if not isinstance(row, dict):
                    continue
                key = (str(row.get("date")), str(row.get("asset")),
                       str(row.get("target", "")))
                if key in qseen:
                    duplicates += 1
                    continue
                s["queue"].append({k: str(row.get(k, ""))[:500] for k in
                                   ("date", "platform", "asset", "copy_ref",
                                    "status", "published_url", "target", "reference")})
                qseen.add(key)
                q_accepted += 1
            pa_done = 0
            for row in body.get("phone_action_results") or []:
                if isinstance(row, dict) and complete_phone_action(
                        str(row.get("id", "")), row.get("result", "")):
                    pa_done += 1
            for row in body.get("campaigns") or []:
                if isinstance(row, dict) and row.get("id") and not any(
                        c.get("id") == row["id"] for c in s["campaigns"]):
                    clean_c = {k: str(row.get(k, ""))[:300] for k in
                               ("id", "name", "platform", "status", "created_at")}
                    s["campaigns"].append(clean_c)
                    _persist("income_campaigns", clean_c["id"], clean_c)
            if isinstance(body.get("user_settings"), dict):
                s["user_settings"].update(
                    {str(k)[:60]: str(v)[:300]
                     for k, v in body["user_settings"].items()})
                _persist("income_user_settings", "main",
                         {"k": "main", "settings": s["user_settings"]})
            s["state"]["last_sync"] = now_dhaka().isoformat()
            _persist_state()
            log_activity("sync", f"ledger+{accepted} queue+{q_accepted} "
                                 f"phone_actions_done={pa_done}")
            return 200, {"accepted_ledger": accepted, "accepted_queue": q_accepted,
                         "duplicates": duplicates,
                         "phone_actions_done": pa_done,
                         "pending_phone_actions": pending_phone_actions(),
                         "opportunities": s["opportunities"], "queue": s["queue"],
                         "report": report(), "status": status_word()}
        return 404, {"error": "not found"}
    return 405, {"error": "method not allowed"}
